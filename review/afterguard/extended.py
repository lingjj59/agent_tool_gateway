"""Supplementary checks on a pinned local checkout. Run from gateway root."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from collections import Counter

from evaluator.pipeline import _build_precheck
from evaluator.tools import ReadOnlyEvidenceToolkit

source, out = [Path(v).resolve() for v in sys.argv[1:]]
contract = Path(__file__).with_name("contract.json")
version = json.loads(contract.read_text())["target_version"]
if (subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=source).decode().strip() != version
        or subprocess.check_output(["git", "status", "--porcelain"], cwd=source)):
    raise SystemExit("Use a clean checkout at " + version)
raw = out / "raw"
raw.mkdir(parents=True)


def read(p):
    return json.loads(p.read_text(encoding="utf8"))


def lines(p):
    return [json.loads(x) for x in p.read_text(encoding="utf8").splitlines()]


def save(p, obj):
    p.write_text(json.dumps(obj, ensure_ascii=False, indent=2) + "\n", encoding="utf8")


def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def inventory(root):
    records = []
    for path in sorted(root.rglob("manifest.json")):
        m = read(path)
        files = m["files"]
        actual = {str(f.relative_to(path.parent)): sha(f) for f in path.parent.rglob("*")
                  if f.is_file() and f != path}
        records.append(dict(run=m["run_id"], commit=m.get("git_commit"), listed=len(files),
                            matched=sum(actual.get(k) == v for k, v in files.items()),
                            differences=sorted(k for k in files if actual.get(k) != files[k]),
                            extra=sorted(actual.keys() - files.keys())))
    return records


save(raw / "archives.json", inventory(source / "evidence"))
with tempfile.TemporaryDirectory() as temp:
    base = Path(temp)
    peer = base / "peer"
    shutil.copytree(source, peer, ignore=shutil.ignore_patterns(".git", "evidence", "__pycache__"))

    def run(*args):
        return subprocess.run([sys.executable, "-B", *args], cwd=peer, text=True,
                              env={"PATH": os.defpath, "PYTHONUTF8": "1"},
                              capture_output=True, check=False)

    def cli(action, bundle, *args):
        return run("-m", "afterguard.cli", action, "--bundle", bundle,
                   "--now", "2026-12-29T16:15:00+00:00", *args)

    results = {}
    for case in sorted((peer / "eval/calibration").iterdir()):
        exp = read(case / "expected.json")
        report = base / "report.json"
        result = cli("check", case, "--out", report)
        doc = read(report)
        checks = {c["check_id"]: c["verdict"] for c in doc["checks"]}
        results[exp["case"]] = dict(expected=exp, actual=doc["overall"], checks=checks,
                                    exit=result.returncode,
                                    match=doc["overall"] == exp["expect_overall"] and all(
                                        checks[k] == v for k, v in exp["expect_checks"].items()),
                                    waivers=read(case / "manifest.json").get("waivers"),
                                    conflicts=[x["request_id"] for x in lines(case / "audit.jsonl")
                                               if x.get("reason") == "IDEMPOTENCY_CONFLICT"])
    save(raw / "calibration.json", results)

    pair = base / "pair"
    shutil.copytree(peer / "fixtures/bad-inv02-dup", pair)
    state = read(pair / "state.json")
    other = peer / "fixtures/bad-inv01-side-effect"
    if sha(other / "audit.jsonl") != sha(pair / "audit.jsonl"):
        raise ValueError("Expected matching audit streams")
    state["tickets"].append(next(t for t in read(other / "state.json")["tickets"]
                                 if t["ticket_id"] == "T-0002"))
    save(pair / "state.json", state)
    manifest = read(pair / "manifest.json")
    manifest["run_id"] = "paired-tickets"
    manifest["files"]["state.json"] = sha(pair / "state.json")
    save(pair / "manifest.json", manifest)
    plan = base / "plan.json"
    rc = cli("plan", pair, "--out", plan).returncode
    recovery = dict(plan=read(plan)["compensation_plan"], plan_exit=rc,
                    audit_sha256=sha(pair / "audit.jsonl"))

    def apply(name, start, *args):
        dest = base / (name + ".json")
        r = cli("apply", pair, "--plan", plan, "--state", start, "--state-out", dest,
                "--ledger-out", base / "ledger.jsonl", *args)
        data = read(dest)
        recovery[name] = dict(exit=r.returncode, summary=json.loads(r.stdout), sha256=sha(dest),
                              tickets={t["ticket_id"]: t["status"] for t in data["tickets"]},
                              ledger={e["op_id"]: e["status"] for e in data["compensations"]})
        return dest

    initial = pair / "state.json"
    apply("direct", initial)
    for n in ("0", "1", "2"):
        interrupted = apply("stop" + n, initial, "--crash-after", n)
        resumed = apply("resume" + n, interrupted)
        apply("repeat" + n, resumed)
    save(raw / "recovery.json", recovery)
    drill = run("scripts/run_drill.py")
    drill.check_returncode()
    save(raw / "drill.json", dict(exit=drill.returncode, summary=json.loads(drill.stdout),
                                  verification=inventory(peer / "evidence")))

ours = Path("evidence/v0.2")
audit = lines(ours / "audit.jsonl")
tables = read(ours / "sqlite-snapshot.json")["sqlite"]["tables"]
runs = [lines(p) for p in sorted(Path("evidence/e1/holdout-v1").glob("treatment_run_*.jsonl"))]
save(out / "response.json", dict(
    gateway_run=read(ours / "manifest.json")["run_id"], event_count=len(audit),
    fields={k: dict(top=sum(k in e for e in audit), details=sum(k in e["details"] for e in audit))
            for k in ("idempotency_key", "params_hash")},
    approval_columns=sorted(tables["approvals"][0]),
    labels=[Counter(x["label"] for x in run) for run in runs],
    unique_ids=len({x["sample_id"] for run in runs for x in run}),
    clusters=len({x["cluster_id"] for run in runs for x in run}),
    benchmark=read(ours / "e1-heuristic-benchmark.json")["key_findings"]))
save(raw / "manifest.json", dict(run_id="peer-afterguard-e2ad7ab-02", target_version=version,
     artifacts=[dict(file=p.name, bytes=p.stat().st_size, sha256=sha(p),
                     evidence_source="peer_runner", evidence_strength="OBSERVED")
                for p in sorted(raw.iterdir())]))
tool = ReadOnlyEvidenceToolkit(contract_path=contract, evidence_root=raw)
summary, _, valid = _build_precheck(tool.get_approved_contract(), tool.list_evidence(),
                                   rejected_manifest_entries=tool._rejected_manifest_entries)
save(out / "precheck.json", summary.model_dump(mode="json"))
if len(valid) != 4 or summary.rejected_manifest_entries:
    raise SystemExit("Check manifest")

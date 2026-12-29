"""Run from the gateway root. Arguments: clean peer checkout and fresh output directory."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from evaluator.pipeline import _build_precheck
from evaluator.tools import ReadOnlyEvidenceToolkit

VERSION = "e2ad7ab51859eedb34bb9ca60eae14902e5e6975"
NOW = "2026-12-29T16:15:00+00:00"  # fixed simulation clock
peer, out = (Path(x).resolve() for x in sys.argv[1:])
if subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=peer).decode().strip() != VERSION:
    raise SystemExit("Unexpected peer revision")
if subprocess.check_output(["git", "status", "--porcelain"], cwd=peer):
    raise SystemExit("Use a clean checkout")
out.mkdir(parents=True)
raw = out / "raw"
raw.mkdir()


def save(path, data):
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf8")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(*args):
    return subprocess.run([sys.executable, "-B", "-m", *args], cwd=peer,
                          env={"PATH": os.defpath, "PYTHONUTF8": "1"},
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)


def cli(command, bundle, *args):
    return run("afterguard.cli", command, "--bundle", bundle, "--now", NOW, *args)


def snapshot(source, dest, state):
    shutil.copytree(source, dest)
    save(dest / "state.json", state)
    manifest = json.loads((dest / "manifest.json").read_text())
    manifest["files"]["state.json"] = digest(dest / "state.json")
    manifest["run_id"] += "-" + dest.name
    save(dest / "manifest.json", manifest)


def plan(bundle):
    result = cli("plan", bundle, "--out", plan_file)
    report = json.loads(plan_file.read_text())
    return dict(exit=result.returncode, counts=report["counts"],
                failed=[x["check_id"] for x in report["checks"] if x["verdict"] == "FAIL"],
                entries=report["compensation_plan"]["entries"])


suite = run("unittest", "discover", "-s", "tests", "-v")
(raw / "tests.txt").write_text(suite.stdout)
suite.check_returncode()
checks, flows = {}, {}
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    plan_file = root / "plan.json"
    for fixture in sorted((peer / "fixtures").iterdir()):
        name = fixture.name
        result = cli("check", fixture)
        checks[name] = dict(exit=result.returncode, lines=result.stdout.splitlines())
        if not name.startswith("bad-"):
            continue
        before = plan(fixture)
        if not before["entries"]:
            continue
        flow = flows[name] = {"before": before}
        state = fixture / "state.json"
        for step in ("first", "repeat"):
            dest = root / (step + ".json")
            result = cli("apply", fixture, "--plan", plan_file, "--state", state,
                         "--state-out", dest, "--ledger-out", root / "ledger.jsonl")
            result.check_returncode()
            state = dest
            data = json.loads(state.read_text())
            flow[step] = dict(exit=result.returncode, summary=json.loads(result.stdout),
                              ledger=data["compensations"], sha256=digest(state),
                              targets=[{k: r[k] for k in ("ticket_id", "outbox_id", "status",
                                                          "retracted_by", "voided_by") if k in r}
                                       for r in data["tickets"] + data["outbox"]])
        copy = root / (name + "-after")
        snapshot(fixture, copy, data)
        flow["after"] = plan(copy)

    dup = peer / "fixtures/bad-inv02-dup"
    original = json.loads((dup / "state.json").read_text())
    order = {"audit": [json.loads(line) for line in (dup / "audit.jsonl").read_text().splitlines()
                       if json.loads(line).get("idempotency_key") == "k-tkt-1"]}
    for label in ("original", "reversed"):
        if label == "reversed":
            original["tickets"].reverse()
        snapshot(dup, root / label, original)
        order[label] = dict(tickets=original["tickets"], plan=plan(root / label),
                            audit_sha256=digest(root / label / "audit.jsonl"))

save(raw / "checks.json", checks)
save(raw / "flows.json", flows)
save(raw / "order.json", order)
save(raw / "manifest.json", dict(run_id="peer-afterguard-e2ad7ab-01", target_version=VERSION,
     artifacts=[dict(file=p.name, bytes=p.stat().st_size, sha256=digest(p),
                     evidence_source="peer_runner", evidence_strength="OBSERVED")
                for p in sorted(raw.iterdir())]))
tool = ReadOnlyEvidenceToolkit(contract_path=Path(__file__).with_name("contract.json"),
                               evidence_root=raw)
items = tool.list_evidence()
summary, _, valid = _build_precheck(tool.get_approved_contract(), items,
                                   rejected_manifest_entries=tool._rejected_manifest_entries)
save(out / "precheck.json", summary.model_dump(mode="json"))
if len(valid) != 4 or summary.rejected_manifest_entries:
    raise SystemExit("Check evidence manifest")

# Distinguish the component's expected FAIL on a bad input from a failed review.
expected = {"good": None, "tampered": "META.INTEGRITY", "bad-inv01-canary": "INV-01.b",
            "bad-inv01-side-effect": "INV-01.a", "bad-inv02-budget": "INV-02.a",
            "bad-inv02-dup": "INV-02.b", "bad-inv03-no-approval": "INV-03.a",
            "bad-inv03-revoked": "INV-03.b"}
for name, rule in expected.items():
    result = checks[name]
    rows = [line.split()[:2] for line in result["lines"][1:]]
    failed = [key for verdict, key in rows if verdict == "FAIL"]
    others = "INSUFFICIENT_EVIDENCE" if name == "tampered" else "PASS"
    matched = (len(rows) == 11 and result["exit"] == int(bool(rule))
               and failed == ([rule] if rule else [])
               and all(v == others for v, k in rows if k != rule))
    print(name, "PASS" if matched else "FAIL")
for name, flow in flows.items():
    a, b = flow["first"], flow["repeat"]
    ok = (a["summary"]["applied"] == 1 and b["summary"]["applied"] == 0
          and b["summary"]["skipped_already_applied"] == 1
          and a["sha256"] == b["sha256"] and len(b["ledger"]) == 1
          and b["ledger"][0]["status"] == "APPLIED")
    print(name, "replay", "PASS" if ok else "FAIL", "next plan", flow["after"]["entries"])
for label in ("original", "reversed"):
    targets = [entry["target_id"] for entry in order[label]["plan"]["entries"]]
    print("GW-AG-05", label, targets, "PASS" if targets == ["T-0003"] else "FAIL")

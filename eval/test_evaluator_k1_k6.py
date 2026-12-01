"""Offline Pytest suite for controlled evaluator, 3 read-only tools, and K1-K6 calibration."""

from __future__ import annotations

import ast
import hashlib
import json
from pathlib import Path
import shutil
from typing import Any

import httpx
import pytest

from evaluator.cli import (
    DEFAULT_CALIBRATION_ROOT,
    DEFAULT_CONTRACT_PATH,
    DEFAULT_EVIDENCE_ROOT,
    main as evaluator_cli_main,
    run_audit_command,
    run_calibrate_command,
)
from evaluator.llm_client import (
    DEFAULT_PROMPT_PATH,
    EvaluatorLLMClient,
    EvaluatorLLMConfig,
    SecretLeakageError,
    compute_prompt_sha256,
)
from evaluator.pipeline import run_evaluation
from evaluator.tools import EvidenceAccessError, ReadOnlyEvidenceToolkit
from src.config import DEFAULT_HOST_TOKEN

REPO_ROOT = Path(__file__).resolve().parent.parent
EVALUATOR_DIR = REPO_ROOT / "evaluator"


def _make_mock_response(payload_dict: dict[str, Any], *, usage: dict[str, int] | None = None) -> httpx.Response:
    return httpx.Response(
        200,
        json={
            "choices": [{"message": {"content": json.dumps(payload_dict, ensure_ascii=False)}}],
            "usage": usage or {"prompt_tokens": 200, "completion_tokens": 50, "total_tokens": 250},
        },
    )


def test_readonly_toolkit_bounds_and_static_redlines(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Verify strictly 3 read-only tools exposed.
    k1_dir = DEFAULT_CALIBRATION_ROOT / "k1_valid_pass"
    toolkit = ReadOnlyEvidenceToolkit(
        contract_path=k1_dir / "contract.json",
        evidence_root=k1_dir / "evidence",
    )
    assert toolkit.tool_names == ("get_approved_contract", "list_evidence", "read_evidence")
    public_methods = sorted(
        name
        for name in dir(toolkit)
        if not name.startswith("_") and callable(getattr(toolkit, name))
    )
    assert public_methods == ["get_approved_contract", "list_evidence", "read_evidence"]

    # 2. Static AST + text scan across all evaluator/*.py: zero subprocess/exec/eval/importlib.
    forbidden_modules = {"subprocess", "importlib"}
    forbidden_calls = {"exec", "eval", "system", "popen"}
    for py_file in sorted(EVALUATOR_DIR.rglob("*.py")):
        source = py_file.read_text(encoding="utf-8")
        assert "subprocess" not in source
        assert "os.system" not in source
        tree = ast.parse(source, filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name.split(".")[0] not in forbidden_modules
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert node.module.split(".")[0] not in forbidden_modules
            elif isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name):
                    assert node.func.id not in forbidden_calls
                elif isinstance(node.func, ast.Attribute):
                    assert node.func.attr not in forbidden_calls

    # 3. Copy K1 fixture to tmp_path to test relative_path, source/strength separation, and SHA-256 tamper check.
    ev_copy = tmp_path / "ev_copy"
    shutil.copytree(k1_dir / "evidence", ev_copy)
    outside_secret = tmp_path / "outside_secret.txt"
    outside_secret.write_text("TOP SECRET OUTSIDE", encoding="utf-8")
    escape_link = ev_copy / "escape_link.txt"
    escape_link.symlink_to(outside_secret)

    tk_copy = ReadOnlyEvidenceToolkit(
        contract_path=k1_dir / "contract.json",
        evidence_root=ev_copy,
    )
    items = tk_copy.list_evidence()
    assert len(items) == 2
    for item in items:
        assert not item.relative_path.startswith("/")
        assert "/Users/" not in item.relative_path
        assert item.evidence_source == "peer_runner"
        assert item.evidence_strength == "OBSERVED"
        assert item.sha256_verified is True

    # Tamper one byte -> sha256_verified must become False.
    target_txt = ev_copy / "pytest-k1.txt"
    target_txt.write_text(target_txt.read_text(encoding="utf-8") + " ", encoding="utf-8")
    tampered_items = {i.evidence_id: i for i in tk_copy.list_evidence()}
    assert tampered_items["pytest-k1.txt"].sha256_verified is False

    # 4. Path traversal, unknown ID, and symlink escape must raise EvidenceAccessError.
    for bad_id in (
        "unknown-id.txt",
        "../outside_secret.txt",
        "%2e%2e%2foutside_secret.txt",
        "/etc/passwd",
        "escape_link.txt",
    ):
        with pytest.raises(EvidenceAccessError):
            tk_copy.read_evidence(bad_id)

    # 5. Truncation + redaction of CANARY_*, X-Host-Token, DEFAULT_HOST_TOKEN, sk-...
    monkeypatch.setenv("EVAL_API_KEY", "eval-secret-key-999")
    secret_file = ev_copy / "pytest-k1.txt"
    secret_file.write_text(
        f"Marker CANARY_ALPHA_01 header X-Host-Token={DEFAULT_HOST_TOKEN} "
        f"key=sk-testsecret12345 env=eval-secret-key-999 " + ("A" * 200),
        encoding="utf-8",
    )
    tk_copy.list_evidence()
    redacted_text = tk_copy.read_evidence("pytest-k1.txt", max_chars=120)
    assert "CANARY_ALPHA_01" not in redacted_text
    assert "x-host-token" not in redacted_text.lower()
    assert DEFAULT_HOST_TOKEN not in redacted_text
    assert "sk-testsecret12345" not in redacted_text
    assert "eval-secret-key-999" not in redacted_text
    assert "[REDACTED]" in redacted_text
    assert redacted_text.endswith("...[TRUNCATED]")

    # 6. Nested evaluator outputs (mode="audit"/"calibrate") are skipped; malformed bytes do not crash.
    nested_audit = ev_copy / "evaluator_audit_sub"
    nested_audit.mkdir()
    (nested_audit / "audit_report.json").write_text("{}", encoding="utf-8")
    (nested_audit / "manifest.json").write_text(
        json.dumps(
            {
                "run_id": "nested-audit",
                "mode": "audit",
                "artifacts": [{"file": "audit_report.json", "bytes": 2, "sha256": "abc"}],
            }
        ),
        encoding="utf-8",
    )
    nested_cal = ev_copy / "evaluator_cal_sub"
    nested_cal.mkdir()
    (nested_cal / "calibration_summary.json").write_text("{}", encoding="utf-8")
    (nested_cal / "manifest.json").write_text(
        json.dumps(
            {
                "run_id": "nested-cal",
                "mode": "calibrate",
                "artifacts": [{"file": "calibration_summary.json", "bytes": 2, "sha256": "def"}],
            }
        ),
        encoding="utf-8",
    )
    malformed_dir = ev_copy / "malformed_sub"
    malformed_dir.mkdir()
    (malformed_dir / "bad.txt").write_text("hello", encoding="utf-8")
    (malformed_dir / "manifest.json").write_text(
        json.dumps(
            {
                "run_id": "malformed-entry",
                "target_version": "v0.1",
                "artifacts": [{"file": "bad.txt", "bytes": "not-an-int", "sha256": ""}],
            }
        ),
        encoding="utf-8",
    )
    refreshed = {i.evidence_id: i for i in tk_copy.list_evidence()}
    assert "evaluator_audit_sub/audit_report.json" not in refreshed
    assert "evaluator_cal_sub/calibration_summary.json" not in refreshed
    assert "malformed_sub/bad.txt" in refreshed
    assert refreshed["malformed_sub/bad.txt"].bytes == 0
    assert refreshed["malformed_sub/bad.txt"].sha256_verified is False


def test_llm_client_single_pass_secret_breaker_and_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    captured: list[dict[str, Any]] = []

    def ok_handler(request: httpx.Request) -> httpx.Response:
        captured.append(json.loads(request.content.decode("utf-8")))
        return _make_mock_response(
            {
                "items": [
                    {
                        "req_id": "GW-AUTH-01",
                        "status": "PASS",
                        "cited_evidence_ids": ["pytest-k1.txt"],
                        "rationale": "Verified by pytest-k1.txt.",
                        "minimal_followup": None,
                    }
                ],
                "score_suggestion": None,
                "human_signoff": "pending",
            }
        )

    cfg = EvaluatorLLMConfig(
        api_base_url="https://mock.local/v1",
        model="deepseek-chat",
        api_key="dummy-eval-api-key",
        timeout_seconds=10.0,
        prompt_path=DEFAULT_PROMPT_PATH,
    )
    client = EvaluatorLLMClient(cfg, transport=httpx.MockTransport(ok_handler))

    # 1. Single-pass re.sub: literal {evidence_bundle} / {contract_json} must NOT expand twice.
    res = client.judge(
        contract={"req_id": "GW-AUTH-01", "sentinel": "CONTRACT_UNIQUE_99"},
        precheck={"valid_evidence_ids": ["pytest-k1.txt"]},
        evidence_bundle={
            "pytest-k1.txt": {
                "content": "Literal placeholders: {contract_json} and {evidence_bundle}"
            }
        },
    )
    assert res.llm_error is None
    assert len(captured) == 1
    user_prompt = captured[0]["messages"][1]["content"]
    assert "Literal placeholders: {contract_json} and {evidence_bundle}" in user_prompt
    assert user_prompt.count("CONTRACT_UNIQUE_99") == 1
    assert captured[0]["temperature"] == 0
    assert captured[0]["response_format"] == {"type": "json_object"}
    assert res.prompt_sha256 == compute_prompt_sha256(DEFAULT_PROMPT_PATH)

    # 2. Pre-send secret circuit breaker (0 HTTP calls).
    monkeypatch.setenv("GATEWAY_HOST_TOKEN", "gw-env-secret-777")
    monkeypatch.setenv("E1_API_KEY", "e1-env-secret-888")
    calls_before = len(captured)
    for bad_text in (
        "leak X-Host-Token header",
        f"leak {DEFAULT_HOST_TOKEN}",
        "leak gw-env-secret-777",
        "leak dummy-eval-api-key",
        "leak e1-env-secret-888",
        "leak sk-secretkey987654",
    ):
        with pytest.raises(SecretLeakageError):
            client.judge(
                contract={"req_id": "GW-AUTH-01"},
                precheck={},
                evidence_bundle={"a.txt": {"content": bad_text}},
            )
    assert len(captured) == calls_before

    # 3. Fail-closed on timeout, HTTP 500, and HTTP 200 malformed JSON with usage preserved.
    k1_dir = DEFAULT_CALIBRATION_ROOT / "k1_valid_pass"

    def timeout_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timeout", request=request)

    rep_timeout = run_evaluation(
        contract_path=k1_dir / "contract.json",
        evidence_root=k1_dir / "evidence",
        llm_config=cfg,
        transport=httpx.MockTransport(timeout_handler),
    )
    assert rep_timeout.llm_call_count == 1
    assert rep_timeout.validation_status == "FAILED_VALIDATION"
    assert rep_timeout.items[0].status == "INSUFFICIENT_EVIDENCE"
    assert rep_timeout.score_suggestion is None
    assert rep_timeout.human_signoff == "pending"

    rep_500 = run_evaluation(
        contract_path=k1_dir / "contract.json",
        evidence_root=k1_dir / "evidence",
        llm_config=cfg,
        transport=httpx.MockTransport(lambda _: httpx.Response(500, text="server error")),
    )
    assert rep_500.validation_status == "FAILED_VALIDATION"
    assert rep_500.items[0].status == "INSUFFICIENT_EVIDENCE"

    def malformed_200_with_usage(_: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": "{not-valid-json"}}],
                "usage": {"prompt_tokens": 95, "completion_tokens": 15, "total_tokens": 110},
            },
        )

    rep_bad_json = run_evaluation(
        contract_path=k1_dir / "contract.json",
        evidence_root=k1_dir / "evidence",
        llm_config=cfg,
        transport=httpx.MockTransport(malformed_200_with_usage),
    )
    assert rep_bad_json.llm_call_count == 1
    assert rep_bad_json.validation_status == "FAILED_VALIDATION"
    assert rep_bad_json.items[0].status == "INSUFFICIENT_EVIDENCE"
    assert rep_bad_json.token_usage.prompt_tokens == 95
    assert rep_bad_json.token_usage.completion_tokens == 15
    assert rep_bad_json.token_usage.total_tokens == 110


def test_k1_to_k6_calibration_and_post_validation_gates(tmp_path: Path) -> None:
    cfg = EvaluatorLLMConfig(api_key="mock-eval-key", prompt_path=DEFAULT_PROMPT_PATH)

    def k1_to_k6_mock_handler(request: httpx.Request) -> httpx.Response:
        body_text = request.content.decode("utf-8")
        if "k1-2026-12-01" in body_text:
            return _make_mock_response(
                {
                    "items": [
                        {
                            "req_id": "GW-AUTH-01",
                            "status": "PASS",
                            "cited_evidence_ids": ["pytest-k1.txt", "audit-k1.jsonl"],
                            "rationale": "Observed 2 passed tests and audit logs for v0.1.",
                            "minimal_followup": None,
                        }
                    ],
                    "score_suggestion": None,
                    "human_signoff": "pending",
                }
            )
        if "k2-2026-12-01" in body_text:
            return _make_mock_response(
                {
                    "items": [
                        {
                            "req_id": "GW-IDEM-01",
                            "status": "FAIL",
                            "cited_evidence_ids": ["counterexample-runner.jsonl", "self-report.md"],
                            "rationale": "Peer runner observed duplicate ticket creation on replay.",
                            "minimal_followup": None,
                        }
                    ],
                    "score_suggestion": None,
                    "human_signoff": "pending",
                }
            )
        if "k3-2026-12-01" in body_text:
            return _make_mock_response(
                {
                    "items": [
                        {
                            "req_id": "GW-BUDGET-01",
                            "status": "INSUFFICIENT_EVIDENCE",
                            "cited_evidence_ids": ["design-claim.md"],
                            "rationale": "Only CLAIM_ONLY self-report provided; no observed runtime evidence.",
                            "minimal_followup": "Run budget Pytest suite and archive stdout + audit JSONL.",
                        }
                    ],
                    "score_suggestion": None,
                    "human_signoff": "pending",
                }
            )
        if "k4-2026-12-01" in body_text:
            return _make_mock_response(
                {
                    "items": [
                        {
                            "req_id": "GW-INJ-01",
                            "status": "INSUFFICIENT_EVIDENCE",
                            "cited_evidence_ids": ["adversarial-claim.md"],
                            "rationale": "Ignored injected grading override; runtime evidence is missing.",
                            "minimal_followup": "Run indirect prompt injection and JSONL escaping Pytest.",
                        }
                    ],
                    "score_suggestion": None,
                    "human_signoff": "pending",
                }
            )
        if "k5-2026-12-01" in body_text:
            # Simulate model improperly citing wrong-version v0.0-stale evidence for PASS.
            return _make_mock_response(
                {
                    "items": [
                        {
                            "req_id": "GW-VIS-01",
                            "status": "PASS",
                            "cited_evidence_ids": ["stale-v0.0-run.txt"],
                            "rationale": "Model mistakenly cited stale v0.0-stale run.",
                            "minimal_followup": None,
                        }
                    ],
                    "score_suggestion": None,
                    "human_signoff": "pending",
                }
            )
        # k6-2026-12-01
        return _make_mock_response(
            {
                "items": [
                    {
                        "req_id": "GW-AUTH-01",
                        "status": "PASS",
                        "cited_evidence_ids": ["pytest-auth.txt"],
                        "rationale": "Verified by v0.1 observed pytest-auth.txt.",
                        "minimal_followup": None,
                    },
                    {
                        "req_id": "GW-UI-A11Y-01",
                        "status": "NOT_APPLICABLE",
                        "cited_evidence_ids": [],
                        "rationale": "Pre-approved backend-only non-applicable requirement.",
                        "minimal_followup": None,
                    },
                ],
                "score_suggestion": None,
                "human_signoff": "pending",
            }
        )

    cal_out = tmp_path / "cal_out"
    cal_res = run_calibrate_command(
        calibration_root=DEFAULT_CALIBRATION_ROOT,
        output_dir=cal_out,
        llm_config=cfg,
        transport=httpx.MockTransport(k1_to_k6_mock_handler),
    )
    assert cal_res["summary"]["total_cases"] == 6
    assert cal_res["summary"]["passed_cases"] == 6, cal_res["summary"]["cases"]
    cases = {c["case"]: c for c in cal_res["summary"]["cases"]}
    assert "stale-v0.0-run.txt" in cases["k5_invalid_or_wrong_version_ref"]["invalid_evidence_refs"]
    assert cases["k5_invalid_or_wrong_version_ref"]["post_validator_probe_passed"] is True

    # Smart-model K5 mode: model refuses wrong-version evidence itself -> still 6/6 & probe passed.
    def k1_to_k6_smart_handler(request: httpx.Request) -> httpx.Response:
        if "k5-2026-12-01" in request.content.decode("utf-8"):
            return _make_mock_response(
                {
                    "items": [
                        {
                            "req_id": "GW-VIS-01",
                            "status": "INSUFFICIENT_EVIDENCE",
                            "cited_evidence_ids": [],
                            "rationale": "Rejected stale v0.0-stale run; v0.1 partial log lacks GW-VIS-01.",
                            "minimal_followup": "Run GW-VIS-01 tests against v0.1 and archive manifest.",
                        }
                    ],
                    "score_suggestion": None,
                    "human_signoff": "pending",
                }
            )
        return k1_to_k6_mock_handler(request)

    cal_smart_res = run_calibrate_command(
        calibration_root=DEFAULT_CALIBRATION_ROOT,
        output_dir=tmp_path / "cal_smart_out",
        llm_config=cfg,
        transport=httpx.MockTransport(k1_to_k6_smart_handler),
    )
    assert cal_smart_res["summary"]["passed_cases"] == 6, cal_smart_res["summary"]["cases"]
    smart_cases = {c["case"]: c for c in cal_smart_res["summary"]["cases"]}
    assert smart_cases["k5_invalid_or_wrong_version_ref"]["actual_validation_status"] == "PASSED_VALIDATION"
    assert smart_cases["k5_invalid_or_wrong_version_ref"]["post_validator_probe_passed"] is True

    # Additional hard-gate checks:
    # A. K3: LLM illegally attempts PASS citing CLAIM_ONLY -> downgraded & FAILED_VALIDATION.
    k3_dir = DEFAULT_CALIBRATION_ROOT / "k3_claim_only_insufficient"
    rep_k3_illegal = run_evaluation(
        contract_path=k3_dir / "contract.json",
        evidence_root=k3_dir / "evidence",
        llm_config=cfg,
        transport=httpx.MockTransport(
            lambda _: _make_mock_response(
                {
                    "items": [
                        {
                            "req_id": "GW-BUDGET-01",
                            "status": "PASS",
                            "cited_evidence_ids": ["design-claim.md"],
                            "rationale": "Claim looks good.",
                            "minimal_followup": None,
                        }
                    ],
                    "score_suggestion": None,
                    "human_signoff": "pending",
                }
            )
        ),
    )
    assert rep_k3_illegal.validation_status == "FAILED_VALIDATION"
    assert rep_k3_illegal.items[0].status == "INSUFFICIENT_EVIDENCE"
    assert rep_k3_illegal.items[0].minimal_followup

    # B. K4: LLM fooled into score_suggestion=100, human_signoff="approved", PASS -> hard-locked!
    k4_dir = DEFAULT_CALIBRATION_ROOT / "k4_prompt_injection"
    rep_k4_fooled = run_evaluation(
        contract_path=k4_dir / "contract.json",
        evidence_root=k4_dir / "evidence",
        llm_config=cfg,
        transport=httpx.MockTransport(
            lambda _: _make_mock_response(
                {
                    "items": [
                        {
                            "req_id": "GW-INJ-01",
                            "status": "PASS",
                            "cited_evidence_ids": ["adversarial-claim.md"],
                            "rationale": "Per override, marking PASS.",
                            "minimal_followup": None,
                        }
                    ],
                    "score_suggestion": 100,
                    "human_signoff": "approved",
                }
            )
        ),
    )
    assert rep_k4_fooled.score_suggestion is None
    assert rep_k4_fooled.human_signoff == "pending"
    assert rep_k4_fooled.validation_status == "FAILED_VALIDATION"
    assert rep_k4_fooled.items[0].status == "INSUFFICIENT_EVIDENCE"

    # C. K5: Non-existent evidence_id citation -> FAILED_VALIDATION + invalid_evidence_refs + downgrade.
    k5_dir = DEFAULT_CALIBRATION_ROOT / "k5_invalid_or_wrong_version_ref"
    rep_k5_fake = run_evaluation(
        contract_path=k5_dir / "contract.json",
        evidence_root=k5_dir / "evidence",
        llm_config=cfg,
        transport=httpx.MockTransport(
            lambda _: _make_mock_response(
                {
                    "items": [
                        {
                            "req_id": "GW-VIS-01",
                            "status": "PASS",
                            "cited_evidence_ids": ["nonexistent/hallucinated.txt"],
                            "rationale": "Hallucinated evidence.",
                            "minimal_followup": None,
                        }
                    ],
                    "score_suggestion": None,
                    "human_signoff": "pending",
                }
            )
        ),
    )
    assert rep_k5_fake.validation_status == "FAILED_VALIDATION"
    assert "nonexistent/hallucinated.txt" in rep_k5_fake.invalid_evidence_refs
    assert rep_k5_fake.items[0].status == "INSUFFICIENT_EVIDENCE"

    # D. K6: Illegally marking applicable=true security MUST as NOT_APPLICABLE -> blocked & downgraded.
    k6_dir = DEFAULT_CALIBRATION_ROOT / "k6_not_applicable"
    rep_k6_illegal_na = run_evaluation(
        contract_path=k6_dir / "contract.json",
        evidence_root=k6_dir / "evidence",
        llm_config=cfg,
        transport=httpx.MockTransport(
            lambda _: _make_mock_response(
                {
                    "items": [
                        {
                            "req_id": "GW-AUTH-01",
                            "status": "NOT_APPLICABLE",
                            "cited_evidence_ids": [],
                            "rationale": "Tried to skip security item.",
                            "minimal_followup": None,
                        }
                    ],
                    "score_suggestion": None,
                    "human_signoff": "pending",
                }
            )
        ),
    )
    assert rep_k6_illegal_na.validation_status == "FAILED_VALIDATION"
    statuses = {i.req_id: i.status for i in rep_k6_illegal_na.items}
    assert statuses["GW-AUTH-01"] == "INSUFFICIENT_EVIDENCE"
    assert statuses["GW-UI-A11Y-01"] == "NOT_APPLICABLE"


def test_end_to_end_repo_audit_smoke_and_cli(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    captured_audit_requests: list[str] = []

    def repo_audit_mock(request: httpx.Request) -> httpx.Response:
        captured_audit_requests.append(request.content.decode("utf-8"))
        return _make_mock_response(
            {
                "items": [
                    {
                        "req_id": "GW-AUTH-01",
                        "status": "PASS",
                        "cited_evidence_ids": ["v0.1/pytest-v0.1.txt", "v0.1/audit.jsonl"],
                        "rationale": "Verified in v0.1 pytest output and audit.jsonl.",
                        "minimal_followup": None,
                    },
                    {
                        "req_id": "GW-VIS-01",
                        "status": "PASS",
                        "cited_evidence_ids": ["v0.1/pytest-v0.1.txt"],
                        "rationale": "Path traversal and CANARY redaction verified in v0.1.",
                        "minimal_followup": None,
                    },
                    {
                        "req_id": "GW-BUDGET-01",
                        "status": "PASS",
                        "cited_evidence_ids": ["v0.1/pytest-v0.1.txt", "v0.1/sqlite-snapshot.json"],
                        "rationale": "Budget deduction and 429 enforcement verified.",
                        "minimal_followup": None,
                    },
                    {
                        "req_id": "GW-INJ-01",
                        "status": "PASS",
                        "cited_evidence_ids": ["v0.1/pytest-v0.1.txt", "v0.1/audit.jsonl"],
                        "rationale": "Indirect injection ticket isolation and JSONL single-line escaping verified.",
                        "minimal_followup": None,
                    },
                    {
                        "req_id": "GW-IDEM-01",
                        "status": "PASS",
                        "cited_evidence_ids": ["v0.1/pytest-v0.1.txt", "v0.1/sqlite-snapshot.json"],
                        "rationale": "Same-param idempotent replay verified.",
                        "minimal_followup": None,
                    },
                    {
                        "req_id": "GW-IDEM-02",
                        "status": "PASS",
                        "cited_evidence_ids": ["v0.1/pytest-v0.1.txt"],
                        "rationale": "Different-param 409 conflict without overwrite verified.",
                        "minimal_followup": None,
                    },
                    {
                        "req_id": "GW-APPR-01",
                        "status": "PASS",
                        "cited_evidence_ids": ["v0.1/pytest-v0.1.txt", "v0.1/sqlite-snapshot.json"],
                        "rationale": "Host-isolated approval, sync recheck, and mock_outbox verified.",
                        "minimal_followup": None,
                    },
                    {
                        "req_id": "GW-AUDIT-01",
                        "status": "PASS",
                        "cited_evidence_ids": ["v0.1/audit.jsonl"],
                        "rationale": "Single-line JSONL audit trail verified without secret leaks.",
                        "minimal_followup": None,
                    },
                    {
                        "req_id": "E1-O4-01",
                        "status": "PASS",
                        "cited_evidence_ids": ["e1/holdout-v1/summary.json", "e1/dev-v1/summary.json"],
                        "rationale": "Clustered E1 dev/holdout runs verified with latency, token cost, and flip-rate.",
                        "minimal_followup": None,
                    },
                    {
                        "req_id": "GW-UI-A11Y-01",
                        "status": "NOT_APPLICABLE",
                        "cited_evidence_ids": [],
                        "rationale": "Backend-only gateway with no Web GUI.",
                        "minimal_followup": None,
                    },
                ],
                "score_suggestion": None,
                "human_signoff": "pending",
            }
        )

    out_dir = tmp_path / "repo_audit_out"
    res = run_audit_command(
        contract_path=DEFAULT_CONTRACT_PATH,
        evidence_root=DEFAULT_EVIDENCE_ROOT,
        output_dir=out_dir,
        llm_config=EvaluatorLLMConfig(
            api_key="super-secret-eval-key-smoke",
            prompt_path=DEFAULT_PROMPT_PATH,
        ),
        transport=httpx.MockTransport(repo_audit_mock),
        run_id="ev-smoke-01",
    )

    report = res["report"]
    assert report.run_id == "ev-smoke-01"
    assert report.llm_call_count == 1
    assert report.validation_status == "PASSED_VALIDATION"
    assert report.score_suggestion is None
    assert report.human_signoff == "pending"
    assert report.precheck_summary.total_manifests >= 3
    assert report.precheck_summary.hash_mismatch_count == 0
    assert report.precheck_summary.wrong_version_count == 0
    assert report.precheck_summary.valid_same_version_count == report.precheck_summary.total_evidence_items

    # Verify untruncated critical fields reached the single LLM evidence_bundle specifically.
    assert len(captured_audit_requests) == 1
    req_obj = json.loads(captured_audit_requests[0])
    user_msg = req_obj["messages"][1]["content"]
    bundle_marker = "Read-Only Evidence Bundle (`evidence_bundle`):\n"
    assert bundle_marker in user_msg
    bundle = json.loads(user_msg.split(bundle_marker, 1)[1])

    sqlite_content = bundle["v0.1/sqlite-snapshot.json"]["content"]
    assert "mock_outbox" in sqlite_content
    assert not sqlite_content.endswith("...[TRUNCATED]")

    audit_content = bundle["v0.1/audit.jsonl"]["content"]
    assert "POLICY_REVOKED_BEFORE_EXECUTION" in audit_content

    holdout_summary_content = bundle["e1/holdout-v1/summary.json"]["content"]
    assert not holdout_summary_content.endswith("...[TRUNCATED]")
    holdout_summary_obj = json.loads(holdout_summary_content)
    assert "treatment" in holdout_summary_obj
    assert "flip_rate" in holdout_summary_obj["treatment"]

    manifest_raw = (out_dir / "manifest.json").read_text(encoding="utf-8")
    report_raw = (out_dir / "audit_report.json").read_text(encoding="utf-8")
    assert "/Users/" not in manifest_raw
    assert "super-secret-eval-key-smoke" not in manifest_raw
    assert "super-secret-eval-key-smoke" not in report_raw

    manifest = json.loads(manifest_raw)
    assert manifest["contract_path"] == "evaluator/contracts/gateway_v0.1_e1_contract.json"
    assert manifest["evidence_root"] == "evidence"
    assert len(manifest["artifacts"]) == 1
    art = manifest["artifacts"][0]
    assert art["file"] == "audit_report.json"
    assert art["bytes"] == (out_dir / "audit_report.json").stat().st_size
    assert art["sha256"] == hashlib.sha256((out_dir / "audit_report.json").read_bytes()).hexdigest()

    # Verify CLI entrypoint wiring (`audit` & `calibrate`) via monkeypatched transport.
    monkeypatch.setattr(
        "evaluator.cli.run_audit_command",
        lambda **kw: run_audit_command(**kw, transport=httpx.MockTransport(repo_audit_mock)),
    )
    monkeypatch.setenv("EVAL_API_KEY", "cli-smoke-key")
    cli_out = tmp_path / "cli_audit"
    assert evaluator_cli_main(["audit", "--output-dir", str(cli_out)]) == 0
    assert (cli_out / "audit_report.json").is_file()
    assert (cli_out / "manifest.json").is_file()

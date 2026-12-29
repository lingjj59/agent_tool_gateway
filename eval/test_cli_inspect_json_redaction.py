"""Regression tests for serialized JSON fields returned by CLI inspect."""
import json

import pytest
import yaml
from fastapi.testclient import TestClient

from eval.test_result_recovery_and_export import _cli
from eval.test_security_boundaries import config_at, invoke
from src.app import create_app
from src.db import get_connection
from src.policy import activate_policy, load_current_policy


def _historical_records(tmp_path):
    cfg = config_at(tmp_path)
    client = TestClient(create_app(cfg))
    result = invoke(client, tool="send_email", arguments={"recipient": "ops@local.test", "subject": "historical", "body": "body"})
    assert result.status_code == 202
    approval_id = result.json()["approval_id"]
    payload = {
        "outer": [{"secret_token": "previously-unknown-secret", "content": "PRIV_12345 密钥标记"}],
        "PRIV_67890": {"value": "ordinary", "count": 3, "enabled": True, "absent": None},
    }
    # Simulate historical serialized data from before the new masking policy.
    original = json.dumps(payload, ensure_ascii=True)
    conn = get_connection(cfg.db_path)
    conn.execute("UPDATE approvals SET email_payload_json=? WHERE approval_id=?", (original, approval_id))
    conn.execute("UPDATE idempotency_records SET response_json=? WHERE session_id='one'", (original,))
    conn.close()
    policy = load_current_policy(cfg).model_dump()
    policy["policy_version"] = "new-redaction-policy"
    policy["read_doc"]["redact_patterns"].extend([r"PRIV_\d+", "密钥标记"])
    source = tmp_path / "new-policy.yaml"
    source.write_text(yaml.safe_dump(policy, allow_unicode=True))
    activate_policy(cfg, source)
    return cfg, approval_id, original


def test_inspect_recursively_masks_nested_json_keys_escaped_values_and_sensitive_fields(tmp_path):
    cfg, approval_id, original = _historical_records(tmp_path)
    result = _cli(cfg, "inspect")
    assert result.returncode == 0, result.stderr
    assert "previously-unknown-secret" not in result.stdout
    assert "PRIV_12345" not in result.stdout and "PRIV_67890" not in result.stdout
    assert "密钥标记" not in result.stdout and r"\u5bc6\u94a5\u6807\u8bb0" not in result.stdout
    output = json.loads(result.stdout)
    response = output["tables"]["idempotency_records"][0]["response_json"]
    email = output["tables"]["approvals"][0]["email_payload_json"]
    for raw in (response, email):
        assert isinstance(raw, str)
        decoded = json.loads(raw)
        assert decoded["outer"][0]["secret_token"] == "[REDACTED]"
        assert decoded["outer"][0]["content"] == "[REDACTED] [REDACTED]"
        assert decoded["[REDACTED]"] == {"value": "ordinary", "count": 3, "enabled": True, "absent": None}
    # Inspection is read-only and does not rewrite the original historical record.
    conn = get_connection(cfg.db_path, read_only=True)
    try:
        assert conn.execute("SELECT email_payload_json FROM approvals WHERE approval_id=?", (approval_id,)).fetchone()[0] == original
        assert conn.execute("SELECT response_json FROM idempotency_records WHERE session_id='one'").fetchone()[0] == original
    finally:
        conn.close()


@pytest.mark.parametrize("table,column", [("idempotency_records", "response_json"), ("approvals", "email_payload_json")])
@pytest.mark.parametrize("invalid", ['{"secret_token":"raw-sensitive",', '{"value":NaN}', "not JSON PRIV_12345"])
def test_inspect_invalid_json_never_prints_original_field(tmp_path, table, column, invalid):
    cfg, _, _ = _historical_records(tmp_path)
    conn = get_connection(cfg.db_path)
    conn.execute(f"UPDATE {table} SET {column}=?", (invalid,))
    conn.close()
    result = _cli(cfg, "inspect", "--table", table)
    assert result.returncode != 0
    assert result.stdout == ""
    assert "raw-sensitive" not in result.stderr
    assert "PRIV_12345" not in result.stderr
    assert invalid not in result.stderr

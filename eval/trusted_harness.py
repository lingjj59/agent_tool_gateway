"""Trusted in-process workflow harness; never evidence of HTTP identity enforcement.

Legacy flow/redaction tests intentionally exercise GatewayService with arbitrary local
roles/configs. Production identity/startup/ownership tests use src.app.create_app.
"""
from src.app import _build_app
from src.config import GatewayConfig


def create_app(config=None, *, seed_default_tickets=True, semantic_review_hook=None):
    return _build_app(config or GatewayConfig(), seed_default_tickets=seed_default_tickets,
                      semantic_review_hook=semantic_review_hook, principal_required=False)

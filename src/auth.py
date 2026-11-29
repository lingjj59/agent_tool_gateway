"""Role and tool authorization checks backed by declarative YAML policy."""

from __future__ import annotations

from src.policy import GatewayPolicy, RolePolicy


class AuthorizationError(PermissionError):
    """Raised when a role is unknown or not permitted to invoke a tool."""

    def __init__(self, error_code: str, reason: str) -> None:
        super().__init__(reason)
        self.error_code = error_code
        self.reason = reason


def authorize_tool_call(policy: GatewayPolicy, role: str, tool_name: str) -> RolePolicy:
    """Validate that `role` exists in policy and is allowed to invoke `tool_name`."""
    role_policy = policy.roles.get(role)  # type: ignore[arg-type]
    if role_policy is None:
        raise AuthorizationError(
            "UNAUTHORIZED_ROLE",
            f"role {role!r} is not authorized in policy {policy.policy_version}",
        )

    if tool_name not in role_policy.allowed_tools:
        raise AuthorizationError(
            "UNAUTHORIZED_TOOL",
            f"role {role!r} is not allowed to invoke tool {tool_name!r}",
        )

    return role_policy

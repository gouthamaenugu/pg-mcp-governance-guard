import logging
import sys

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations

from .catalog import Denied
from .models import METHODS
from .parser import normalize
from .policy import decision, evaluate, make_input


def authorize(config, method, sql, role, cluster):
    try:
        ir = normalize(sql, METHODS[method], config.catalog_snapshot)
    except Denied as exc:
        return None, decision("1", [str(exc)])
    verdict = evaluate(make_input(config, method, role, cluster, ir))
    return ir, verdict


class Guard:
    def __init__(self, config, audit, executor=None, cluster_alias="postgres"):
        self.config = config
        self.audit = audit
        self.executor = executor
        self.cluster_alias = cluster_alias

    def call(
        self,
        method,
        *,
        sql=None,
        principal=None,
        tool_id=None,
        role=None,
        cluster="postgres",
        path=None,
    ):
        config = self.config
        auth, outcome = "DENY", "NOT_RUN"
        try:
            if principal is not None and principal != config.session_principal:
                raise Denied("principal_mismatch")
            if tool_id is not None and tool_id != method:
                raise Denied("tool_mismatch")
            if method not in config.allowed_tools or method not in METHODS:
                raise Denied("tool_not_allowed")
            if path is not None:
                raise Denied("audit_path_override")
            if method == "list_authorized_tools":
                auth = "ALLOW"
                result = {"tools": sorted(config.allowed_tools)}
            elif method == "verify_audit_log":
                auth = "ALLOW"
                result = self.audit.verify()
            else:
                if cluster not in config.allowed_clusters or cluster != self.cluster_alias:
                    raise Denied("cluster_not_allowed")
                if role is None and len(config.allowed_roles) == 1:
                    role = next(iter(config.allowed_roles))
                if role not in config.allowed_roles:
                    raise Denied("role_not_allowed")
                ir, verdict = authorize(config, method, sql, role, cluster)
                if verdict["decision"] != "ALLOW":
                    raise Denied(verdict["reason_code"])
                auth = "ALLOW"
                if self.executor is None:
                    raise Denied("DB_UNCONFIGURED")
                result = self.executor.execute(ir, role)
                result["decision_sha256"] = verdict["decision_sha256"]
            outcome = "SUCCESS"
        except Denied as exc:
            if auth == "ALLOW":
                outcome = str(exc)
            raise
        except Exception:  # noqa: BLE001 -- sanitize driver and adapter failures at the MCP boundary
            outcome = "INTERNAL_ERROR"
            raise Denied(outcome) from None
        finally:
            self.audit.append(
                principal=config.session_principal,
                method=method if method in METHODS else "unknown",
                request=[sql, principal, tool_id, role, cluster, path],
                auth_decision=auth,
                exec_outcome=outcome,
            )
        return result


def serve(guard):
    logging.basicConfig(stream=sys.stderr, level=logging.WARNING)
    app = MCPServer("pg-mcp-governance-guard", log_level="WARNING")

    def dispatch(method, **arguments):
        try:
            return guard.call(method, **arguments)
        except Denied as exc:
            raise ToolError(str(exc)) from None

    @app.tool(
        annotations=ToolAnnotations(
            title="Run Governed Read Query",
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=False,
        )
    )
    def run_governed_query(
        sql: str,
        principal: str | None = None,
        tool_id: str | None = None,
        role: str | None = None,
        cluster: str = "postgres",
    ) -> dict:
        """Execute an authorized, bounded read query."""
        return dispatch(
            "run_governed_query",
            sql=sql,
            principal=principal,
            tool_id=tool_id,
            role=role,
            cluster=cluster,
        )

    @app.tool(
        annotations=ToolAnnotations(
            title="Explain Query Plan",
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=False,
        )
    )
    def explain_query_plan(
        sql: str,
        principal: str | None = None,
        tool_id: str | None = None,
        role: str | None = None,
        cluster: str = "postgres",
    ) -> dict:
        """Return the JSON plan for an authorized select."""
        return dispatch(
            "explain_query_plan",
            sql=sql,
            principal=principal,
            tool_id=tool_id,
            role=role,
            cluster=cluster,
        )

    @app.tool(
        annotations=ToolAnnotations(
            title="List Authorized Tools",
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=False,
        )
    )
    def list_authorized_tools(principal: str | None = None, tool_id: str | None = None) -> dict:
        """List methods authorized for the bound principal."""
        return dispatch("list_authorized_tools", principal=principal, tool_id=tool_id)

    @app.tool(
        annotations=ToolAnnotations(
            title="Verify Audit Log",
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=False,
        )
    )
    def verify_audit_log(
        principal: str | None = None, tool_id: str | None = None, path: str | None = None
    ) -> dict:
        """Verify the server-configured audit log and checkpoint."""
        return dispatch("verify_audit_log", principal=principal, tool_id=tool_id, path=path)

    app.run(transport="stdio")

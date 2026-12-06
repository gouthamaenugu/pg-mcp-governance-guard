from dataclasses import dataclass
from types import MappingProxyType

from .catalog import FIXTURE_CATALOG, CatalogSnapshot, Denied

METHODS = MappingProxyType(
    {
        "run_governed_query": "ReadOnly",
        "explain_query_plan": "PlanOnly",
        "list_authorized_tools": "MetadataRead",
        "verify_audit_log": "AuditRead",
    }
)
ROLE_TABLES = MappingProxyType(
    {
        "role_support_ro": frozenset({"app_public.orders"}),
        "role_analyst_ro": frozenset({"app_public.orders", "app_public.order_metrics"}),
    }
)


@dataclass(frozen=True)
class PolicyConfig:
    session_principal: str
    allowed_roles: frozenset[str]
    allowed_clusters: frozenset[str]
    allowed_tools: frozenset[str]
    catalog_snapshot: CatalogSnapshot

    def __post_init__(self):
        for key in ("allowed_roles", "allowed_clusters", "allowed_tools"):
            object.__setattr__(self, key, frozenset(getattr(self, key)))
        if (
            not self.session_principal
            or not self.allowed_roles <= ROLE_TABLES.keys()
            or not self.allowed_tools <= METHODS.keys()
            or not self.allowed_clusters
        ):
            raise Denied("invalid_policy")

    @classmethod
    def fixture(cls, principal, snapshot=FIXTURE_CATALOG):
        role = {"support": "role_support_ro", "analyst": "role_analyst_ro"}.get(principal)
        if role is None:
            raise Denied("unknown_principal")
        return cls(
            principal, frozenset([role]), frozenset(["postgres"]), frozenset(METHODS), snapshot
        )


@dataclass(frozen=True)
class NormalizedIR:
    capability: str
    canonical_select: str
    relations: tuple[str, ...]
    output_columns: tuple[tuple[str, str], ...]
    catalog_revision: str
    stmt_kind: str = "Select"
    explain_options: tuple[str, ...] = ()

    @property
    def sql(self):
        if self.capability == "PlanOnly":
            return "EXPLAIN (FORMAT JSON) " + self.canonical_select
        return self.canonical_select

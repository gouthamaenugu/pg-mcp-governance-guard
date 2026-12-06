"""Immutable, ordered column metadata for a server-approved database."""

import hashlib
import json
import re
from dataclasses import asdict, dataclass

APPROVED_BUILTIN_TYPES = frozenset(
    ["int2", "int4", "int8", "numeric", "text", "varchar", "bool", "date", "timestamptz", "uuid"]
)


def canonical(value):
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("ascii")


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


class Denied(ValueError):
    """Only stable reason codes cross the trust boundary."""


@dataclass(frozen=True)
class Relation:
    name: str
    columns: tuple[tuple[str, str], ...]
    relkind: str = "r"
    relispartition: bool = False
    inherits: int = 0
    relrowsecurity: bool = False
    # Includes relation identity, owner, attribute and policy metadata from PG18.
    fingerprint: str = ""

    def __post_init__(self):
        object.__setattr__(self, "columns", tuple(map(tuple, self.columns)))
        if not re.fullmatch(r"[a-z_][a-z0-9_]*\.[a-z_][a-z0-9_]*", self.name):
            raise Denied("invalid_relation")
        if (
            self.relkind != "r"
            or self.relispartition is not False
            or type(self.inherits) is not int
            or self.inherits != 0
            or self.relrowsecurity is not False
        ):
            raise Denied("unsafe_relation")
        if not self.columns or any(t not in APPROVED_BUILTIN_TYPES for _, t in self.columns):
            raise Denied("unsafe_column_type")
        if len(dict(self.columns)) != len(self.columns):
            raise Denied("duplicate_column")


@dataclass(frozen=True)
class CatalogSnapshot:
    relations: tuple[Relation, ...]

    def __post_init__(self):
        object.__setattr__(self, "relations", tuple(self.relations))
        if len({r.name for r in self.relations}) != len(self.relations):
            raise Denied("duplicate_relation")

    @property
    def catalog_revision(self):
        return digest([asdict(r) for r in sorted(self.relations, key=lambda r: r.name)])

    def resolve(self, name):
        for relation in self.relations:
            if relation.name == name:
                return relation
        raise Denied("unknown_relation")

    def dump(self):
        return {
            "catalog_revision": self.catalog_revision,
            "relations": [asdict(r) for r in self.relations],
        }

    @classmethod
    def load(cls, data):
        snapshot = cls(
            tuple(
                Relation(**{**r, "columns": tuple(map(tuple, r["columns"]))})
                for r in data["relations"]
            )
        )
        if data["catalog_revision"] != snapshot.catalog_revision:
            raise Denied("invalid_catalog_revision")
        return snapshot


FIXTURE_CATALOG = CatalogSnapshot(
    (
        Relation(
            "app_public.orders", (("id", "int4"), ("customer", "text"), ("amount", "numeric"))
        ),
        Relation("app_public.order_metrics", (("id", "int4"), ("total", "numeric"))),
        Relation("restricted.secrets", (("id", "int4"), ("secret", "text"))),
    )
)

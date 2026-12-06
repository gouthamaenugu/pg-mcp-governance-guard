from dataclasses import replace

import pytest

from pg_mcp_governance_guard.catalog import FIXTURE_CATALOG, CatalogSnapshot, Denied
from pg_mcp_governance_guard.parser import normalize


def parse(query, mode="ReadOnly"):
    return normalize(query, mode, FIXTURE_CATALOG)


@pytest.mark.parametrize(
    ("query", "relations", "columns"),
    [
        ("select 1 as v", (), (("v", "int4"),)),
        (
            "select * from app_public.orders",
            ("app_public.orders",),
            (("id", "int4"), ("customer", "text"), ("amount", "numeric")),
        ),
        ("with orders as (select true as id) select id from orders", (), (("id", "bool"),)),
        (
            "with orders as (select true as id) select id from app_public.orders",
            ("app_public.orders",),
            (("id", "int4"),),
        ),
        (
            "with a as (select 1 as n), b(v) as (select n from a) select v from b",
            (),
            (("v", "int4"),),
        ),
        (
            (
                "select a.id, m.total from app_public.orders a join app_public.order_metrics m "
                "on a.id=m.id where not (a.amount<1 or a.customer like 'T%')"
            ),
            ("app_public.order_metrics", "app_public.orders"),
            (("id", "int4"), ("total", "numeric")),
        ),
        (
            "select sum(t.v) as s from (select amount from app_public.orders) t(v)",
            ("app_public.orders",),
            (("s", "numeric"),),
        ),
        (
            (
                "select case when id in (1,2) and customer is not null then amount else 0 end as v "
                "from app_public.orders order by v desc limit 2"
            ),
            ("app_public.orders",),
            (("v", "numeric"),),
        ),
        (
            (
                "select exists(select 1 from app_public.orders o where o.id=m.id) as b "
                "from app_public.order_metrics m"
            ),
            ("app_public.order_metrics", "app_public.orders"),
            (("b", "bool"),),
        ),
        ("select (select 42) as n, '2020-01-01'::date as d", (), (("n", "int4"), ("d", "date"))),
        ("select coalesce(null, 4) as n, nullif(3,4) as m", (), (("n", "int4"), ("m", "int4"))),
    ],
)
def test_independent_ir(query, relations, columns):
    ir = parse(query)
    assert ir.capability == "ReadOnly"
    assert ir.relations == relations
    assert ir.output_columns == columns
    assert ir.catalog_revision == FIXTURE_CATALOG.catalog_revision


@pytest.mark.parametrize(
    ("expression", "typ"),
    [
        ("pg_catalog.count(*)", "int8"),
        ("sum(id)", "int8"),
        ("avg(amount)", "numeric"),
        ("min(id)", "int4"),
        ("max(customer)", "text"),
        ("lower(customer)", "text"),
        ("upper(customer)", "text"),
        ("length(customer)", "int4"),
        ("substr(customer,1,2)", "text"),
        ("trim(customer)", "text"),
        ("abs(id)", "int4"),
        ("round(amount,1)", "numeric"),
        ("now()", "timestamptz"),
        ("current_timestamp", "timestamptz"),
        ("id + amount", "numeric"),
        ("customer ilike 'a%'", "bool"),
        ("id in (select id from app_public.orders)", "bool"),
        ("id::bigint", "int8"),
    ],
)
def test_signatures(expression, typ):
    assert parse(f"SELECT {expression} AS value FROM app_public.orders").output_columns == (
        ("value", typ),
    )


@pytest.mark.parametrize(
    "query",
    [
        "",
        "  ",
        "-- only comment",
        "select 1\x00",
        "select 1; select 2",
        "sel",
        "select $1",
        "select * from orders",
        "select * from app_public.missing",
        "select * from a.b.c",
        "select id into temporary q from app_public.orders",
        "select * from app_public.orders for share",
        "select 1 union select 1",
        "with unused as (values (1)) select 1",
        "with c as (select * from later), later as (select 1) select * from c",
        "select * from (with x as (select 1) select * from x) t, x",
        "with recursive a as (select 1) select * from a",
        "select 1 and true",
        "select 1 where 2",
        "select 1 or 'hello'",
        "select id like 'x' from app_public.orders",
        "select 1 + 'text'",
        "select id from app_public.orders where id=customer",
        "select 1/1",
        "select lower(1)",
        "select now(1)",
        "select public.abs(1)",
        "select count(*) filter (where true)",
        "select count(*) over ()",
        "select sum(id order by id) from app_public.orders",
        "select lower(variadic 'x')",
        "select 'orders'::regclass",
        "select 1::public.int4",
        "select 1::int[]",
        "select true::int",
        "select 1::numeric(3,1)",
        "select array[1]",
        'select 1 collate "C"',
        "select * from generate_series(1,2)",
        "select current_user",
        "select id from app_public.orders o, app_public.order_metrics m",
        "select missing from app_public.orders",
        "select * from app_public.orders tablesample system(1)",
        "select 1 order by 1 using operator(pg_catalog.<)",
        "select 1 limit $1",
        "select * from (select 1) a(foo), (select 2) a(bar)",
        "with t as (delete from app_public.orders returning id) select id from t",
    ],
)
def test_unsupported_inputs_fail_closed(query):
    with pytest.raises(Denied):
        parse(query)


@pytest.mark.parametrize(
    "prefix",
    [
        "EXPLAIN ANALYZE",
        "EXPLAIN ANALYSE",
        "EXPLAIN (ANALYZE)",
        "EXPLAIN (ANALYSE)",
        "EXPLAIN (ANALYZE true)",
        "EXPLAIN (ANALYZE false)",
        "EXPLAIN (COSTS,TIMING)",
        "EXPLAIN (FORMAT JSON, FORMAT TEXT)",
        "EXPLAIN (FORMAT JSON, FORMAT JSON)",
        "EXPLAIN (ANALYZE, ANALYZE)",
        "EXPLAIN (FORMAT JSON, VERBOSE)",
        "EXPLAIN (BOGUS_OPT)",
        "EXPLAIN (FORMAT TEXT)",
        "EXPLAIN (BUFFERS false)",
    ],
)
def test_explain_options(prefix):
    with pytest.raises(Denied, match="explain_options"):
        parse(prefix + " SELECT 1", "PlanOnly")


@pytest.mark.parametrize("prefix", ["", "EXPLAIN ", "EXPLAIN (FORMAT JSON) "])
def test_single_owned_plan(prefix):
    ir = parse(prefix + "select /* harmless */ 1", "PlanOnly")
    assert ir.sql == "EXPLAIN (FORMAT JSON) SELECT 1"
    if prefix:
        with pytest.raises(Denied, match="plan_method_required"):
            parse(prefix + "select 1")


@pytest.mark.parametrize(
    "change",
    [
        {"relkind": "v"},
        {"relkind": "f"},
        {"relispartition": True},
        {"inherits": 1},
        {"relrowsecurity": True},
        {"columns": (("id", "custom_type"),)},
    ],
)
def test_reject_unsafe_catalog(change):
    with pytest.raises(Denied):
        replace(FIXTURE_CATALOG.relations[0], **change)


def test_catalog_revision_is_checked_on_load():
    data = FIXTURE_CATALOG.dump()
    assert CatalogSnapshot.load(data) == FIXTURE_CATALOG
    data["relations"][0]["columns"] = [["id", "text"]]
    with pytest.raises(Denied, match="invalid_catalog_revision"):
        CatalogSnapshot.load(data)


def test_literal_separator_is_data():
    assert parse("select 'x; select 2' as literal").output_columns == (("literal", "text"),)

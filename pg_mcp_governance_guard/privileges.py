"""Dedicated PG18 fixture and exact manifest verification."""

import psycopg
from psycopg import sql

from .catalog import FIXTURE_CATALOG, Denied
from .models import ROLE_TABLES

OWNER = "mcp_fixture_owner"
AUTH = "mcp_authenticator"
ROLES = (OWNER, AUTH, *ROLE_TABLES)
SCHEMAS = {"app_public", "restricted"}
TABLES = {r.name for r in FIXTURE_CATALOG.relations}
USER_SCHEMA = """n.nspname NOT IN ('information_schema', 'pg_catalog')
                 AND n.nspname !~ '^pg_(temp|toast)'"""


def check(ok):
    if not ok:
        raise Denied("PRIVILEGE_MANIFEST_MISMATCH")


def pg18(conn):
    check(conn.info.server_version // 10000 == 18)
    check(conn.execute("SELECT current_database()").fetchone() == ("postgres",))


def verify_privileges(conn):
    pg18(conn)
    roles = conn.execute(
        """
        SELECT rolname, rolcanlogin, rolsuper, rolcreatedb, rolcreaterole, rolinherit,
               rolreplication, rolbypassrls, rolconfig
        FROM pg_catalog.pg_roles WHERE rolname = ANY(%s)
    """,
        (list(ROLES),),
    ).fetchall()
    check(len(roles) == len(ROLES))
    for name, login, *flags in roles:
        check(login == (name == AUTH) and not any(flags))

    edges = conn.execute(
        """
        SELECT m.rolname, r.rolname, a.inherit_option, a.set_option, a.admin_option
        FROM pg_catalog.pg_auth_members a
        JOIN pg_catalog.pg_roles m ON m.oid=a.member
        JOIN pg_catalog.pg_roles r ON r.oid=a.roleid
        WHERE NOT (m.oid < 16384 AND r.oid < 16384 AND m.rolname='pg_monitor'
                   AND r.rolname IN ('pg_read_all_settings','pg_read_all_stats','pg_stat_scan_tables'))
    """
    ).fetchall()
    check(sorted(edges) == sorted((AUTH, r, False, True, False) for r in ROLE_TABLES))

    # Shared dependencies also catch ownership of functions, databases, types and objects
    # outside either managed schema. Fixture tables have no independently owned sequences.
    owners = conn.execute(
        """
        SELECT r.rolname, d.dbid, d.classid::regclass::text, d.objid
        FROM pg_catalog.pg_shdepend d JOIN pg_catalog.pg_roles r ON r.oid=d.refobjid
        WHERE d.refclassid='pg_catalog.pg_authid'::regclass AND d.deptype='o'
          AND r.rolname=ANY(%s)
    """,
        (list(ROLES),),
    ).fetchall()
    (dbid,) = conn.execute(
        "SELECT oid FROM pg_database WHERE datname=current_database()"
    ).fetchone()
    schemas = conn.execute(f"""
        SELECT n.oid, n.nspname, pg_catalog.pg_get_userbyid(n.nspowner)
        FROM pg_catalog.pg_namespace n WHERE {USER_SCHEMA}
    """).fetchall()
    rels = conn.execute(f"""
        SELECT c.oid, n.nspname || '.' || c.relname, pg_catalog.pg_get_userbyid(c.relowner),
               c.relkind
        FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
        WHERE {USER_SCHEMA} AND c.relkind IN ('r','v','m','p','f','S')
    """).fetchall()
    owned_schemas = {
        (OWNER, dbid, "pg_namespace", oid)
        for oid, name, owner in schemas
        if name in SCHEMAS and owner == OWNER
    }
    owned_rels = {
        (OWNER, dbid, "pg_class", oid)
        for oid, name, owner, kind in rels
        if name in TABLES and owner == OWNER and kind == "r"
    }
    check(len(owned_schemas) == len(SCHEMAS) and len(owned_rels) == len(TABLES))
    check(all(name in TABLES for _, name, _, _ in rels if name.split(".", 1)[0] in SCHEMAS))
    check(set(owners) == owned_schemas | owned_rels)

    # Explicit ACL dependencies include objects outside the relation/schema catalogs
    # (e.g. functions, tablespaces, default ACLs, or another database).
    direct = conn.execute(
        """
        SELECT r.rolname, d.dbid, d.classid::regclass::text, d.objid, d.objsubid
        FROM pg_shdepend d JOIN pg_roles r ON r.oid=d.refobjid
        WHERE d.refclassid='pg_authid'::regclass AND d.deptype='a'
          AND r.rolname=ANY(%s)
    """,
        (list(ROLES),),
    ).fetchall()
    allowed_acl = {(AUTH, 0, "pg_database", dbid, 0)}
    for role, tables in ROLE_TABLES.items():
        allowed_acl.update(
            (role, dbid, "pg_namespace", oid, 0) for oid, name, _ in schemas if name == "app_public"
        )
        allowed_acl.update(
            (role, dbid, "pg_class", oid, 0) for oid, name, _, _ in rels if name in tables
        )
    check(set(direct) == allowed_acl)

    # Check both effective privileges and ACL grant options. PUBLIC is grantee OID zero.
    for role in (AUTH, *ROLE_TABLES, "public"):
        for priv in ("CONNECT", "TEMP", "CREATE"):
            (value,) = conn.execute(
                "SELECT has_database_privilege(%s,current_database(),%s)", (role, priv)
            ).fetchone()
            check(value == (role == AUTH and priv == "CONNECT"))
        for oid, name, _ in schemas:
            for priv in ("USAGE", "CREATE"):
                (value,) = conn.execute(
                    "SELECT has_schema_privilege(%s,%s::oid,%s)", (role, oid, priv)
                ).fetchone()
                check(value == (role in ROLE_TABLES and name == "app_public" and priv == "USAGE"))
        for oid, name, _, kind in rels:
            privileges = (
                ("USAGE", "SELECT", "UPDATE")
                if kind == "S"
                else (
                    "SELECT",
                    "INSERT",
                    "UPDATE",
                    "DELETE",
                    "TRUNCATE",
                    "REFERENCES",
                    "TRIGGER",
                    "MAINTAIN",
                )
            )
            for priv in privileges:
                fn = "has_sequence_privilege" if kind == "S" else "has_table_privilege"
                (value,) = conn.execute(f"SELECT {fn}(%s,%s::oid,%s)", (role, oid, priv)).fetchone()
                check(value == (priv == "SELECT" and name in ROLE_TABLES.get(role, ())))
    acl = conn.execute(
        f"""
        WITH objects AS (
          SELECT datacl AS acl, false AS managed, datdba AS owner FROM pg_database
           WHERE datname=current_database()
          UNION ALL SELECT n.nspacl, n.nspname IN ('app_public','restricted'), n.nspowner
           FROM pg_namespace n WHERE {USER_SCHEMA}
          UNION ALL SELECT c.relacl, n.nspname IN ('app_public','restricted'), c.relowner
           FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE {USER_SCHEMA}
        )
        SELECT EXISTS (SELECT FROM objects o, aclexplode(o.acl) a
          WHERE a.grantee <> o.owner AND (
            (a.is_grantable AND (a.grantee=0 OR pg_get_userbyid(a.grantee)=ANY(%s)))
            OR (managed AND pg_get_userbyid(a.grantee) <> ALL(%s))))
        OR EXISTS (SELECT FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid
          JOIN pg_namespace n ON n.oid=c.relnamespace, aclexplode(a.attacl) x
          WHERE {USER_SCHEMA} AND (x.grantee=0 OR pg_get_userbyid(x.grantee)=ANY(%s)
                OR n.nspname IN ('app_public','restricted')))
    """,
        (list(ROLES), list(ROLE_TABLES), list(ROLES)),
    ).fetchone()
    check(acl == (False,))
    return True


def init_fixture(dsn, password=None):
    # This command is explicitly for a dedicated disposable postgres database.
    with psycopg.connect(dsn) as conn:
        pg18(conn)
        conn.execute("SELECT pg_advisory_xact_lock(518018)")
        (exists,) = conn.execute(
            "SELECT EXISTS (SELECT FROM pg_roles WHERE rolname=ANY(%s))", (list(ROLES),)
        ).fetchone()
        if not exists:
            for role in ROLES:
                login = sql.SQL("LOGIN") if role == AUTH else sql.SQL("NOLOGIN")
                conn.execute(
                    sql.SQL(
                        "CREATE ROLE {} {} NOSUPERUSER NOCREATEDB NOCREATEROLE "
                        "NOINHERIT NOREPLICATION NOBYPASSRLS"
                    ).format(sql.Identifier(role), login)
                )
            if password:
                conn.execute(
                    sql.SQL("ALTER ROLE mcp_authenticator PASSWORD {}").format(
                        sql.Literal(password)
                    )
                )
            conn.execute("REVOKE ALL ON DATABASE postgres FROM PUBLIC")
            conn.execute("GRANT CONNECT ON DATABASE postgres TO mcp_authenticator")
            conn.execute("REVOKE ALL ON SCHEMA public FROM PUBLIC")
            for role in ROLE_TABLES:
                conn.execute(
                    sql.SQL(
                        "GRANT {} TO mcp_authenticator WITH INHERIT FALSE, SET TRUE, ADMIN FALSE"
                    ).format(sql.Identifier(role))
                )
            # Schema creation requires database CREATE. Create schemas as admin with AUTHORIZATION.
            for schema in sorted(SCHEMAS):
                conn.execute(
                    sql.SQL("CREATE SCHEMA {} AUTHORIZATION mcp_fixture_owner").format(
                        sql.Identifier(schema)
                    )
                )
            conn.execute("SET LOCAL ROLE mcp_fixture_owner")
            for rel in FIXTURE_CATALOG.relations:
                cols = sql.SQL(", ").join(
                    sql.SQL("{} {}").format(sql.Identifier(c), sql.Identifier("pg_catalog", t))
                    for c, t in rel.columns
                )
                conn.execute(
                    sql.SQL("CREATE TABLE {} ({})").format(
                        sql.Identifier(*rel.name.split(".")), cols
                    )
                )
            conn.execute("INSERT INTO app_public.orders VALUES (1,'Ada',12.50),(2,'Lin',7.00)")
            conn.execute("INSERT INTO app_public.order_metrics VALUES (1,19.50)")
            conn.execute("INSERT INTO restricted.secrets VALUES (1,'fixture')")
            for role, tables in ROLE_TABLES.items():
                conn.execute(
                    sql.SQL("GRANT USAGE ON SCHEMA app_public TO {}").format(sql.Identifier(role))
                )
                for table in tables:
                    conn.execute(
                        sql.SQL("GRANT SELECT ON {} TO {}").format(
                            sql.Identifier(*table.split(".")), sql.Identifier(role)
                        )
                    )
            conn.execute("RESET ROLE")
        verify_privileges(conn)
        from .executor import read_snapshot

        return read_snapshot(conn, TABLES)

"""Positive grammar over the pinned PG18 raw parse tree. No SQL text classifier."""

from pglast import ast, get_postgresql_version, parse_sql
from pglast.parser import ParseError
from pglast.stream import RawStream

from .catalog import APPROVED_BUILTIN_TYPES, Denied
from .models import NormalizedIR

NUMERIC = ("int2", "int4", "int8", "numeric")
TEXT = {"text", "varchar"}
COMPARE = {"=", "<>", "<", "<=", ">", ">="}
VETTED_SAFE_FUNCTIONS = frozenset(
    [
        "count",
        "sum",
        "avg",
        "min",
        "max",
        "coalesce",
        "nullif",
        "lower",
        "upper",
        "length",
        "substr",
        "trim",
        "abs",
        "round",
        "now",
        "current_timestamp",
    ]
)


def require(ok, reason="unsupported_ast"):
    if not ok:
        raise Denied(reason)


def strings(nodes):
    require(all(isinstance(n, ast.String) for n in nodes))
    return tuple(n.sval for n in nodes)


def fields(node, allowed):
    # Every unconsumed populated field (including a new child node) fails closed.
    for key in node:
        if key not in allowed and key != "location":
            require(getattr(node, key) is None)


def common(types):
    known = set(types) - {"null"}
    if not known:
        return "null"
    if len(known) == 1:
        return next(iter(known))
    if known <= set(NUMERIC):
        return max(known, key=NUMERIC.index)
    if known <= TEXT:
        return "text"
    raise Denied("type_signature")


def boolean(t):
    require(t in {"bool", "null"}, "boolean_required")


def alias_columns(cols, names):
    names = strings(names or ())
    require(len(names) <= len(cols))
    return tuple((names[i] if i < len(names) else n, t) for i, (n, t) in enumerate(cols))


class Normalizer:
    def __init__(self, snapshot):
        self.snapshot = snapshot
        self.relations = set()

    def source(self, node, ctes, scope, outer):
        if isinstance(node, ast.JoinExpr):
            fields(node, {"jointype", "isNatural", "larg", "rarg", "quals", "rtindex"})
            require(
                not node.isNatural
                and node.jointype.name in {"JOIN_INNER", "JOIN_LEFT", "JOIN_RIGHT", "JOIN_FULL"}
            )
            joined = {}
            self.source(node.larg, ctes, joined, outer)
            self.source(node.rarg, ctes, joined, outer)
            if node.quals:
                boolean(self.expr(node.quals, ctes, [joined, *outer]))
            require(scope.keys().isdisjoint(joined), "duplicate_alias")
            scope.update(joined)
            return
        if isinstance(node, ast.RangeVar):
            fields(node, {"schemaname", "relname", "inh", "relpersistence", "alias"})
            name = node.relname
            if node.schemaname is None:
                require(name in ctes, "unqualified_relation")
                cols = ctes[name]
            else:
                physical = self.snapshot.resolve(f"{node.schemaname}.{name}")
                self.relations.add(physical.name)
                # Scope execution to the approved heap even if a concurrent transaction
                # attaches an inheritance child after the catalog check.
                node.inh = False
                cols = physical.columns
        elif isinstance(node, ast.RangeSubselect):
            fields(node, {"lateral", "subquery", "alias"})
            require(not node.lateral and node.alias is not None)
            cols = self.select(node.subquery, ctes, outer)
            name = node.alias.aliasname
        else:
            raise Denied("unsupported_source")
        if node.alias:
            name = node.alias.aliasname
            cols = alias_columns(cols, node.alias.colnames)
        require(name not in scope, "duplicate_alias")
        scope[name] = cols

    def select(self, node, inherited, outer):
        require(isinstance(node, ast.SelectStmt), "select_required")
        fields(
            node,
            {
                "distinctClause",
                "targetList",
                "fromClause",
                "whereClause",
                "groupClause",
                "groupDistinct",
                "havingClause",
                "sortClause",
                "limitOffset",
                "limitCount",
                "limitOption",
                "withClause",
                "op",
                "all",
            },
        )
        require(node.op.name == "SETOP_NONE" and not node.all and not node.groupDistinct)
        require(node.distinctClause in (None, (None,)))
        require(node.limitOption.name in {"LIMIT_OPTION_DEFAULT", "LIMIT_OPTION_COUNT"})
        ctes = dict(inherited)
        if node.withClause:
            require(not node.withClause.recursive)
            local_names = set()
            for cte in node.withClause.ctes:
                fields(
                    cte,
                    {
                        "ctename",
                        "aliascolnames",
                        "ctematerialized",
                        "ctequery",
                        "cterecursive",
                        "cterefcount",
                    },
                )
                require(not cte.cterecursive and cte.ctename not in local_names)
                cols = self.select(cte.ctequery, ctes, outer)
                ctes[cte.ctename] = alias_columns(cols, cte.aliascolnames)
                local_names.add(cte.ctename)
        scope = {}
        for item in node.fromClause or ():
            self.source(item, ctes, scope, outer)
        scopes = [scope, *outer]

        def expr(n):
            return self.expr(n, ctes, scopes)

        for predicate in (node.whereClause, node.havingClause):
            if predicate:
                boolean(expr(predicate))
        for group in node.groupClause or ():
            expr(group)
        require(node.targetList)
        output = []
        for target in node.targetList:
            fields(target, {"name", "val"})
            val = target.val
            if isinstance(val, ast.ColumnRef) and isinstance(val.fields[-1], ast.A_Star):
                qualifier = strings(val.fields[:-1])
                require(len(qualifier) <= 1 and not target.name)
                if qualifier:
                    require(qualifier[0] in scope, "unknown_column")
                    output.extend(scope[qualifier[0]])
                else:
                    require(scope)
                    output.extend(col for cols in scope.values() for col in cols)
            else:
                label = target.name
                if not label and isinstance(val, ast.ColumnRef):
                    label = val.fields[-1].sval
                if not label and isinstance(val, ast.FuncCall):
                    label = val.funcname[-1].sval
                typ = expr(val)
                output.append((label or "?column?", "text" if typ == "null" else typ))
        for sort in node.sortClause or ():
            fields(sort, {"node", "sortby_dir", "sortby_nulls"})
            require(sort.sortby_dir.name != "SORTBY_USING")
            key = sort.node
            if isinstance(key, ast.ColumnRef) and len(key.fields) == 1:
                (label,) = strings(key.fields)
                matches = [t for n, t in output if n == label]
                if matches:
                    require(len(matches) == 1, "ambiguous_column")
                    continue
            expr(key)
        for bound in (node.limitOffset, node.limitCount):
            if bound:
                require(expr(bound) in NUMERIC[:3], "type_signature")
        return tuple(output)

    def expr(self, n, ctes, scopes):
        def expr(child):
            return self.expr(child, ctes, scopes)

        if isinstance(n, ast.A_Const):
            if n.isnull:
                return "null"
            for kind, typ in ((ast.Integer, "int4"), (ast.String, "text"), (ast.Boolean, "bool")):
                if isinstance(n.val, kind):
                    return typ
            if isinstance(n.val, ast.Float):
                raw = n.val.fval
                if raw.lstrip("-").isdigit() and len(raw) <= 20 and -(2**63) <= int(raw) < 2**63:
                    return "int8"
                return "numeric"
        if isinstance(n, ast.ColumnRef):
            parts = strings(n.fields)
            require(len(parts) in {1, 2}, "unknown_column")
            for scope in scopes:
                sources = scope.values() if len(parts) == 1 else [scope.get(parts[0], ())]
                matches = [t for cols in sources for name, t in cols if name == parts[-1]]
                if matches:
                    require(len(matches) == 1, "ambiguous_column")
                    return matches[0]
                if len(parts) == 2 and parts[0] in scope:
                    break
            raise Denied("unknown_column")
        if isinstance(n, ast.BoolExpr):
            require(n.boolop.name in {"AND_EXPR", "OR_EXPR", "NOT_EXPR"})
            for arg in n.args:
                boolean(expr(arg))
            return "bool"
        if isinstance(n, ast.A_Expr):
            (op,) = self.operator(n.name)
            kind = n.kind.name
            if n.lexpr is None and kind == "AEXPR_OP" and op in {"+", "-"}:
                typ = expr(n.rexpr)
                require(typ in NUMERIC, "operator_signature")
                return typ
            left = expr(n.lexpr)
            if kind == "AEXPR_IN":
                require(op in {"=", "<>"} and isinstance(n.rexpr, tuple))
                common([left, *(expr(a) for a in n.rexpr)])
                return "bool"
            right = expr(n.rexpr)
            typ = common([left, right])
            if kind == "AEXPR_NULLIF" and op == "=":
                return typ if left == "null" or typ == "numeric" else left
            if kind == "AEXPR_OP" and op in COMPARE:
                return "bool"
            if kind == "AEXPR_OP" and op in {"+", "-", "*"} and typ in NUMERIC:
                return typ
            if (kind == "AEXPR_LIKE" and op in {"~~", "!~~"}) or (
                kind == "AEXPR_ILIKE" and op in {"~~*", "!~~*"}
            ):
                require(typ in TEXT, "type_signature")
                return "bool"
            raise Denied("operator_signature")
        if isinstance(n, ast.NullTest):
            require(not n.argisrow)
            expr(n.arg)
            return "bool"
        if isinstance(n, ast.TypeCast):
            tn = n.typeName
            fields(tn, {"names", "setof", "pct_type", "typemod"})
            require(not tn.setof and not tn.pct_type and tn.typemod == -1)
            target = self.builtin(tn.names)
            require(target in APPROVED_BUILTIN_TYPES, "cast_denied")
            source = expr(n.arg)
            literal = isinstance(n.arg, ast.A_Const) and isinstance(n.arg.val, ast.String)
            if not literal:
                common([source, target])
            return target
        if isinstance(n, ast.CoalesceExpr):
            return common([expr(a) for a in n.args])
        if isinstance(n, ast.CaseExpr):
            base = expr(n.arg) if n.arg else None
            results = []
            for when in n.args:
                require(isinstance(when, ast.CaseWhen))
                condition = expr(when.expr)
                if base:
                    common([base, condition])
                else:
                    boolean(condition)
                results.append(expr(when.result))
            if n.defresult:
                results.append(expr(n.defresult))
            return common(results)
        if isinstance(n, ast.SubLink):
            cols = self.select(n.subselect, ctes, scopes)
            kind = n.subLinkType.name
            if kind == "EXISTS_SUBLINK" and not n.testexpr and not n.operName:
                return "bool"
            require(len(cols) == 1)
            typ = cols[0][1]
            if kind == "EXPR_SUBLINK" and not n.testexpr and not n.operName:
                return typ
            if kind in {"ANY_SUBLINK", "ALL_SUBLINK"}:
                require(not n.operName or self.operator(n.operName)[0] in COMPARE)
                common([expr(n.testexpr), typ])
                return "bool"
        if isinstance(n, ast.FuncCall):
            fields(
                n,
                {
                    "funcname",
                    "args",
                    "agg_within_group",
                    "agg_star",
                    "agg_distinct",
                    "func_variadic",
                    "funcformat",
                },
            )
            require(not (n.func_variadic or n.agg_within_group))
            name = self.builtin(n.funcname)
            if name == "btrim" and n.funcformat.name == "COERCE_SQL_SYNTAX":
                name = "trim"
            require(name in VETTED_SAFE_FUNCTIONS, "function_denied")
            args = tuple(expr(a) for a in (n.args or ()))
            if n.agg_star:
                require(name == "count" and not args)
                return "int8"
            require(not n.agg_distinct or name in {"count", "sum", "max", "min", "avg"})
            return self.function(name, args)
        if isinstance(n, ast.SQLValueFunction) and n.op.name == "SVFOP_CURRENT_TIMESTAMP":
            return "timestamptz"
        raise Denied("unsupported_expression")

    @staticmethod
    def builtin(names):
        parts = strings(names)
        require(
            len(parts) == 1 or (len(parts) == 2 and parts[0] == "pg_catalog"), "foreign_namespace"
        )
        return parts[-1]

    @staticmethod
    def operator(names):
        parts = strings(names)
        require(len(parts) == 1, "qualified_operator")
        return parts

    @staticmethod
    def function(name, args):
        if name == "now" and not args:
            return "timestamptz"
        if len(args) == 1:
            (t,) = args
            if name == "count":
                return "int8"
            if name in {"min", "max"} and t in (set(NUMERIC) | TEXT | {"date", "timestamptz"}):
                return "text" if t == "varchar" else t
            if name in {"sum", "avg", "round", "abs"} and t in NUMERIC:
                if name == "round":
                    require(t == "numeric", "function_signature")
                if name == "sum":
                    return "int8" if t in {"int2", "int4"} else "numeric"
                return t if name == "abs" else "numeric"
            if name in {"lower", "upper", "length", "trim"} and t in TEXT:
                return "int4" if name == "length" else "text"
        if name == "substr" and len(args) in {2, 3} and args[0] in TEXT:
            require(all(t in {"int2", "int4"} for t in args[1:]), "function_signature")
            return "text"
        if name == "trim" and len(args) == 2 and set(args) <= TEXT:
            return "text"
        if name == "round" and len(args) == 2 and args[0] in NUMERIC and args[1] in NUMERIC[:2]:
            return "numeric"
        raise Denied("function_signature")


def normalize(sql, capability, snapshot):
    require(capability in {"ReadOnly", "PlanOnly"}, "invalid_capability")
    require(get_postgresql_version() == (18, 6), "parser_version")
    require(
        isinstance(sql, str) and sql.strip() and "\0" not in sql and len(sql) <= 65536,
        "invalid_sql",
    )
    try:
        statements = parse_sql(sql)
        require(len(statements) == 1, "single_statement_required")
        node = statements[0].stmt
        kind, options = "Select", ()
        if isinstance(node, ast.ExplainStmt):
            require(capability == "PlanOnly", "plan_method_required")
            fields(node, {"query", "options"})
            opts = node.options or ()
            require(
                not opts
                or (
                    len(opts) == 1
                    and opts[0].defname == "format"
                    and not opts[0].defnamespace
                    and isinstance(opts[0].arg, ast.String)
                    and opts[0].arg.sval == "json"
                ),
                "explain_options",
            )
            kind, options = "Explain", ("format=json",) if opts else ()
            node = node.query
        normalizer = Normalizer(snapshot)
        columns = normalizer.select(node, {}, [])
        return NormalizedIR(
            capability,
            RawStream()(node),
            tuple(sorted(normalizer.relations)),
            columns,
            snapshot.catalog_revision,
            kind,
            options,
        )
    except (ParseError, RecursionError, UnicodeError) as exc:
        raise Denied("invalid_sql") from exc

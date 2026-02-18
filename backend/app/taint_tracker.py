"""AST-based intra-function taint tracker for Python source files."""

import ast
from typing import Dict, List, Optional, Set, Tuple

from .models import TaintFlow, TaintFlowNode

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

TAINT_SOURCES: Dict[str, str] = {
    "request.args.get": "request.args",
    "request.args": "request.args",
    "request.json": "request.json",
    "request.form.get": "request.form",
    "request.form": "request.form",
    "request.data": "request.data",
    "request.get_json": "request.json",
    "input": "input()",
    "raw_input": "raw_input()",
    "sys.argv": "sys.argv",
    "os.environ.get": "os.environ",
    "os.environ": "os.environ",
    "os.getenv": "os.environ",
}

TAINT_SINKS: Dict[str, Tuple[str, str]] = {
    "eval": ("cmd_injection", "high"),
    "exec": ("cmd_injection", "high"),
    "os.system": ("cmd_injection", "high"),
    "os.popen": ("cmd_injection", "high"),
    "subprocess.run": ("cmd_injection", "high"),
    "subprocess.Popen": ("cmd_injection", "high"),
    "subprocess.call": ("cmd_injection", "high"),
    "subprocess.check_output": ("cmd_injection", "high"),
    "cursor.execute": ("sqli", "high"),
    "execute": ("sqli", "high"),
    "executemany": ("sqli", "high"),
    "requests.get": ("ssrf", "high"),
    "requests.post": ("ssrf", "high"),
    "requests.put": ("ssrf", "high"),
    "urllib.request.urlopen": ("ssrf", "high"),
    "open": ("path_traversal", "medium"),
}

TAINT_PROPAGATORS: Set[str] = {
    "str", "int", "float", "repr", "format", "encode", "decode",
    "strip", "lstrip", "rstrip", "lower", "upper", "title",
    "replace", "split", "join", "format_map", "capitalize",
}

# ---------------------------------------------------------------------------
# Taint state
# ---------------------------------------------------------------------------


class _TaintState:
    """Tracks which variables are tainted within a single function body."""

    def __init__(self) -> None:
        self.tainted: Dict[str, List[TaintFlowNode]] = {}

    def mark(self, var: str, trail: List[TaintFlowNode]) -> None:
        self.tainted[var] = list(trail)

    def is_tainted(self, var: str) -> bool:
        return var in self.tainted

    def trail(self, var: str) -> List[TaintFlowNode]:
        return list(self.tainted.get(var, []))


# ---------------------------------------------------------------------------
# AST helpers
# ---------------------------------------------------------------------------


def _resolve_name(node: ast.AST) -> Optional[str]:
    """Convert an AST node to a dotted name string, e.g. 'os.system'."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _resolve_name(node.value)
        if parent:
            return f"{parent}.{node.attr}"
        return node.attr
    if isinstance(node, ast.Call):
        return _resolve_name(node.func)
    return None


def _source_lines(source: str) -> Dict[int, str]:
    """Map 1-based line numbers to trimmed source lines."""
    return {i: line.strip() for i, line in enumerate(source.splitlines(), start=1)}


def _is_source_expr(node: ast.AST) -> Optional[str]:
    """Return the source type string if *node* represents a taint source."""
    # Direct call: input(), request.args.get(), etc.
    if isinstance(node, ast.Call):
        name = _resolve_name(node.func)
        if name and name in TAINT_SOURCES:
            return TAINT_SOURCES[name]
        # Method call on a source attribute: request.args.get(...)
        if isinstance(node.func, ast.Attribute):
            attr_name = _resolve_name(node.func.value)
            if attr_name and attr_name in TAINT_SOURCES:
                return TAINT_SOURCES[attr_name]
    # Attribute access: request.args, request.json, sys.argv
    if isinstance(node, ast.Attribute):
        name = _resolve_name(node)
        if name and name in TAINT_SOURCES:
            return TAINT_SOURCES[name]
    # Subscript: request.args["key"], sys.argv[1]
    if isinstance(node, ast.Subscript):
        name = _resolve_name(node.value)
        if name and name in TAINT_SOURCES:
            return TAINT_SOURCES[name]
    return None


def _is_sink_call(node: ast.Call) -> Optional[Tuple[str, str, str]]:
    """Return (sink_name, category, severity) if *node* is a sink call."""
    name = _resolve_name(node.func)
    if not name:
        return None
    # Exact match: eval, os.system, etc.
    if name in TAINT_SINKS:
        cat, sev = TAINT_SINKS[name]
        return (name, cat, sev)
    # Method match: cursor.execute -> check "execute"
    if isinstance(node.func, ast.Attribute):
        attr = node.func.attr
        if attr in TAINT_SINKS:
            cat, sev = TAINT_SINKS[attr]
            return (name, cat, sev)
    return None


def _is_transform(node: ast.AST) -> bool:
    """Return True if *node* is a call to a taint-propagating function."""
    if not isinstance(node, ast.Call):
        return False
    if isinstance(node.func, ast.Attribute):
        return node.func.attr in TAINT_PROPAGATORS
    name = _resolve_name(node.func)
    return name is not None and name in TAINT_PROPAGATORS


def _expr_uses_tainted(node: ast.AST, state: _TaintState) -> Optional[str]:
    """Walk *node*'s subtree and return the first tainted variable name found."""
    for child in ast.walk(node):
        if isinstance(child, ast.Name) and state.is_tainted(child.id):
            return child.id
    return None


def _target_names(target: ast.AST) -> List[str]:
    """Extract assignment target name(s) from an AST target node."""
    if isinstance(target, ast.Name):
        return [target.id]
    if isinstance(target, (ast.Tuple, ast.List)):
        names: List[str] = []
        for elt in target.elts:
            names.extend(_target_names(elt))
        return names
    if isinstance(target, ast.Starred):
        return _target_names(target.value)
    return []


def _node_kind(value: ast.AST) -> str:
    """Determine the TaintFlowNode kind for an assignment's RHS."""
    if _is_source_expr(value):
        return "source"
    if isinstance(value, ast.Call):
        if _is_transform(value):
            return "transform"
        return "call"
    return "assignment"


# ---------------------------------------------------------------------------
# Core analysis
# ---------------------------------------------------------------------------


def _iter_stmts(body: List[ast.stmt]) -> List[ast.stmt]:
    """Flatten nested statement blocks into linear, source-order sequence.

    Skips nested function/class definitions — those are analyzed
    independently by the outer ast.walk loop.
    """
    result: List[ast.stmt] = []
    for stmt in body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        result.append(stmt)
        for attr in ("body", "orelse", "finalbody"):
            nested = getattr(stmt, attr, None)
            if isinstance(nested, list):
                result.extend(_iter_stmts(nested))
        # try/except handlers
        handlers = getattr(stmt, "handlers", None)
        if isinstance(handlers, list):
            for handler in handlers:
                body_list = getattr(handler, "body", None)
                if isinstance(body_list, list):
                    result.extend(_iter_stmts(body_list))
    return result


def _analyze_function(
    func_node: ast.AST,
    lines: Dict[int, str],
    file_path: str,
) -> List[TaintFlow]:
    """Analyze a single function for taint flows from sources to sinks."""
    if not isinstance(func_node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return []

    state = _TaintState()
    flows: List[TaintFlow] = []
    func_name = func_node.name

    # Mark all parameters as tainted
    for arg in func_node.args.args:
        node = TaintFlowNode(
            kind="source",
            label=f"Parameter '{arg.arg}' (untrusted input)",
            variable=arg.arg,
            line=func_node.lineno,
            code=lines.get(func_node.lineno, ""),
        )
        state.mark(arg.arg, [node])

    # Also handle *args, **kwargs, keyword-only, positional-only
    for arg_list in (func_node.args.posonlyargs, func_node.args.kwonlyargs):
        for arg in arg_list:
            node = TaintFlowNode(
                kind="source",
                label=f"Parameter '{arg.arg}' (untrusted input)",
                variable=arg.arg,
                line=func_node.lineno,
                code=lines.get(func_node.lineno, ""),
            )
            state.mark(arg.arg, [node])
    if func_node.args.vararg:
        a = func_node.args.vararg
        node = TaintFlowNode(
            kind="source",
            label=f"Parameter '*{a.arg}' (untrusted input)",
            variable=a.arg,
            line=func_node.lineno,
            code=lines.get(func_node.lineno, ""),
        )
        state.mark(a.arg, [node])
    if func_node.args.kwarg:
        a = func_node.args.kwarg
        node = TaintFlowNode(
            kind="source",
            label=f"Parameter '**{a.arg}' (untrusted input)",
            variable=a.arg,
            line=func_node.lineno,
            code=lines.get(func_node.lineno, ""),
        )
        state.mark(a.arg, [node])

    stmts = _iter_stmts(func_node.body)

    for stmt in stmts:
        line_no = getattr(stmt, "lineno", 0)
        code = lines.get(line_no, "")

        # --- Assignments: x = expr ---
        if isinstance(stmt, (ast.Assign, ast.AnnAssign)):
            targets = []
            if isinstance(stmt, ast.Assign):
                for t in stmt.targets:
                    targets.extend(_target_names(t))
            elif stmt.target:
                targets.extend(_target_names(stmt.target))

            value = stmt.value
            if value is None:
                continue

            # Check if RHS is a taint source
            src_type = _is_source_expr(value)
            if src_type:
                for tgt in targets:
                    n = TaintFlowNode(
                        kind="source",
                        label=f"{tgt} = {src_type}",
                        variable=tgt,
                        line=line_no,
                        code=code,
                    )
                    state.mark(tgt, [n])
                continue

            # Check if RHS is a sink call with tainted args (e.g. f = open(path))
            if isinstance(value, ast.Call):
                sink = _is_sink_call(value)
                if sink:
                    sink_name, category, severity = sink
                    all_args = list(value.args) + [kw.value for kw in value.keywords]
                    for arg in all_args:
                        tv = _expr_uses_tainted(arg, state)
                        if tv:
                            trail = state.trail(tv)
                            sink_node = TaintFlowNode(
                                kind="sink",
                                label=f"{sink_name}({tv})",
                                variable=tv,
                                line=line_no,
                                code=code,
                            )
                            flows.append(TaintFlow(
                                function_name=func_name,
                                file=file_path,
                                severity=severity,
                                category=category,
                                source_type=trail[0].label if trail else "unknown",
                                sink_type=sink_name,
                                nodes=trail + [sink_node],
                            ))
                            break

            # Check if RHS uses a tainted variable
            tainted_var = _expr_uses_tainted(value, state)
            if tainted_var:
                existing = state.trail(tainted_var)
                kind = _node_kind(value)
                for tgt in targets:
                    n = TaintFlowNode(
                        kind=kind,
                        label=f"{tgt} = ... {tainted_var} ...",
                        variable=tgt,
                        line=line_no,
                        code=code,
                    )
                    state.mark(tgt, existing + [n])

        # --- Augmented assignments: x += expr ---
        elif isinstance(stmt, ast.AugAssign):
            tgt_names = _target_names(stmt.target)
            tainted_var = _expr_uses_tainted(stmt.value, state)
            # Also check if the target itself is tainted (x += something)
            if not tainted_var:
                for tn in tgt_names:
                    if state.is_tainted(tn):
                        tainted_var = tn
                        break
            if tainted_var:
                existing = state.trail(tainted_var)
                for tgt in tgt_names:
                    n = TaintFlowNode(
                        kind="assignment",
                        label=f"{tgt} += ... {tainted_var} ...",
                        variable=tgt,
                        line=line_no,
                        code=code,
                    )
                    state.mark(tgt, existing + [n])

        # --- Standalone expression (function call): eval(x) ---
        elif isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
            call = stmt.value
            sink = _is_sink_call(call)
            if sink:
                sink_name, category, severity = sink
                # Check all args for tainted data
                all_args = list(call.args) + [kw.value for kw in call.keywords]
                for arg in all_args:
                    tv = _expr_uses_tainted(arg, state)
                    if tv:
                        trail = state.trail(tv)
                        sink_node = TaintFlowNode(
                            kind="sink",
                            label=f"{sink_name}({tv})",
                            variable=tv,
                            line=line_no,
                            code=code,
                        )
                        flows.append(TaintFlow(
                            function_name=func_name,
                            file=file_path,
                            severity=severity,
                            category=category,
                            source_type=trail[0].label if trail else "unknown",
                            sink_type=sink_name,
                            nodes=trail + [sink_node],
                        ))
                        break  # one flow per sink call

            # Non-sink call — if result isn't assigned, nothing to propagate
            # But check nested calls that might be sinks (e.g., print(eval(x)))
            for child in ast.walk(call):
                if isinstance(child, ast.Call) and child is not call:
                    nested_sink = _is_sink_call(child)
                    if nested_sink:
                        ns_name, ns_cat, ns_sev = nested_sink
                        nested_args = list(child.args) + [kw.value for kw in child.keywords]
                        for arg in nested_args:
                            tv = _expr_uses_tainted(arg, state)
                            if tv:
                                trail = state.trail(tv)
                                sink_node = TaintFlowNode(
                                    kind="sink",
                                    label=f"{ns_name}({tv})",
                                    variable=tv,
                                    line=line_no,
                                    code=code,
                                )
                                flows.append(TaintFlow(
                                    function_name=func_name,
                                    file=file_path,
                                    severity=ns_sev,
                                    category=ns_cat,
                                    source_type=trail[0].label if trail else "unknown",
                                    sink_type=ns_name,
                                    nodes=trail + [sink_node],
                                ))
                                break

        # --- Return: check if returning tainted data into a sink-like context ---
        elif isinstance(stmt, ast.Return) and stmt.value:
            if isinstance(stmt.value, ast.Call):
                call = stmt.value
                sink = _is_sink_call(call)
                if sink:
                    sink_name, category, severity = sink
                    all_args = list(call.args) + [kw.value for kw in call.keywords]
                    for arg in all_args:
                        tv = _expr_uses_tainted(arg, state)
                        if tv:
                            trail = state.trail(tv)
                            sink_node = TaintFlowNode(
                                kind="sink",
                                label=f"return {sink_name}({tv})",
                                variable=tv,
                                line=line_no,
                                code=code,
                            )
                            flows.append(TaintFlow(
                                function_name=func_name,
                                file=file_path,
                                severity=severity,
                                category=category,
                                source_type=trail[0].label if trail else "unknown",
                                sink_type=sink_name,
                                nodes=trail + [sink_node],
                            ))
                            break

        # --- Assignment via walrus operator in any context ---
        # NamedExpr (x := value) can appear inside expressions
        # We handle these by walking the statement for NamedExpr nodes
        for child in ast.walk(stmt):
            if isinstance(child, ast.NamedExpr):
                tgt = child.target.id if isinstance(child.target, ast.Name) else None
                if not tgt:
                    continue
                src_type = _is_source_expr(child.value)
                if src_type:
                    n = TaintFlowNode(
                        kind="source",
                        label=f"{tgt} := {src_type}",
                        variable=tgt,
                        line=getattr(child, "lineno", line_no),
                        code=lines.get(getattr(child, "lineno", line_no), ""),
                    )
                    state.mark(tgt, [n])
                else:
                    tv = _expr_uses_tainted(child.value, state)
                    if tv:
                        existing = state.trail(tv)
                        kind = _node_kind(child.value, state)
                        n = TaintFlowNode(
                            kind=kind,
                            label=f"{tgt} := ... {tv} ...",
                            variable=tgt,
                            line=getattr(child, "lineno", line_no),
                            code=lines.get(getattr(child, "lineno", line_no), ""),
                        )
                        state.mark(tgt, existing + [n])

    return flows


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def analyze_python_taint(source: str, file_path: str) -> List[TaintFlow]:
    """Analyze Python source code for intra-function taint flows.

    Returns a list of TaintFlow objects, one per detected source-to-sink path.
    Returns an empty list on parse errors or if no flows are found.
    """
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []

    lines = _source_lines(source)
    flows: List[TaintFlow] = []

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            flows.extend(_analyze_function(node, lines, file_path))

    return flows

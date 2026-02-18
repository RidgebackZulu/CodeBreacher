"""Unit tests for the AST-based taint tracker."""

from app.taint_tracker import analyze_python_taint


def test_direct_source_to_sink():
    """input() assigned to variable, then passed to eval()."""
    source = """\
def handler():
    cmd = input()
    eval(cmd)
"""
    flows = analyze_python_taint(source, "test.py")
    assert len(flows) == 1
    flow = flows[0]
    assert flow.function_name == "handler"
    assert flow.category == "cmd_injection"
    assert flow.severity == "high"
    assert len(flow.nodes) == 2
    assert flow.nodes[0].kind == "source"
    assert flow.nodes[-1].kind == "sink"
    assert "eval" in flow.sink_type


def test_multi_step_sqli():
    """request.args.get -> string concat -> cursor.execute."""
    source = """\
def handler():
    name = request.args.get('name')
    query = "SELECT * FROM users WHERE name='" + name + "'"
    cursor.execute(query)
"""
    flows = analyze_python_taint(source, "test.py")
    assert len(flows) == 1
    flow = flows[0]
    assert flow.category == "sqli"
    assert len(flow.nodes) == 3
    assert flow.nodes[0].kind == "source"
    assert flow.nodes[0].variable == "name"
    assert flow.nodes[1].kind == "assignment"
    assert flow.nodes[1].variable == "query"
    assert flow.nodes[2].kind == "sink"


def test_transform_chain():
    """Parameter -> strip() -> lower() -> eval()."""
    source = """\
def process(user_input):
    cleaned = user_input.strip()
    lower = cleaned.lower()
    eval(lower)
"""
    flows = analyze_python_taint(source, "test.py")
    assert len(flows) >= 1
    flow = flows[0]
    assert flow.category == "cmd_injection"
    # Should have: source(param) -> transform(strip) -> transform(lower) -> sink(eval)
    assert len(flow.nodes) == 4
    assert flow.nodes[0].kind == "source"
    assert flow.nodes[1].kind == "transform"
    assert flow.nodes[2].kind == "transform"
    assert flow.nodes[3].kind == "sink"


def test_safe_code_no_flows():
    """Literal string passed to eval — no tainted variable, no flow."""
    source = """\
def safe():
    x = 42
    eval("print('hello')")
"""
    flows = analyze_python_taint(source, "test.py")
    assert len(flows) == 0


def test_parameter_to_sink():
    """Function parameter directly used in os.system()."""
    source = """\
import os
def run_command(cmd):
    os.system(cmd)
"""
    flows = analyze_python_taint(source, "test.py")
    assert len(flows) == 1
    flow = flows[0]
    assert flow.category == "cmd_injection"
    assert flow.sink_type == "os.system"
    assert len(flow.nodes) == 2
    assert flow.nodes[0].kind == "source"
    assert flow.nodes[0].variable == "cmd"
    assert flow.nodes[1].kind == "sink"


def test_taint_in_control_flow():
    """Sink inside an if-body still detected."""
    source = """\
def handler():
    data = input()
    if True:
        exec(data)
"""
    flows = analyze_python_taint(source, "test.py")
    assert len(flows) == 1
    assert flows[0].nodes[-1].kind == "sink"
    assert "exec" in flows[0].sink_type


def test_multiple_sinks_from_same_source():
    """Two different sinks consuming the same tainted variable."""
    source = """\
def handler():
    data = input()
    eval(data)
    exec(data)
"""
    flows = analyze_python_taint(source, "test.py")
    assert len(flows) == 2
    sink_types = {f.sink_type for f in flows}
    assert "eval" in sink_types
    assert "exec" in sink_types


def test_syntax_error_resilience():
    """Invalid Python source should return empty list, not raise."""
    source = "def foo(:\n    pass"
    flows = analyze_python_taint(source, "test.py")
    assert flows == []


def test_no_functions():
    """File with no function definitions."""
    source = "x = 1\ny = 2\n"
    flows = analyze_python_taint(source, "test.py")
    assert flows == []


def test_augmented_assignment():
    """Tainted variable used in augmented assignment (+=)."""
    source = """\
def handler():
    base = ""
    data = input()
    base += data
    eval(base)
"""
    flows = analyze_python_taint(source, "test.py")
    assert len(flows) == 1
    assert flows[0].nodes[-1].kind == "sink"


def test_async_function():
    """async def should be analyzed too."""
    source = """\
async def handler():
    data = input()
    eval(data)
"""
    flows = analyze_python_taint(source, "test.py")
    assert len(flows) == 1
    assert flows[0].function_name == "handler"


def test_return_with_sink():
    """return eval(tainted) should be detected."""
    source = """\
def handler():
    data = input()
    return eval(data)
"""
    flows = analyze_python_taint(source, "test.py")
    assert len(flows) == 1
    assert flows[0].nodes[-1].kind == "sink"


def test_subprocess_sink():
    """subprocess.run with tainted argument."""
    source = """\
import subprocess
def run(cmd):
    subprocess.run(cmd, shell=True)
"""
    flows = analyze_python_taint(source, "test.py")
    assert len(flows) == 1
    assert flows[0].category == "cmd_injection"
    assert "subprocess.run" in flows[0].sink_type


def test_ssrf_flow():
    """requests.get with tainted URL."""
    source = """\
import requests
def fetch(url):
    requests.get(url)
"""
    flows = analyze_python_taint(source, "test.py")
    assert len(flows) == 1
    assert flows[0].category == "ssrf"


def test_path_traversal_flow():
    """open() with tainted path."""
    source = """\
def read_file(path):
    f = open(path)
    return f.read()
"""
    flows = analyze_python_taint(source, "test.py")
    assert len(flows) >= 1
    assert any(f.category == "path_traversal" for f in flows)

from pathlib import Path

from app.analyzer import analyze_path


def test_analyze_detects_findings(tmp_path: Path) -> None:
    sample = tmp_path / "app.py"
    sample.write_text(
        """
from flask import request

def handler():
    name = request.args.get('name')
    query = "SELECT * FROM users WHERE name='" + name + "'"
    return query

def run(cmd):
    return eval(cmd)
"""
    )

    results = analyze_path(tmp_path)

    assert results["files_scanned"] == 1
    assert len(results["functions"]) >= 2
    assert any("SQL" in f.title or "Sql" in f.title for f in results["findings"])
    assert any("Sink" in f.title for f in results["findings"])


def test_analyze_generates_tests(tmp_path: Path) -> None:
    sample = tmp_path / "app.js"
    sample.write_text(
        """
function render(input) {
  document.body.innerHTML = input;
}
"""
    )

    results = analyze_path(tmp_path)

    assert results["test_matrix"], "Expected test cases to be generated"


def test_analyze_returns_taint_flows_for_python(tmp_path: Path) -> None:
    sample = tmp_path / "vuln.py"
    sample.write_text(
        """
def handler():
    cmd = input()
    eval(cmd)
"""
    )

    results = analyze_path(tmp_path)

    assert "taint_flows" in results
    assert len(results["taint_flows"]) >= 1
    flow = results["taint_flows"][0]
    assert flow.category == "cmd_injection"
    assert len(flow.nodes) >= 2


def test_analyze_no_taint_flows_for_js(tmp_path: Path) -> None:
    sample = tmp_path / "app.js"
    sample.write_text(
        """
function render(input) {
  document.body.innerHTML = input;
}
"""
    )

    results = analyze_path(tmp_path)

    assert results["taint_flows"] == []

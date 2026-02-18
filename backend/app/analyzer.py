import re
from pathlib import Path
from typing import Dict, List, Set, Tuple

from .config import (
    MAX_FILE_BYTES,
    MAX_FILES,
    MAX_RETURN_CALLS,
    MAX_RETURN_CHAINS,
    MAX_RETURN_FINDINGS,
    MAX_RETURN_FUNCTIONS,
    MAX_RETURN_TAINT_FLOWS,
    MAX_RETURN_TESTS,
)
from .models import Chain, Finding, FunctionCall, FunctionDef, TaintFlow, TestCase
from .recommendations import derive_recommendations
from .taint_tracker import analyze_python_taint

LANG_EXTS = {
    ".py",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".go",
    ".java",
    ".rs",
    ".c",
    ".cpp",
    ".h",
    ".hpp",
    ".cs",
    ".php",
}

SKIP_DIRS = {
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "dist",
    "build",
    "__pycache__",
    "target",
    ".pytest_cache",
    ".mypy_cache",
    ".tox",
    "coverage",
}

KEYWORDS = {
    "if",
    "for",
    "while",
    "switch",
    "catch",
    "return",
    "sizeof",
    "new",
    "delete",
    "case",
    "else",
    "elif",
    "def",
    "function",
    "class",
    "try",
    "except",
    "finally",
    "with",
    "await",
    "using",
    "foreach",
    "import",
}

CALL_PATTERN = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(")

DEF_LINE_PATTERNS = {
    ".py": re.compile(r"^\s*def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\("),
    ".js": re.compile(r"\bfunction\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(|\bconst\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*\(|\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*function\s*\("),
    ".ts": re.compile(r"\bfunction\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(|\bconst\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*\(|\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*function\s*\("),
    ".jsx": re.compile(r"\bfunction\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(|\bconst\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*\("),
    ".tsx": re.compile(r"\bfunction\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(|\bconst\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*\("),
    ".go": re.compile(r"\bfunc\s+(?:\([^)]*\)\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*\("),
    ".java": re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\("),
    ".cs": re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\("),
    ".c": re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\("),
    ".cpp": re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\("),
    ".rs": re.compile(r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\("),
    ".php": re.compile(r"\bfunction\s+([A-Za-z_][A-Za-z0-9_]*)\s*\("),
}

SOURCES = {
    "python": [r"\binput\s*\(", r"request\.args", r"request\.json", r"request\.form", r"sys\.argv"],
    "js": [r"req\.body", r"req\.query", r"location\.search", r"window\.location", r"process\.argv"],
    "generic": [r"GET\[", r"POST\[", r"argv\b"],
}

SINKS = {
    "cmd_injection": [r"\bos\.system\s*\(", r"subprocess\.Popen\s*\(", r"subprocess\.run\s*\(", r"\bexec\s*\(", r"\beval\s*\("],
    "xss": [r"innerHTML\s*=", r"dangerouslySetInnerHTML", r"\.html\s*\("],
    "sqli": [r"SELECT\s+.+\+.+", r"INSERT\s+.+\+.+", r"UPDATE\s+.+\+.+", r"DELETE\s+.+\+.+", r"execute\s*\(.*%"],
    "path_traversal": [r"open\s*\(", r"readFile\s*\(", r"writeFile\s*\("],
    "ssrf": [r"requests\.get\s*\(", r"fetch\s*\(", r"axios\.", r"http\.Get\s*\("],
}

SINK_CALL_NAMES = {
    "cmd_injection": ["exec", "eval", "system", "popen", "run"],
    "sqli": ["execute", "query"],
    "xss": ["html"],
    "ssrf": ["fetch", "get"],
}

TEST_PAYLOADS = {
    "xss": ["<img src=x onerror=alert(1)>", "\"><svg/onload=alert(1)>", "<script>alert(1)</script>"],
    "sqli": ["' OR '1'='1", "\" OR 1=1 --", "' UNION SELECT null --"],
    "cmd_injection": ["; cat /etc/passwd", "| whoami", "&& id"],
    "path_traversal": ["../../../../etc/passwd", "..\\..\\..\\windows\\system.ini"],
    "ssrf": ["http://127.0.0.1:80", "http://169.254.169.254/latest/meta-data/"],
    "fuzz": ["A" * 4096, "\x00\x00\x00", "{}"],
}


class ScanContext:
    def __init__(self) -> None:
        self.functions: List[FunctionDef] = []
        self.calls: List[FunctionCall] = []
        self.findings: List[Finding] = []
        self.chains: List[Chain] = []
        self.taint_flows: List[TaintFlow] = []
        self.file_categories: Dict[str, Set[str]] = {}


def _read_file(path: Path) -> str:
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return ""
        return path.read_text(errors="ignore")
    except OSError:
        return ""


def _match_definition_line(ext: str, line: str) -> List[str]:
    pattern = DEF_LINE_PATTERNS.get(ext)
    if not pattern:
        return []
    matches = pattern.findall(line)
    names: List[str] = []
    for match in matches:
        if isinstance(match, tuple):
            name = next((m for m in match if m), None)
        else:
            name = match
        if name:
            names.append(name)
    return names


def _extract_calls(line: str) -> List[str]:
    if any(keyword in line for keyword in ("def ", "function ", "class ", "import ")):
        return []
    calls = []
    for match in CALL_PATTERN.finditer(line):
        name = match.group(1)
        if name and name not in KEYWORDS:
            calls.append(name)
    return calls


def _detect_sources(line: str) -> bool:
    for pattern in SOURCES["python"] + SOURCES["js"] + SOURCES["generic"]:
        if re.search(pattern, line):
            return True
    return False


def _detect_sinks(line: str) -> List[str]:
    categories = []
    for category, patterns in SINKS.items():
        if any(re.search(p, line) for p in patterns):
            categories.append(category)
    return categories


def _build_findings(path: Path, lines: List[str], context: ScanContext) -> None:
    for idx, line in enumerate(lines, start=1):
        categories = _detect_sinks(line)
        if not categories:
            continue
        for category in categories:
            severity = "medium"
            if category in {"cmd_injection", "sqli"}:
                severity = "high"
            if category == "xss":
                severity = "medium"
            if category == "path_traversal":
                severity = "medium"
            if category == "ssrf":
                severity = "high"
            context.findings.append(
                Finding(
                    severity=severity,
                    title=f"Potential {category.replace('_', ' ').title()} Sink",
                    file=str(path),
                    line=idx,
                    evidence=line.strip()[:200],
                    recommendation="Validate inputs, use allowlists, and apply output encoding or parameterized APIs.",
                )
            )

        if _detect_sources(line) and categories:
            context.findings.append(
                Finding(
                    severity="high",
                    title="Untrusted Input Reaches Sink",
                    file=str(path),
                    line=idx,
                    evidence=line.strip()[:200],
                    recommendation="Introduce input validation and context-aware encoding before the sink.",
                )
            )


def _build_chains(path: Path, lines: List[str], context: ScanContext) -> None:
    for idx, line in enumerate(lines, start=1):
        for category, sink_names in SINK_CALL_NAMES.items():
            for sink in sink_names:
                pattern = re.compile(rf"\b{sink}\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\(")
                match = pattern.search(line)
                if match:
                    source = match.group(1)
                    context.chains.append(
                        Chain(
                            source=source,
                            sink=sink,
                            file=str(path),
                            evidence=line.strip()[:200],
                        )
                    )


def _file_categories(lines: List[str]) -> Set[str]:
    categories: Set[str] = set()
    for line in lines:
        categories.update(_detect_sinks(line))
    return categories


def _call_risk_score(call: FunctionCall, categories: Set[str]) -> int:
    if not categories:
        return 0
    score = 0
    for category in categories:
        if category in {"cmd_injection", "sqli", "ssrf"}:
            score += 3
        elif category in {"xss", "path_traversal"}:
            score += 2
        else:
            score += 1
    return score


def analyze_path(root: Path) -> Dict[str, object]:
    context = ScanContext()

    files_scanned = 0
    for path in root.rglob("*"):
        if files_scanned >= MAX_FILES:
            break
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.suffix.lower() not in LANG_EXTS:
            continue
        text = _read_file(path)
        if not text:
            continue
        files_scanned += 1
        lines = text.splitlines()

        categories = _file_categories(lines)
        if categories:
            context.file_categories[str(path)] = categories

        for idx, line in enumerate(lines, start=1):
            for name in _match_definition_line(path.suffix.lower(), line):
                context.functions.append(FunctionDef(name=name, file=str(path), line=idx))
            for call in _extract_calls(line):
                context.calls.append(FunctionCall(name=call, file=str(path), line=idx))

        _build_findings(path, lines, context)
        _build_chains(path, lines, context)

        if path.suffix.lower() == ".py":
            context.taint_flows.extend(analyze_python_taint(text, str(path)))

    calls_sorted = sorted(
        context.calls,
        key=lambda call: _call_risk_score(call, context.file_categories.get(call.file, set())),
        reverse=True,
    )

    test_matrix: List[TestCase] = []
    for call in calls_sorted:
        categories = context.file_categories.get(call.file, {"fuzz"})
        if not categories:
            categories = {"fuzz"}
        for category in sorted(categories):
            payloads = TEST_PAYLOADS.get(category, TEST_PAYLOADS["fuzz"])
            for payload in payloads[:2]:
                if len(test_matrix) >= MAX_RETURN_TESTS:
                    break
                test_matrix.append(
                    TestCase(
                        target=f"{call.name} ({Path(call.file).name}:{call.line})",
                        category=category,
                        payload=payload,
                        status="planned",
                        notes="Requires runtime harness or integration tests.",
                    )
                )
            if len(test_matrix) >= MAX_RETURN_TESTS:
                break
        if len(test_matrix) >= MAX_RETURN_TESTS:
            break

    recommendations = derive_recommendations(context.findings, context.chains)

    return {
        "files_scanned": files_scanned,
        "functions_count": len(context.functions),
        "calls_count": len(context.calls),
        "findings_count": len(context.findings),
        "chains_count": len(context.chains),
        "taint_flows_count": len(context.taint_flows),
        "functions": context.functions[:MAX_RETURN_FUNCTIONS],
        "calls": calls_sorted[:MAX_RETURN_CALLS],
        "findings": context.findings[:MAX_RETURN_FINDINGS],
        "chains": context.chains[:MAX_RETURN_CHAINS],
        "taint_flows": context.taint_flows[:MAX_RETURN_TAINT_FLOWS],
        "test_matrix": test_matrix,
        "recommendations": recommendations,
    }

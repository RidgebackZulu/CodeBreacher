from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from .analyzer import analyze_path
from .config import APP_NAME
from .models import AnalyzeRequest, AnalyzeResponse, PlanStep, Summary
from .utils import clone_repo

app = FastAPI(title=APP_NAME, version="0.1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

static_dir = Path(__file__).parent.parent / "static"
app.mount("/static", StaticFiles(directory=static_dir), name="static")


@app.get("/")
def root():
    return FileResponse(static_dir / "index.html")


@app.get("/api/health")
def health():
    return {"status": "ok"}


@app.post("/api/analyze", response_model=AnalyzeResponse)
def analyze(request: AnalyzeRequest):
    if request.source_type == "local_path":
        if not request.local_path:
            raise HTTPException(status_code=400, detail="local_path is required")
        root = Path(request.local_path).expanduser().resolve()
        if not root.exists():
            raise HTTPException(status_code=400, detail="local_path does not exist")
    elif request.source_type == "github_url":
        if not request.github_url:
            raise HTTPException(status_code=400, detail="github_url is required")
        try:
            root = clone_repo(request.github_url)
        except RuntimeError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    else:
        raise HTTPException(status_code=400, detail="Unsupported source_type")

    results = analyze_path(root)

    findings = results["findings"]
    chains = results["chains"]
    taint_flows = results["taint_flows"]
    functions = results["functions"]
    calls = results["calls"]
    test_matrix = results["test_matrix"]
    recommendations = results["recommendations"]

    risk_score = min(
        100,
        results["findings_count"] * 7
        + results["chains_count"] * 10
        + results["taint_flows_count"] * 15,
    )

    plan = [
        PlanStep(step="Map entry points and data sources", rationale="Identify untrusted inputs."),
        PlanStep(step="Trace data flow into sinks", rationale="Locate injection and output risks."),
        PlanStep(step="Generate test harness for risky functions", rationale="Automate live tests."),
        PlanStep(step="Validate sanitization and encoding", rationale="Confirm mitigations work."),
    ]

    summary = Summary(
        files_scanned=results["files_scanned"],
        functions_found=results["functions_count"],
        calls_found=results["calls_count"],
        findings=results["findings_count"],
        chains=results["chains_count"],
        taint_flows=results["taint_flows_count"],
        risk_score=risk_score,
    )

    return AnalyzeResponse(
        summary=summary,
        plan=plan,
        functions=functions,
        calls=calls,
        chains=chains,
        findings=findings,
        test_matrix=test_matrix,
        recommendations=recommendations,
        taint_flows=taint_flows,
    )

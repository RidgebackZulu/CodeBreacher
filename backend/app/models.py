from typing import List, Literal, Optional
from pydantic import BaseModel, Field


class AnalyzeRequest(BaseModel):
    source_type: Literal["local_path", "github_url"]
    local_path: Optional[str] = None
    github_url: Optional[str] = None
    enable_live_tests: bool = False


class Finding(BaseModel):
    severity: Literal["info", "low", "medium", "high", "critical"]
    title: str
    file: str
    line: int
    evidence: str
    recommendation: str


class TestCase(BaseModel):
    target: str
    category: str
    payload: str
    status: Literal["planned", "skipped", "executed"]
    notes: str


class Chain(BaseModel):
    source: str
    sink: str
    file: str
    evidence: str


class FunctionDef(BaseModel):
    name: str
    file: str
    line: int


class FunctionCall(BaseModel):
    name: str
    file: str
    line: int


class TaintFlowNode(BaseModel):
    kind: Literal["source", "assignment", "transform", "call", "sink"]
    label: str
    variable: str
    line: int
    code: str


class TaintFlow(BaseModel):
    function_name: str
    file: str
    severity: Literal["info", "low", "medium", "high", "critical"]
    category: str
    source_type: str
    sink_type: str
    nodes: List[TaintFlowNode]


class PlanStep(BaseModel):
    step: str
    rationale: str


class Summary(BaseModel):
    files_scanned: int
    functions_found: int
    calls_found: int
    findings: int
    chains: int
    taint_flows: int = 0
    risk_score: int = Field(ge=0, le=100)


class AnalyzeResponse(BaseModel):
    summary: Summary
    plan: List[PlanStep]
    functions: List[FunctionDef]
    calls: List[FunctionCall]
    chains: List[Chain]
    findings: List[Finding]
    test_matrix: List[TestCase]
    recommendations: List[str]
    taint_flows: List[TaintFlow] = []

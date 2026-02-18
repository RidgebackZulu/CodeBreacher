const form = document.getElementById("analyze-form");
const statusPill = document.getElementById("status-pill");
const summaryEl = document.getElementById("summary");
const planEl = document.getElementById("plan");
const findingsEl = document.getElementById("findings");
const chainsEl = document.getElementById("chains");
const testsEl = document.getElementById("tests");
const taintFlowsEl = document.getElementById("taint-flows");
const recsEl = document.getElementById("recs");

const localPathInput = document.getElementById("local-path");
const githubInput = document.getElementById("github-url");
const liveCheckbox = document.getElementById("enable-live");

const radioInputs = document.querySelectorAll("input[name='source']");

function setStatus(text, tone = "idle") {
  statusPill.textContent = text;
  statusPill.className = `pill ${tone}`;
}

function clearResults() {
  summaryEl.innerHTML = "";
  planEl.innerHTML = "";
  findingsEl.innerHTML = "";
  chainsEl.innerHTML = "";
  taintFlowsEl.innerHTML = "";
  testsEl.innerHTML = "";
  recsEl.innerHTML = "";
}

function renderSummary(summary) {
  summaryEl.innerHTML = `
    <div class="metric"><strong>${summary.files_scanned}</strong><span>Files</span></div>
    <div class="metric"><strong>${summary.functions_found}</strong><span>Functions</span></div>
    <div class="metric"><strong>${summary.calls_found}</strong><span>Calls</span></div>
    <div class="metric"><strong>${summary.findings}</strong><span>Findings</span></div>
    <div class="metric"><strong>${summary.chains}</strong><span>Chains</span></div>
    <div class="metric"><strong>${summary.taint_flows || 0}</strong><span>Taint Flows</span></div>
    <div class="metric"><strong>${summary.risk_score}</strong><span>Risk</span></div>
  `;
}

function renderPlan(plan) {
  planEl.innerHTML = plan
    .map((item) => `<li><strong>${escapeHtml(item.step)}</strong> — ${escapeHtml(item.rationale)}</li>`)
    .join("");
}

function renderFindings(findings, total) {
  if (!findings.length) {
    findingsEl.innerHTML = "<p class='muted'>No findings detected with heuristic scan.</p>";
    return;
  }
  const note =
    total && total > findings.length
      ? `<p class="muted">Showing ${findings.length} of ${total} findings.</p>`
      : "";
  findingsEl.innerHTML =
    note +
    findings
      .slice(0, 30)
      .map(
        (f) => `
      <div class="chain-line">
        <span class="badge ${f.severity}">${f.severity.toUpperCase()}</span>
        <strong>${escapeHtml(f.title)}</strong>
        <div class="muted">${escapeHtml(f.file)}:${f.line}</div>
        <div>${escapeHtml(f.evidence)}</div>
        <div class="muted">${escapeHtml(f.recommendation)}</div>
      </div>
    `
      )
      .join("");
}

function renderChains(chains, total) {
  if (!chains.length) {
    chainsEl.innerHTML = "<p class='muted'>No obvious chain paths detected yet.</p>";
    return;
  }
  const note =
    total && total > chains.length
      ? `<p class="muted">Showing ${chains.length} of ${total} chains.</p>`
      : "";
  chainsEl.innerHTML =
    note +
    chains
      .slice(0, 20)
      .map(
        (c) => `
      <div class="chain-line">
        <strong>${escapeHtml(c.source)}</strong> → <span class="muted">${escapeHtml(c.sink)}</span>
        <div class="muted">${escapeHtml(c.file)}</div>
        <div>${escapeHtml(c.evidence)}</div>
      </div>
    `
      )
      .join("");
}

function renderTests(tests) {
  if (!tests.length) {
    testsEl.innerHTML = "<tr><td colspan='4' class='muted'>No tests planned.</td></tr>";
    return;
  }
  testsEl.innerHTML = tests
    .slice(0, 40)
    .map(
      (t) => `
      <tr>
        <td>${escapeHtml(t.target)}</td>
        <td>${escapeHtml(t.category)}</td>
        <td>${escapeHtml(t.payload)}</td>
        <td>${escapeHtml(t.status)}</td>
      </tr>
    `
    )
    .join("");
}

function escapeHtml(text) {
  const div = document.createElement("div");
  div.textContent = text;
  return div.innerHTML;
}

function renderTaintFlows(flows) {
  if (!flows || !flows.length) {
    taintFlowsEl.innerHTML =
      "<p class='muted'>No AST-based taint flows detected (Python files only).</p>";
    return;
  }

  taintFlowsEl.innerHTML = flows
    .slice(0, 20)
    .map(
      (flow) => `
    <div class="taint-flow">
      <div class="taint-flow-header">
        <span class="badge ${flow.severity}">${flow.severity.toUpperCase()}</span>
        <strong>${flow.category.replace(/_/g, " ").toUpperCase()}</strong>
        <span class="muted">${escapeHtml(flow.function_name)}() in ${escapeHtml(flow.file)}</span>
      </div>
      <div class="taint-flow-meta">
        <span class="taint-tag source-tag">${escapeHtml(flow.source_type)}</span>
        <span class="taint-arrow">&rarr;</span>
        <span class="taint-tag sink-tag">${escapeHtml(flow.sink_type)}</span>
      </div>
      <div class="taint-flow-trace">
        ${flow.nodes
          .map(
            (node, i) => `
          <div class="taint-step">
            <div class="taint-step-connector">
              <span class="taint-dot ${node.kind}"></span>
              ${i < flow.nodes.length - 1 ? '<span class="taint-line"></span>' : ""}
            </div>
            <div class="taint-step-body">
              <span class="taint-step-kind">${node.kind.toUpperCase()}</span>
              <span class="taint-step-label">${escapeHtml(node.label)}</span>
              <code class="taint-step-code">${escapeHtml(node.code)}</code>
              <span class="muted">Line ${node.line} &middot; var: ${escapeHtml(node.variable)}</span>
            </div>
          </div>
        `
          )
          .join("")}
      </div>
    </div>
  `
    )
    .join("");
}

function renderRecs(recs) {
  recsEl.innerHTML = recs.map((r) => `<li>${escapeHtml(r)}</li>`).join("");
}

function getSourceType() {
  const selected = Array.from(radioInputs).find((input) => input.checked);
  return selected ? selected.value : "local_path";
}

async function analyze(payload) {
  setStatus("Analyzing", "active");
  clearResults();
  const response = await fetch("/api/analyze", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });

  if (!response.ok) {
    const error = await response.json();
    throw new Error(error.detail || "Analysis failed");
  }

  return response.json();
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  const sourceType = getSourceType();
  const payload = {
    source_type: sourceType,
    local_path: localPathInput.value.trim() || null,
    github_url: githubInput.value.trim() || null,
    enable_live_tests: liveCheckbox.checked,
  };

  try {
    const data = await analyze(payload);
    renderSummary(data.summary);
    renderPlan(data.plan);
    renderFindings(data.findings, data.summary.findings);
    renderChains(data.chains, data.summary.chains);
    renderTaintFlows(data.taint_flows);
    renderTests(data.test_matrix);
    renderRecs(data.recommendations);
    setStatus("Complete", "success");
  } catch (error) {
    setStatus("Error", "error");
    summaryEl.innerHTML = `<p class='muted'>${escapeHtml(error.message)}</p>`;
  }
});

# CodeBreacher

Cypherpunk-themed security and pentest planning tool for codebases. CodeBreacher scans a local folder (or a GitHub repo) to map functions and calls, detect risky sinks, and generate a live-test plan with payloads and recommendations.

## Features
- Local folder or GitHub repo targeting
- Function/call discovery across common languages
- Heuristic sink detection (XSS, SQLi, command injection, SSRF, path traversal)
- Function-chain hints for chained attacks
- Test matrix with common payloads
- Clean cypherpunk UI/UX

## Quick Start
1. Create a virtualenv and install dependencies:

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r backend/requirements.txt
```

2. Run the server:

```bash
python backend/run.py
```

3. Open `http://localhost:8090` in your browser.

## Configuration
- `CODEBREACHER_PORT` (default: `8090`)
- `CODEBREACHER_MAX_FILE_BYTES` (default: `2097152`)
- `CODEBREACHER_MAX_FILES` (default: `5000`)
- `CODEBREACHER_ENABLE_OPENAI` (default: `false`)
- `OPENAI_API_KEY` (optional; not stored in repo)

## Notes
- GitHub cloning uses `git clone --depth 1`. For private repos, clone locally and analyze the folder.
- Live test execution is scaffolded in the UI but requires a safe runtime harness per language.

## Security
Do **not** commit API keys into the repo. Use environment variables instead.

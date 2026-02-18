import subprocess
import tempfile
from pathlib import Path


def clone_repo(github_url: str) -> Path:
    temp_dir = Path(tempfile.mkdtemp(prefix="codebreacher_"))
    result = subprocess.run(
        ["git", "clone", "--depth", "1", github_url, str(temp_dir)],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or "Failed to clone repo")
    return temp_dir

"""Local console launcher. Use python -m src.main from the repository."""

from pathlib import Path
import sys
import uvicorn

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    uvicorn.run("src.api:app", host="127.0.0.1", port=8000, proxy_headers=False)

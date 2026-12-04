"""Single-command launcher: python run.py  ->  http://127.0.0.1:8000"""
import importlib.util
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
HOST, PORT = "127.0.0.1", 8000


def main() -> None:
    missing = [pkg for mod, pkg in (("fastapi", "fastapi"), ("uvicorn", "uvicorn"), ("fpdf", "fpdf2"), ("networkx", "networkx"))
               if importlib.util.find_spec(mod) is None]
    if missing:  # one-command clean start: install requirements on first run
        print(f"Installing missing packages ({', '.join(missing)}) from requirements.txt ...", flush=True)
        subprocess.check_call([sys.executable, "-m", "pip", "install", "-r", str(ROOT / "requirements.txt")])

    data = ROOT / "data"
    if any(not (data / f).exists() for f in ("world.json", "registry_records.json", "answer_key.json")):
        print("Generating synthetic dataset in data/ ...", flush=True)
        subprocess.check_call([sys.executable, str(ROOT / "scripts" / "generate_world.py")])

    os.chdir(ROOT)
    sys.path.insert(0, str(ROOT))
    import uvicorn
    print(f"Scam Graph Investigator: http://{HOST}:{PORT}  (Ctrl+C to stop)", flush=True)
    uvicorn.run("app.main:app", host=HOST, port=PORT, log_level="info")


if __name__ == "__main__":
    main()

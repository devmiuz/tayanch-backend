"""Runnable entry point for PyCharm (right-click → Run 'run') or `python run.py`.

Equivalent to `uvicorn app.main:app --reload`. `app_dir` pins this folder onto
sys.path so `app.main:app` imports correctly even through uvicorn's reload
subprocess, regardless of the working directory PyCharm uses.

Debugging note: uvicorn's auto-reloader spawns a child process the PyCharm
debugger can't attach to. To use breakpoints, set reload=False below (or run,
don't debug).
"""
import os

import uvicorn

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

if __name__ == "__main__":
    uvicorn.run(
        "app.main:app",
        host="0.0.0.0",
        port=8000,
        reload=True,
        app_dir=BASE_DIR,
    )

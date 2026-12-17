"""Cross-platform task runner for UMBRA (Windows, macOS, Linux)."""

from __future__ import annotations

import argparse
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FRONTEND_DIR = ROOT / "frontend"
VENV_DIR = ROOT / ".venv"


def _venv_python() -> Path:
    if os.name == "nt":
        return VENV_DIR / "Scripts" / "python.exe"
    return VENV_DIR / "bin" / "python"


def _require_venv_python() -> str:
    py = _venv_python()
    if py.exists():
        return str(py)
    return sys.executable


def _npm_executable() -> str:
    npm = shutil.which("npm")
    if npm:
        return npm
    return "npm.cmd" if os.name == "nt" else "npm"


def _run(cmd: list[str], cwd: Path = ROOT) -> int:
    print(f"[umbra] $ {' '.join(cmd)} (cwd={cwd})")
    completed = subprocess.run(cmd, cwd=str(cwd), check=False)
    return completed.returncode


def cmd_setup(_: argparse.Namespace) -> int:
    """Create .venv, install backend dev deps, and install frontend npm deps."""
    uv = shutil.which("uv")
    py = _venv_python()
    if not py.exists():
        if uv:
            rc = _run([uv, "venv", str(VENV_DIR)])
        else:
            rc = _run([sys.executable, "-m", "venv", str(VENV_DIR)])
        if rc != 0:
            return rc

    if uv:
        rc = _run([uv, "pip", "install", "--python", str(_venv_python()), "-e", ".[dev]"])
    else:
        rc = _run([str(_venv_python()), "-m", "pip", "install", "-e", ".[dev]"])
    if rc != 0:
        return rc

    return _run([_npm_executable(), "install"], cwd=FRONTEND_DIR)


def cmd_test(args: argparse.Namespace, extra: list[str] | None = None) -> int:
    """Run pytest suite."""
    py = _require_venv_python()
    pytest_args = [a for a in (extra or []) if a != "--"]
    return _run([py, "-m", "pytest", *pytest_args])


def cmd_lint(_: argparse.Namespace) -> int:
    """Run ruff linter across Python packages and scripts."""
    py = _require_venv_python()
    return _run([py, "-m", "ruff", "check", "backend", "ml", "bench", "scripts"])


def cmd_typecheck(_: argparse.Namespace) -> int:
    """Run mypy on backend and tsc --noEmit on frontend."""
    py = _require_venv_python()
    rc = _run([py, "-m", "mypy", "backend/app"])
    if rc != 0:
        return rc
    return _run([_npm_executable(), "run", "typecheck"], cwd=FRONTEND_DIR)


def cmd_run_backend(args: argparse.Namespace) -> int:
    """Start UMBRA FastAPI backend via uvicorn."""
    py = _require_venv_python()
    host = args.host or os.environ.get("APP_HOST", "127.0.0.1")
    port = str(args.port or os.environ.get("APP_PORT", "8000"))
    cmd = [
        py,
        "-m",
        "uvicorn",
        "app.main:app",
        "--app-dir",
        "backend",
        "--host",
        host,
        "--port",
        port,
    ]
    if args.reload:
        cmd.append("--reload")
    return _run(cmd)


def cmd_run_frontend(_: argparse.Namespace) -> int:
    """Start Vite frontend dev server."""
    return _run([_npm_executable(), "run", "dev"], cwd=FRONTEND_DIR)


def cmd_run_all(args: argparse.Namespace) -> int:
    """Run backend (uvicorn) and frontend (Vite) concurrently and clean up on exit."""
    py = _require_venv_python()
    host = args.host or os.environ.get("APP_HOST", "127.0.0.1")
    port = str(args.port or os.environ.get("APP_PORT", "8000"))

    backend_cmd = [
        py,
        "-m",
        "uvicorn",
        "app.main:app",
        "--app-dir",
        "backend",
        "--host",
        host,
        "--port",
        port,
    ]
    frontend_cmd = [_npm_executable(), "run", "dev"]

    print(f"[umbra] starting backend: {' '.join(backend_cmd)}")
    backend_proc = subprocess.Popen(backend_cmd, cwd=str(ROOT))
    print(f"[umbra] starting frontend: {' '.join(frontend_cmd)}")
    frontend_proc = subprocess.Popen(frontend_cmd, cwd=str(FRONTEND_DIR))

    stopping = False

    def _terminate_tree(proc: subprocess.Popen[bytes] | subprocess.Popen[str]) -> None:
        if proc.poll() is not None:
            return
        try:
            import psutil

            parent = psutil.Process(proc.pid)
            children = parent.children(recursive=True)
            for child in children:
                child.terminate()
            parent.terminate()
            _, alive = psutil.wait_procs([*children, parent], timeout=3.0)
            for p in alive:
                p.kill()
        except Exception:
            proc.terminate()
            try:
                proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                proc.kill()

    def _terminate_both() -> None:
        nonlocal stopping
        if stopping:
            return
        stopping = True
        _terminate_tree(frontend_proc)
        _terminate_tree(backend_proc)

    def _handle_sig(_signum: int, _frame: object) -> None:
        _terminate_both()

    signal.signal(signal.SIGINT, _handle_sig)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _handle_sig)

    try:
        while True:
            b_rc = backend_proc.poll()
            f_rc = frontend_proc.poll()
            if b_rc is not None or f_rc is not None:
                _terminate_both()
                return b_rc if b_rc not in (None, 0) else (f_rc or 0)
            time.sleep(0.25)
    except KeyboardInterrupt:
        _terminate_both()
        return 0


def cmd_bench(args: argparse.Namespace, extra: list[str] | None = None) -> int:
    """Run reproducible streaming benchmark harness (bench/run_benchmark.py)."""
    py = _require_venv_python()
    bench_args = [a for a in (extra or []) if a != "--"]
    return _run([py, "-m", "bench.run_benchmark", *bench_args])


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="UMBRA cross-platform task runner")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("setup", help="Install backend and frontend dependencies")

    sub.add_parser("test", help="Run pytest test suite (extra flags forwarded to pytest)")

    sub.add_parser("lint", help="Run ruff linter")
    sub.add_parser("typecheck", help="Run mypy and frontend TypeScript check")

    be_p = sub.add_parser("run-backend", help="Start FastAPI backend")
    be_p.add_argument("--host", default=None)
    be_p.add_argument("--port", type=int, default=None)
    be_p.add_argument("--reload", action="store_true")

    sub.add_parser("run-frontend", help="Start Vite frontend dev server")

    all_p = sub.add_parser("run-all", help="Start backend and frontend together")
    all_p.add_argument("--host", default=None)
    all_p.add_argument("--port", type=int, default=None)

    sub.add_parser(
        "bench",
        help="Run benchmark suite (extra flags forwarded to bench/run_benchmark.py)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args, unknown = parser.parse_known_args(argv)
    if unknown and args.command not in ("test", "bench"):
        parser.error(f"unrecognized arguments: {' '.join(unknown)}")
    if args.command == "test":
        return cmd_test(args, unknown)
    if args.command == "bench":
        return cmd_bench(args, unknown)
    handlers = {
        "setup": cmd_setup,
        "lint": cmd_lint,
        "typecheck": cmd_typecheck,
        "run-backend": cmd_run_backend,
        "run-frontend": cmd_run_frontend,
        "run-all": cmd_run_all,
    }
    return handlers[args.command](args)


if __name__ == "__main__":
    raise SystemExit(main())

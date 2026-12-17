"""Static check asserting no outbound sockets, DNS, or HTTP clients in passive modules."""

from __future__ import annotations

import ast
from pathlib import Path

PASSIVE_PACKAGES = (
    Path("backend/app/ingest"),
    Path("backend/app/parsing"),
    Path("backend/app/flows"),
    Path("backend/app/windows"),
    Path("backend/app/features"),
    Path("backend/app/detectors"),
    Path("backend/app/alerts"),
    Path("backend/app/schemas"),
    Path("backend/app/storage"),
)

PASSIVE_SCRIPT_FILES = (
    Path("backend/app/core/session_manager.py"),
    Path("scripts/pcap_writer.py"),
    Path("scripts/gen_traffic.py"),
    Path("bench/generate_load.py"),
    Path("bench/run_benchmark.py"),
)

FORBIDDEN_IMPORTS = frozenset(
    {
        "socket",
        "httpx",
        "requests",
        "aiohttp",
        "urllib.request",
        "scapy",
        "dns",
    }
)

FORBIDDEN_CALL_NAMES = frozenset(
    {
        "connect",
        "connect_ex",
        "sendto",
        "send",
        "sendall",
        "sendmsg",
        "create_connection",
        "getaddrinfo",
        "gethostbyname",
        "gethostbyname_ex",
        "gethostbyaddr",
        "getnameinfo",
        "urlopen",
        "sr",
        "sr1",
        "sendp",
    }
)


def test_no_outbound_network_or_dns_in_passive_modules() -> None:
    root = Path(__file__).resolve().parents[3]
    checked_files = 0

    files_to_check: list[Path] = []
    for rel_dir in PASSIVE_PACKAGES:
        files_to_check.extend((root / rel_dir).rglob("*.py"))
    for rel_file in PASSIVE_SCRIPT_FILES:
        files_to_check.append(root / rel_file)

    for py_file in files_to_check:
        checked_files += 1
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert (
                        alias.name not in FORBIDDEN_IMPORTS and top not in FORBIDDEN_IMPORTS
                    ), f"Forbidden network import {alias.name!r} in {py_file}"
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                assert (
                    node.module not in FORBIDDEN_IMPORTS and top not in FORBIDDEN_IMPORTS
                ), f"Forbidden network import from {node.module!r} in {py_file}"
            elif isinstance(node, ast.Call):
                func = node.func
                if isinstance(func, ast.Attribute) and func.attr in FORBIDDEN_CALL_NAMES:
                    raise AssertionError(
                        f"Forbidden network call .{func.attr}() in {py_file}:{node.lineno}"
                    )
                if isinstance(func, ast.Name) and func.id in FORBIDDEN_CALL_NAMES:
                    raise AssertionError(
                        f"Forbidden network call {func.id}() in {py_file}:{node.lineno}"
                    )

    assert checked_files >= 6

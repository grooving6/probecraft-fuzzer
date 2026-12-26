#!/usr/bin/env python3
"""MCP server for the probecraft command line. Setup is in README.md."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any

from mcp.server.mcpserver import MCPServer

mcp = MCPServer(
    "probecraft",
    instructions=(
        "Drive probecraft to fuzz a Minecraft Java server you are authorized to "
        "test. Typical loop: describe_packets -> pick targets -> campaign "
        "(bounded, against a persistent state_dir) and/or clientfuzz -> report "
        "to rank findings -> replay/minimize to confirm. Only loopback/private "
        "targets are allowed."
    ),
)


def _bin() -> str:
    env = os.environ.get("PROBECRAFT_BIN")
    if env:
        return env
    here = Path(__file__).resolve().parent
    cand = here.parent / "build" / "probecraft.exe"
    if cand.exists():
        return str(cand)
    cand2 = here.parent / "build" / "probecraft"
    if cand2.exists():
        return str(cand2)
    return "probecraft"


def _run(args: list[str], stdin: str | None = None, timeout: int = 120) -> dict[str, Any]:
    try:
        p = subprocess.run(
            [_bin(), *args],
            input=stdin,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return {"exit_code": p.returncode, "stdout": p.stdout, "stderr": p.stderr}
    except subprocess.TimeoutExpired as e:
        return {"exit_code": -1, "stdout": e.stdout or "", "stderr": f"timed out after {timeout}s"}
    except FileNotFoundError:
        return {"exit_code": -1, "stdout": "", "stderr": f"probecraft binary not found ({_bin()})"}


def _json(r: dict[str, Any]) -> dict[str, Any]:
    out = r["stdout"].strip()
    try:
        obj = json.loads(out)
    except Exception:
        return {"exit_code": r["exit_code"], "raw": out, "stderr": r["stderr"].strip()}
    obj.setdefault("exit_code", r["exit_code"])
    if r["stderr"].strip():
        obj.setdefault("stderr", r["stderr"].strip())
    return obj


def _ndjson(r: dict[str, Any]) -> dict[str, Any]:
    """Parse the one-JSON-object-per-line output of campaign and clientfuzz."""
    findings, summary, start = [], None, None
    for line in r["stdout"].splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            ev = json.loads(line)
        except Exception:
            continue
        kind = ev.get("event")
        if kind in ("finding", "divergence"):
            findings.append(ev)
        elif kind == "stop":
            summary = ev
        elif kind == "start":
            start = ev
    res: dict[str, Any] = {"exit_code": r["exit_code"], "findings": findings}
    if start is not None:
        res["start"] = start
    if summary is not None:
        res["summary"] = summary
    if r["stderr"].strip():
        res["stderr"] = r["stderr"].strip()
    return res


@mcp.tool(description="List every packet for the compiled protocol version (name, direction, state, id). direction: '', 'serverbound', or 'clientbound'.")
def describe_packets(direction: str = "") -> dict[str, Any]:
    args = ["describe", "--list"]
    if direction:
        args += ["--direction", direction]
    return _json(_run(args))


@mcp.tool(description="Dump one packet's default field tree (snake_case names + defaults) so you know what you can set.")
def describe_packet(name: str, direction: str = "") -> dict[str, Any]:
    args = ["describe", name]
    if direction:
        args += ["--direction", direction]
    return _json(_run(args))


@mcp.tool(description=(
    "Run one declarative spec against an EXISTING server and get a connection-level result. "
    "spec = {server:'host:port', login:{username, online:false}, state:'play', "
    "actions:[{send:'<Name>', fields:{...}} | {send_raw:'<Name>'|id, bytes:'<hex>', raw_frame?, no_compress?, length_override?} | {wait_ms:n}], "
    "observe:{until:'disconnect|timeout|packet:<Name>', timeout_ms:n}}. "
    "Only loopback/private targets are accepted."))
def run_spec(spec: dict[str, Any], timeout_s: int = 60) -> dict[str, Any]:
    args = ["run", "-"]
    return _json(_run(args, stdin=json.dumps(spec), timeout=timeout_s))


@mcp.tool(description=(
    "Run a bounded, autonomous fuzzing campaign over serverbound packets and return a summary + new findings. "
    "Owns the server (server_dir + java). Persist state_dir to compound progress across calls. "
    "Bound with duration_sec or max_iterations (defaults to duration_sec=60). "
    "Optional: packets (comma list), jacoco (coverage), pool (N), in_world, diff_dir+diff_port (differential), out_dir (repro bundles)."))
def campaign(
    server_dir: str,
    java: str,
    state_dir: str,
    duration_sec: int = 0,
    max_iterations: int = 0,
    packets: str = "",
    jacoco: str = "",
    pool: int = 0,
    in_world: bool = False,
    diff_dir: str = "",
    diff_port: int = 0,
    out_dir: str = "",
    havoc_per_visit: int = 0,
    no_minimize: bool = False,
) -> dict[str, Any]:
    if duration_sec <= 0 and max_iterations <= 0:
        duration_sec = 60
    args = ["campaign", "--server-dir", server_dir, "--java", java, "--state-dir", state_dir]
    if duration_sec > 0:
        args += ["--duration-sec", str(duration_sec)]
    if max_iterations > 0:
        args += ["--max-iterations", str(max_iterations)]
    if packets:
        args += ["--packets", packets]
    if jacoco:
        args += ["--jacoco", jacoco]
    if pool > 0:
        args += ["--pool", str(pool)]
    if in_world:
        args += ["--in-world"]
    if diff_dir:
        args += ["--diff-dir", diff_dir]
        if diff_port > 0:
            args += ["--diff-port", str(diff_port)]
    if out_dir:
        args += ["--out-dir", out_dir]
    if havoc_per_visit > 0:
        args += ["--havoc-per-visit", str(havoc_per_visit)]
    if no_minimize:
        args += ["--no-minimize"]
    budget = duration_sec if duration_sec > 0 else 600
    return _ndjson(_run(args, timeout=budget + 120))


@mcp.tool(description=(
    "Bounded in-process fuzzing of the CLIENTBOUND/NBT decoder (no server; catches native memory-safety faults and parser hangs). "
    "Persist state_dir to dedup across calls. Bound with duration_sec or max_iterations (default duration_sec=30). "
    "Optional: packets (comma list), out_dir (repro bundles)."))
def clientfuzz(
    state_dir: str,
    packets: str = "",
    duration_sec: int = 0,
    max_iterations: int = 0,
    out_dir: str = "",
    havoc_per_visit: int = 0,
) -> dict[str, Any]:
    if duration_sec <= 0 and max_iterations <= 0:
        duration_sec = 30
    args = ["clientfuzz", "--state-dir", state_dir]
    if duration_sec > 0:
        args += ["--duration-sec", str(duration_sec)]
    if max_iterations > 0:
        args += ["--max-iterations", str(max_iterations)]
    if packets:
        args += ["--packets", packets]
    if out_dir:
        args += ["--out-dir", out_dir]
    if havoc_per_visit > 0:
        args += ["--havoc-per-visit", str(havoc_per_visit)]
    budget = duration_sec if duration_sec > 0 else 600
    return _ndjson(_run(args, timeout=budget + 60))


@mcp.tool(description="Ranked, deduplicated triage of a state_dir's crash DB (jackpot > very-interesting > interesting), with repro commands. Call after/between campaign/clientfuzz runs to decide what to look at next.")
def report(state_dir: str, findings_dir: str = "", top: int = 0, server_dir: str = "", java: str = "") -> dict[str, Any]:
    args = ["report", "--state-dir", state_dir, "--json"]
    if findings_dir:
        args += ["--findings-dir", findings_dir]
    if top > 0:
        args += ["--top", str(top)]
    if server_dir:
        args += ["--server-dir", server_dir]
    if java:
        args += ["--java", java]
    return _json(_run(args))


@mcp.tool(description="Re-run a saved repro bundle against a fresh server and report whether it reproduces the recorded verdict/signature.")
def replay(bundle: str, server_dir: str, java: str, timeout_s: int = 120) -> dict[str, Any]:
    return _json(_run(["replay", bundle, "--server-dir", server_dir, "--java", java], timeout=timeout_s))


@mcp.tool(description="Delta-debug a tripping raw input down to its minimal form plus the handler location. kind='raw': give packet + bytes(hex). Requires server_dir + java.")
def minimize(server_dir: str, java: str, packet: str, bytes_hex: str, target_verdict: str = "", timeout_s: int = 180) -> dict[str, Any]:
    args = ["minimize", "--server-dir", server_dir, "--java", java, "--raw", packet, "--bytes", bytes_hex]
    if target_verdict:
        args += ["--target-verdict", target_verdict]
    return _json(_run(args, timeout=timeout_s))


@mcp.tool(description="Compute Minecraft's signed-SHA1 server hash of a string (debug utility).")
def server_hash(text: str) -> dict[str, Any]:
    r = _run(["server-hash", text])
    return {"exit_code": r["exit_code"], "hash": r["stdout"].strip(), "stderr": r["stderr"].strip()}


@mcp.tool(description="Generate a pathological NBT payload (hex). kind: deep-nest|huge-bytes|huge-intarray|huge-list|huge-string. depth/length optional.")
def nbt_bomb(kind: str, depth: int = 0, length: int = 0) -> dict[str, Any]:
    args = ["nbt-bomb", kind]
    if depth > 0:
        args += ["--depth", str(depth)]
    if length > 0:
        args += ["--len", str(length)]
    return _json(_run(args))


if __name__ == "__main__":
    mcp.run("stdio")

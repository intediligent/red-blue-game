"""Thin async wrappers around the Docker CLI."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass


class DockerError(RuntimeError):
    pass


@dataclass
class CmdResult:
    returncode: int
    stdout: str
    stderr: str


async def run_cmd(
    args: list[str],
    *,
    timeout: float = 60.0,
    input_bytes: bytes | None = None,
    check: bool = False,
) -> CmdResult:
    proc = await asyncio.create_subprocess_exec(
        *args,
        stdin=asyncio.subprocess.PIPE if input_bytes is not None else asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        out, err = await asyncio.wait_for(proc.communicate(input=input_bytes), timeout=timeout)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        raise DockerError(f"command timed out after {timeout}s: {' '.join(args[:4])}")
    result = CmdResult(
        returncode=int(proc.returncode or 0),
        stdout=out.decode("utf-8", "replace"),
        stderr=err.decode("utf-8", "replace"),
    )
    if check and result.returncode != 0:
        raise DockerError(
            f"command failed ({result.returncode}): {' '.join(args[:5])}\n{result.stderr[-2000:]}"
        )
    return result


async def docker(
    *args: str,
    timeout: float = 60.0,
    input_bytes: bytes | None = None,
    check: bool = False,
) -> CmdResult:
    return await run_cmd(["docker", *args], timeout=timeout, input_bytes=input_bytes, check=check)


async def ensure_network(name: str, subnet: str) -> None:
    result = await docker("network", "inspect", name, timeout=15.0)
    if result.returncode == 0:
        return
    created = await docker(
        "network",
        "create",
        "--driver",
        "bridge",
        "--subnet",
        subnet,
        "--label",
        "redblue-lab=true",
        name,
        timeout=30.0,
    )
    if created.returncode != 0:
        raise DockerError(f"could not create Docker network {name}: {created.stderr[-1000:]}")

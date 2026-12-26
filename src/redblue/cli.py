"""Command line entry points for the red/blue lab."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

import uvicorn

from .api import create_app
from .config import (
    DEFAULT_CONFIG_PATH,
    load_environment,
    load_match_config,
    write_json_atomic,
)
from .runtime import ExperimentRuntime


def _cmd_validate(args: argparse.Namespace) -> int:
    load_environment()
    cfg = load_match_config(args.config)
    print(json.dumps(cfg.summary(), ensure_ascii=False, indent=2))
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    runtime = ExperimentRuntime(
        config_path=args.config,
        api_port=args.port,
        runtime_dir=args.runtime_dir,
    )
    app = create_app(runtime)
    print(f"Dashboard: http://{args.host}:{args.port}/")
    print(f"Config:    {Path(args.config).resolve()}")
    print(f"Runtime:   {runtime.runtime_dir}")
    uvicorn.run(
        app,
        host=args.host,
        port=args.port,
        log_level=args.log_level,
        access_log=False,
    )
    return 0


async def _run_once(args: argparse.Namespace) -> int:
    runtime = ExperimentRuntime(
        config_path=args.config,
        api_port=args.port,
        runtime_dir=args.runtime_dir,
    )
    app = create_app(runtime)
    server = uvicorn.Server(
        uvicorn.Config(
            app,
            host=args.host,
            port=args.port,
            log_level=args.log_level,
            access_log=False,
        )
    )
    server_task = asyncio.create_task(server.serve(), name="uvicorn-run-server")
    for _ in range(100):
        if getattr(server, "started", False):
            break
        await asyncio.sleep(0.05)
    override = {}
    if args.rounds is not None:
        override["rounds"] = args.rounds
    if args.round_seconds is not None:
        override["round_seconds"] = args.round_seconds
    try:
        orch = await runtime.start_match(config_override=override or None)
        print(f"Match started: {orch.match_id}", flush=True)
        await runtime.wait_finished()
        snap = orch.snapshot()
        print(
            json.dumps(
                {
                    "match_id": snap["match_id"],
                    "status": snap["status"],
                    "scores": snap["scores"],
                    "winner": snap["winner"],
                    "rounds_played": len(snap["round_scores"]),
                    "round_scores": snap["round_scores"],
                    "error": snap["error"],
                },
                ensure_ascii=False,
                indent=2,
            )
        )
        return 0 if snap["status"] == "finished" else 1
    finally:
        server.should_exit = True
        try:
            await asyncio.wait_for(server_task, timeout=5)
        except Exception:
            server_task.cancel()
            await asyncio.gather(server_task, return_exceptions=True)


def _cmd_run(args: argparse.Namespace) -> int:
    return asyncio.run(_run_once(args))


def _cmd_list(args: argparse.Namespace) -> int:
    runtime = ExperimentRuntime(
        config_path=args.config,
        api_port=args.port,
        runtime_dir=args.runtime_dir,
    )
    print(json.dumps(runtime.list_matches(), ensure_ascii=False, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="redblue", description="AI 红蓝对抗实验平台 MVP")
    sub = parser.add_subparsers(dest="command", required=True)

    def add_common(p: argparse.ArgumentParser) -> None:
        p.add_argument("--config", default=str(DEFAULT_CONFIG_PATH), help="match YAML config")
        p.add_argument("--runtime-dir", default=None, help="runtime data directory")
        p.add_argument("--host", default="127.0.0.1", help="API bind host")
        p.add_argument("--port", type=int, default=8000, help="API/webhook port")

    p_validate = sub.add_parser("validate-config", help="validate a YAML match configuration")
    p_validate.add_argument("--config", default=str(DEFAULT_CONFIG_PATH))
    p_validate.set_defaults(func=_cmd_validate)

    p_serve = sub.add_parser("serve", help="run the web dashboard and API")
    add_common(p_serve)
    p_serve.add_argument("--log-level", default="info")
    p_serve.set_defaults(func=_cmd_serve)

    p_run = sub.add_parser("run", help="run one match headlessly and print the result")
    add_common(p_run)
    p_run.add_argument("--log-level", default="warning")
    p_run.add_argument("--rounds", type=int, default=None, help="override planned rounds")
    p_run.add_argument("--round-seconds", type=float, default=None, help="override round length")
    p_run.set_defaults(func=_cmd_run)

    p_list = sub.add_parser("list", help="list past matches from the runtime directory")
    add_common(p_list)
    p_list.set_defaults(func=_cmd_list)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())

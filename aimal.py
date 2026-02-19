#!/usr/bin/env python3
"""
AIMAL — Autonomous Intelligence for Machine-Assisted Linux
Penetration Testing Agent
"""

import argparse
import asyncio
import os
import signal
import sys
from pathlib import Path

import yaml


VERSION = "1.0.0"
DEFAULT_CONFIG = Path(__file__).parent / "config.yaml"


def load_config(config_path: Path) -> dict:
    if not config_path.exists():
        print(f"[ERROR] Config file not found: {config_path}")
        print("Run install.sh to set up AIMAL, or copy config.yaml.example to config.yaml")
        sys.exit(1)
    with open(config_path) as f:
        return yaml.safe_load(f)


def initialize_backend(config: dict):
    backend_type = config.get("backend", "claude")
    if backend_type == "claude":
        from backends.claude import ClaudeBackend
        return ClaudeBackend(config["claude"])
    elif backend_type == "ollama":
        from backends.ollama import OllamaBackend
        return OllamaBackend(config["ollama"])
    else:
        print(f"[ERROR] Unknown backend: {backend_type}. Must be 'claude' or 'ollama'.")
        sys.exit(1)


def ensure_directories(config: dict):
    base = Path(__file__).parent
    for key in ("sessions_dir", ):
        path = base / config["session"][key]
        path.mkdir(parents=True, exist_ok=True)
    reports_dir = base / config["reports"]["output_dir"]
    reports_dir.mkdir(parents=True, exist_ok=True)
    workspace = config["tools"]["workspace"]
    Path(workspace).mkdir(parents=True, exist_ok=True)


def main():
    parser = argparse.ArgumentParser(
        description="AIMAL — Autonomous AI Penetration Testing Agent"
    )
    parser.add_argument("--version", action="version", version=f"AIMAL {VERSION}")
    parser.add_argument(
        "--config", type=Path, default=DEFAULT_CONFIG,
        help="Path to config.yaml (default: ./config.yaml)"
    )
    parser.add_argument(
        "--session", type=str, default=None,
        help="Resume a saved session by session ID"
    )
    args = parser.parse_args()

    config = load_config(args.config)
    ensure_directories(config)
    backend = initialize_backend(config)

    from tui.app import AIMALApp
    app = AIMALApp(config=config, backend=backend, resume_session=args.session)

    def handle_sigint(sig, frame):
        # Graceful shutdown — app will auto-save session
        app.exit()

    signal.signal(signal.SIGINT, handle_sigint)
    app.run()


if __name__ == "__main__":
    main()

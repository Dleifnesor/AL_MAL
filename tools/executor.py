"""
Async tool executor for AIMAL.
Runs subprocesses with streaming output, timeout handling, and semaphore-based concurrency.
All output is streamed to the TUI and returned in full for context storage.
"""

import asyncio
import logging
import os
import shlex
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Awaitable

logger = logging.getLogger(__name__)

WORKSPACE = "/tmp/aimal_workspace"


@dataclass
class ToolResult:
    command: str
    full_output: str
    return_code: int
    timed_out: bool = False
    error: str = ""

    @property
    def success(self) -> bool:
        return self.return_code == 0 and not self.timed_out and not self.error


class ToolExecutor:
    def __init__(
        self,
        config: dict,
        output_callback: Callable[[str], Awaitable[None]] | None = None,
    ):
        self.default_timeout = config.get("timeout_default", 300)
        max_parallel = config.get("max_parallel", 3)
        self._semaphore = asyncio.Semaphore(max_parallel)
        self._output_callback = output_callback
        self.workspace = config.get("workspace", WORKSPACE)
        Path(self.workspace).mkdir(parents=True, exist_ok=True)

    def set_output_callback(self, callback: Callable[[str], Awaitable[None]]):
        self._output_callback = callback

    async def run_command(
        self,
        command: list[str] | str,
        timeout: int | None = None,
        cwd: str | None = None,
        env: dict | None = None,
    ) -> ToolResult:
        """Execute a command and stream its output."""
        if isinstance(command, str):
            command = shlex.split(command)

        timeout = timeout or self.default_timeout
        cwd = cwd or self.workspace
        command_str = " ".join(shlex.quote(c) for c in command)

        async with self._semaphore:
            return await self._run_subprocess(command, command_str, timeout, cwd, env)

    async def _run_subprocess(
        self,
        command: list[str],
        command_str: str,
        timeout: int,
        cwd: str,
        env: dict | None,
    ) -> ToolResult:
        output_chunks: list[str] = []
        proc = None

        try:
            proc_env = os.environ.copy()
            if env:
                proc_env.update(env)

            proc = await asyncio.create_subprocess_exec(
                *command,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
                cwd=cwd,
                env=proc_env,
            )

            async def read_output():
                async for line in proc.stdout:
                    decoded = line.decode("utf-8", errors="replace")
                    output_chunks.append(decoded)
                    if self._output_callback:
                        await self._output_callback(decoded)

            await asyncio.wait_for(
                asyncio.gather(read_output(), proc.wait()),
                timeout=timeout,
            )

            return ToolResult(
                command=command_str,
                full_output="".join(output_chunks),
                return_code=proc.returncode or 0,
            )

        except asyncio.TimeoutError:
            if proc:
                try:
                    proc.kill()
                    await proc.wait()
                except ProcessLookupError:
                    pass
            timeout_msg = f"\n[TIMEOUT: command killed after {timeout}s]\n"
            output_chunks.append(timeout_msg)
            if self._output_callback:
                await self._output_callback(timeout_msg)
            return ToolResult(
                command=command_str,
                full_output="".join(output_chunks),
                return_code=-1,
                timed_out=True,
            )

        except FileNotFoundError as e:
            error_msg = f"[ERROR: command not found — {command[0]}. Is it installed?]\n"
            if self._output_callback:
                await self._output_callback(error_msg)
            return ToolResult(
                command=command_str,
                full_output=error_msg,
                return_code=-1,
                error=str(e),
            )

        except Exception as e:
            error_msg = f"[ERROR: {e}]\n"
            if self._output_callback:
                await self._output_callback(error_msg)
            return ToolResult(
                command=command_str,
                full_output="".join(output_chunks) + error_msg,
                return_code=-1,
                error=str(e),
            )

    async def run_shell(self, command: str, timeout: int | None = None) -> ToolResult:
        """Run an arbitrary shell command string via bash."""
        return await self.run_command(
            ["bash", "-c", command],
            timeout=timeout,
        )

    async def check_tool_available(self, tool_name: str) -> bool:
        """Check if a binary is available in PATH."""
        result = await self.run_command(
            ["which", tool_name],
            timeout=5,
        )
        return result.return_code == 0

    async def install_apt_package(self, package: str) -> ToolResult:
        """Install a Kali apt package."""
        return await self.run_command(
            ["apt-get", "install", "-y", package],
            timeout=120,
        )

    async def git_clone(self, repo_url: str, dest_dir: str | None = None) -> ToolResult:
        """Clone a git repository into the workspace or a specified directory."""
        dest = dest_dir or self.workspace
        return await self.run_command(
            ["git", "clone", "--depth", "1", repo_url],
            cwd=dest,
            timeout=120,
        )

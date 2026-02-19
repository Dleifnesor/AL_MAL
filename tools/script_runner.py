"""
Dynamic script creation and execution for AIMAL.
The AI can write Python or bash scripts to disk and execute them.
"""

import logging
import os
import shlex
import uuid
from pathlib import Path

from tools.executor import ToolExecutor, ToolResult

logger = logging.getLogger(__name__)

WORKSPACE = "/tmp/aimal_workspace"


class ScriptRunner:
    def __init__(self, executor: ToolExecutor, workspace: str = WORKSPACE):
        self.executor = executor
        self.workspace = Path(workspace)
        self.workspace.mkdir(parents=True, exist_ok=True)
        self.created_scripts: list[str] = []

    async def write_and_run(
        self,
        filename: str,
        language: str,
        content: str,
        args: str = "",
    ) -> ToolResult:
        """
        Write script content to a file in the workspace and execute it.
        Returns ToolResult with full output.
        """
        # Sanitize filename — prevent path traversal
        safe_name = Path(filename).name
        if not safe_name:
            safe_name = f"script_{uuid.uuid4().hex[:8]}"

        ext_map = {"python3": ".py", "bash": ".sh"}
        ext = ext_map.get(language, ".sh")
        if not safe_name.endswith(ext):
            safe_name = f"{safe_name}{ext}"

        # Add unique prefix to avoid collisions
        unique_name = f"aimal_{uuid.uuid4().hex[:6]}_{safe_name}"
        script_path = self.workspace / unique_name

        # Write script to disk
        script_path.write_text(content, encoding="utf-8")
        os.chmod(script_path, 0o755)

        logger.info(f"Script written: {script_path}")
        self.created_scripts.append(str(script_path))

        # Build command
        if language == "python3":
            cmd = ["python3", str(script_path)]
        else:
            cmd = ["bash", str(script_path)]

        if args:
            cmd.extend(shlex.split(args))

        result = await self.executor.run_command(cmd, cwd=str(self.workspace))

        # Annotate the output with the script path
        header = f"[Script: {script_path}]\n{'=' * 60}\n"
        result.full_output = header + result.full_output
        return result

    async def clone_and_install(
        self,
        repo_url: str,
        install_command: str = "",
    ) -> ToolResult:
        """
        Clone a GitHub repository and optionally run an install command.
        Returns ToolResult combining clone + install output.
        """
        # Extract repo name from URL
        repo_name = repo_url.rstrip("/").split("/")[-1]
        if repo_name.endswith(".git"):
            repo_name = repo_name[:-4]

        clone_dest = self.workspace / "tools" / repo_name
        clone_dest.parent.mkdir(parents=True, exist_ok=True)

        if clone_dest.exists():
            output = f"[{repo_name} already cloned at {clone_dest}]\n"
        else:
            result = await self.executor.run_command(
                ["git", "clone", "--depth", "1", repo_url, str(clone_dest)],
                timeout=120,
            )
            output = result.full_output
            if result.return_code != 0:
                return ToolResult(
                    command=f"git clone {repo_url}",
                    full_output=output,
                    return_code=result.return_code,
                    error="Clone failed",
                )

        # Run install command if provided
        if install_command:
            install_result = await self.executor.run_shell(
                install_command,
                timeout=180,
            )
            # Run from within cloned directory
            install_result2 = await self.executor.run_command(
                ["bash", "-c", install_command],
                cwd=str(clone_dest),
                timeout=180,
            )
            output += f"\n[Install: {install_command}]\n{install_result2.full_output}"
            return ToolResult(
                command=f"git clone {repo_url} && {install_command}",
                full_output=output,
                return_code=install_result2.return_code,
            )

        return ToolResult(
            command=f"git clone {repo_url}",
            full_output=output + f"\nCloned to: {clone_dest}\nTo run: {clone_dest}",
            return_code=0,
        )

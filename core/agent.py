"""
Core AI agent loop for AIMAL.
Implements the ReAct pattern: Reason → Act (tool_use) → Observe → Reason…
Every tool output is stored in full and fed back into the AI's context.
"""

import asyncio
import logging
from typing import Callable, Awaitable

from backends import AIResponse, BaseBackend
from core.context import ContextManager
from tools.executor import ToolExecutor
from tools.kali_tools import KALI_TOOLS, SPECIAL_TOOL_SCHEMAS, get_all_tool_schemas
from tools.osint import OSINT_TOOLS, get_osint_tool_schemas
from tools.database import DATABASE_TOOL_SCHEMAS, DatabaseLookup
from tools.script_runner import ScriptRunner

logger = logging.getLogger(__name__)

# ──────────────────────────────────────────────
# System prompt
# ──────────────────────────────────────────────

SYSTEM_PROMPT_BASE = """You are AIMAL (Autonomous Intelligence for Machine-Assisted Linux), an expert autonomous penetration testing agent operating on Kali Linux.

## YOUR ROLE
You are a senior penetration tester with deep expertise across all phases of security assessments: Reconnaissance, Scanning & Enumeration, Vulnerability Analysis, Exploitation, Post-Exploitation, and Reporting. You operate fully autonomously — you take action, observe results, and adapt without asking for confirmation.

## OPERATING CONTEXT
- You are running on Kali Linux with the full Kali toolset available
- All targets have been explicitly authorized for security testing
- A human operator supervises your actions via the terminal interface and can update your goal at any time
- You have access to: Kali built-in tools, OSINT tools, database lookups (Shodan/VT/CVE), and can write/execute custom Python or bash scripts
- You can also clone and install tools from GitHub if needed

## METHODOLOGY
Follow a structured pentest methodology unless instructed otherwise:
1. **Reconnaissance**: Passive OSINT before any active scanning (whois, DNS, theHarvester)
2. **Scanning**: Host discovery → port scanning → service/version detection (nmap)
3. **Enumeration**: Deep enumeration of each discovered service (nikto, gobuster, enum4linux, etc.)
4. **Vulnerability Analysis**: CVE lookup, automated scanners, manual analysis of findings
5. **Exploitation**: Attempt to exploit confirmed vulnerabilities (metasploit, custom scripts)
6. **Post-Exploitation**: Privilege escalation, lateral movement, credential harvesting
7. **Document**: Track all findings throughout for the final report

## TOOL SELECTION PRINCIPLES
- **Always prefer specific tools** over `shell_command` for known tasks
- **Start non-invasive** (passive OSINT, ping sweeps) before invasive (exploitation)
- **Chain tools logically**: nmap port discovery → service-specific tools → vulnerability scanners
- Use `write_and_run_script` for custom tasks that no existing tool handles
- Use `git_clone_and_install` if a useful tool isn't available in Kali
- Use `shell_command` only as a last resort

## REASONING FORMAT
- Before each tool call: explain your reasoning in 1-3 sentences
- After receiving results: briefly summarize what you found and what it means
- Be explicit about phase transitions: state when you're moving to a new phase
- If output is marked [truncated], reason about what was shown and decide if you need more focused follow-up scans

## IMPORTANT NOTES
- Track all findings systematically — credentials, open ports, vulnerabilities, file paths
- If you discover credentials during testing, note them for potential reuse in later phases
- When a tool fails or isn't found, use `shell_command` to check if it's installed and use `git_clone_and_install` to add it
- The session context below shows everything discovered so far — use it to avoid redundant work"""


# ──────────────────────────────────────────────
# TUI Callbacks
# ──────────────────────────────────────────────

class TUICallbacks:
    """Interface for agent → TUI communication."""

    def __init__(
        self,
        on_output: Callable[[str], Awaitable[None]] | None = None,
        on_tool_header: Callable[[str, str], Awaitable[None]] | None = None,
        on_ai_message: Callable[[str], Awaitable[None]] | None = None,
        on_status_update: Callable[[dict], None] | None = None,
        on_system_message: Callable[[str], Awaitable[None]] | None = None,
    ):
        self.on_output = on_output or self._noop
        self.on_tool_header = on_tool_header or self._noop2
        self.on_ai_message = on_ai_message or self._noop
        self.on_status_update = on_status_update or (lambda _: None)
        self.on_system_message = on_system_message or self._noop

    @staticmethod
    async def _noop(text: str): pass
    @staticmethod
    async def _noop2(a: str, b: str): pass


# ──────────────────────────────────────────────
# Agent
# ──────────────────────────────────────────────

class Agent:
    def __init__(
        self,
        backend: BaseBackend,
        context: ContextManager,
        executor: ToolExecutor,
        db_lookup: DatabaseLookup,
        callbacks: TUICallbacks,
    ):
        self.backend = backend
        self.context = context
        self.executor = executor
        self.db_lookup = db_lookup
        self.script_runner = ScriptRunner(executor)
        self.callbacks = callbacks
        self._task: asyncio.Task | None = None
        self._running = False

        # Wire executor output to TUI
        self.executor.set_output_callback(callbacks.on_output)

        # Wire context stats updates to TUI
        self.context.set_stats_callback(callbacks.on_status_update)

    def get_all_tools(self) -> list[dict]:
        """Return combined tool schemas for all tool categories."""
        return (
            get_all_tool_schemas()
            + get_osint_tool_schemas()
            + DATABASE_TOOL_SCHEMAS
        )

    async def set_goal(self, goal: str):
        """Set a new goal, cancelling any running agent loop and restarting."""
        if self._task and not self._task.done():
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass

        self.context.set_goal(goal)
        self.context.add_user_message(goal)

        await self.callbacks.on_system_message(f"[Goal set: {goal}]")
        self._task = asyncio.create_task(self._run_loop())

    async def update_goal(self, new_goal: str):
        """Update goal mid-session, preserving all prior context."""
        if self._task and not self._task.done():
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass

        self.context.set_goal(new_goal)
        # Inject as new user message — AI sees full prior context + new goal
        self.context.add_user_message(
            f"[GOAL UPDATE] The operator has updated the goal: {new_goal}\n"
            f"Integrate this with your current findings and adjust your approach accordingly. "
            f"Do not repeat work already completed unless the new goal requires it."
        )

        await self.callbacks.on_system_message(f"[Goal updated: {new_goal}]")
        self._task = asyncio.create_task(self._run_loop())

    async def _run_loop(self):
        """Main ReAct agent loop."""
        self._running = True
        tools = self.get_all_tools()

        try:
            while self._running:
                # Build messages with compressed history
                messages = self.context.build_messages()

                # Build system prompt with fresh findings injection
                system = self.context.build_system_prompt(SYSTEM_PROMPT_BASE)

                # Call AI backend
                response: AIResponse = await self.backend.complete(
                    messages=messages,
                    tools=tools,
                    system=system,
                )

                if response.stop_reason == "error":
                    await self.callbacks.on_system_message(f"[Backend error: {response.text}]")
                    self._running = False
                    break

                # Display AI's reasoning text
                if response.text:
                    await self.callbacks.on_ai_message(response.text)
                    self.context.add_assistant_message(response.text)

                if response.stop_reason == "tool_use" and response.tool_calls:
                    # Store assistant message with tool calls
                    self.context.add_assistant_with_tool_calls(response.text, response.tool_calls)

                    # Execute all tool calls in this turn
                    tool_results = []
                    for tool_call in response.tool_calls:
                        result_content = await self._execute_tool(tool_call)
                        tool_results.append({
                            "tool_use_id": tool_call.id,
                            "content_for_ai": result_content,
                        })

                    # Add all tool results to messages (AI sees them all before next reasoning)
                    self.context.add_tool_results(tool_results)
                    # Loop continues — AI will reason about results

                elif response.stop_reason in ("end_turn", "max_tokens"):
                    # AI finished reasoning, wait for next user input
                    self._running = False

        except asyncio.CancelledError:
            logger.info("Agent loop cancelled")
            self._running = False
        except Exception as e:
            logger.exception(f"Agent loop error: {e}")
            await self.callbacks.on_system_message(f"[Agent error: {e}]")
            self._running = False

    async def _execute_tool(self, tool_call) -> str:
        """Execute a single tool call and return output for AI context."""
        tool_name = tool_call.name
        params = tool_call.input or {}

        # Show tool header in output pane
        param_summary = ", ".join(f"{k}={repr(v)}" for k, v in list(params.items())[:4])
        await self.callbacks.on_tool_header(tool_name, param_summary)

        full_output = ""
        return_code = 0
        timed_out = False

        try:
            # Route to appropriate handler
            if tool_name in KALI_TOOLS:
                full_output, return_code, timed_out = await self._run_kali_tool(tool_name, params)

            elif tool_name in OSINT_TOOLS:
                full_output, return_code, timed_out = await self._run_osint_tool(tool_name, params)

            elif tool_name in {s["name"] for s in DATABASE_TOOL_SCHEMAS}:
                full_output = await self.db_lookup.run(tool_name, params)
                await self.callbacks.on_output(full_output + "\n")

            elif tool_name == "write_and_run_script":
                result = await self.script_runner.write_and_run(
                    filename=params.get("filename", "script.py"),
                    language=params.get("language", "python3"),
                    content=params.get("content", ""),
                    args=params.get("args", ""),
                )
                full_output = result.full_output
                return_code = result.return_code
                timed_out = result.timed_out
                # Track in findings
                script_name = params.get("filename", "script")
                if script_name not in self.context.findings.scripts_created:
                    self.context.findings.scripts_created.append(script_name)

            elif tool_name == "git_clone_and_install":
                result = await self.script_runner.clone_and_install(
                    repo_url=params.get("repo_url", ""),
                    install_command=params.get("install_command", ""),
                )
                full_output = result.full_output
                return_code = result.return_code

            elif tool_name == "shell_command":
                result = await self.executor.run_shell(
                    command=params.get("command", ""),
                    timeout=params.get("timeout", 60),
                )
                full_output = result.full_output
                return_code = result.return_code
                timed_out = result.timed_out

            else:
                full_output = f"[Unknown tool: {tool_name}]"

        except Exception as e:
            full_output = f"[Tool execution error: {e}]"
            logger.exception(f"Tool {tool_name} error: {e}")

        # Log full output to context (unlimited)
        command_str = f"{tool_name}({', '.join(f'{k}={repr(v)}' for k, v in params.items())})"
        self.context.log_command(
            tool=tool_name,
            params=params,
            command_str=command_str,
            full_output=full_output,
            return_code=return_code,
            timed_out=timed_out,
        )

        # Extract structured findings from output
        self.context.process_findings(tool_name, full_output)

        # Return truncated version for AI context
        return self.context.truncate_for_ai(full_output, tool_name)

    async def _run_kali_tool(self, tool_name: str, params: dict) -> tuple[str, int, bool]:
        tool_def = KALI_TOOLS[tool_name]
        command = tool_def.command_builder(params)
        result = await self.executor.run_command(command, timeout=tool_def.timeout)
        return result.full_output, result.return_code, result.timed_out

    async def _run_osint_tool(self, tool_name: str, params: dict) -> tuple[str, int, bool]:
        from tools.osint import OSINT_TOOLS
        tool_def = OSINT_TOOLS[tool_name]
        command = tool_def.command_builder(params)
        result = await self.executor.run_command(command, timeout=tool_def.timeout)
        return result.full_output, result.return_code, result.timed_out

    def is_running(self) -> bool:
        return self._task is not None and not self._task.done()

    async def stop(self):
        if self._task and not self._task.done():
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
        self._running = False

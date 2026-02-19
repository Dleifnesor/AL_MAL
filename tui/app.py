"""
AIMAL Textual TUI Application.
Three-pane layout: top = live tool output, bottom-left = AI chat, bottom-right = status.
"""

import asyncio
import logging
from pathlib import Path

from textual.app import App, ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import Footer, Header

from core.agent import Agent, TUICallbacks
from core.context import ContextManager
from core.planner import Planner
from core.reporter import Reporter
from tui.chat_pane import ChatPane
from tui.output_pane import OutputPane
from tui.status_pane import StatusPane

logger = logging.getLogger(__name__)


class AIMALApp(App):
    """Main AIMAL TUI Application."""

    CSS_PATH = Path(__file__).parent / "aimal.tcss"

    BINDINGS = [
        ("ctrl+c", "quit", "Quit"),
        ("ctrl+s", "save_session", "Save Session"),
        ("f1", "show_help", "Help"),
        ("f5", "generate_report", "Report"),
    ]

    TITLE = "AIMAL — Autonomous Pentest Agent"

    def __init__(self, config: dict, backend, resume_session: str | None = None):
        super().__init__()
        self.config = config
        self.backend = backend
        self.resume_session_id = resume_session
        self.context = ContextManager(sessions_dir=config["session"]["sessions_dir"])
        self.planner = Planner()
        self.reporter = Reporter(reports_dir=config["reports"]["output_dir"])
        self.agent: Agent | None = None
        self._auto_save_task: asyncio.Task | None = None

    # ── Compose ──

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        yield OutputPane(id="output-pane")
        yield Horizontal(
            ChatPane(id="chat-pane"),
            StatusPane(id="status-pane"),
            id="bottom-row",
        )
        yield Footer()

    # ── Lifecycle ──

    async def on_mount(self):
        from tools.executor import ToolExecutor
        from tools.database import DatabaseLookup

        executor = ToolExecutor(self.config["tools"])
        db_lookup = DatabaseLookup(self.config)

        callbacks = TUICallbacks(
            on_output=self._stream_output,
            on_tool_header=self._show_tool_header,
            on_ai_message=self._show_ai_message,
            on_status_update=self._update_status,
            on_system_message=self._show_system_message,
        )

        self.agent = Agent(
            backend=self.backend,
            context=self.context,
            executor=executor,
            db_lookup=db_lookup,
            callbacks=callbacks,
        )

        chat = self.query_one(ChatPane)
        chat.add_welcome()

        # Resume session if requested
        if self.resume_session_id:
            await self._load_session_by_id(self.resume_session_id)
        else:
            await self._show_system_message("Session started. Enter your goal to begin.")

        # Start auto-save task
        if self.config["session"].get("auto_save"):
            interval = self.config["session"].get("save_interval", 60)
            self._auto_save_task = asyncio.create_task(self._auto_save_loop(interval))

        # Set initial TUI title with backend info
        backend_name = self.config.get("backend", "unknown").upper()
        self.sub_title = f"Backend: {backend_name}"

    async def on_unmount(self):
        if self.agent:
            await self.agent.stop()
        if self._auto_save_task:
            self._auto_save_task.cancel()
        # Final save
        if self.context.commands_run:
            self.context.save()

    # ── User Input ──

    def on_chat_pane_submitted(self, event: ChatPane.Submitted):
        """Handle user input from the chat prompt."""
        text = event.text.strip()
        if not text:
            return
        chat = self.query_one(ChatPane)
        chat.add_user_message(text)

        if text.startswith("/"):
            asyncio.create_task(self._handle_command(text))
        else:
            asyncio.create_task(self._handle_goal(text))

    async def _handle_goal(self, goal: str):
        """Send goal to agent."""
        if self.agent:
            plan = self.planner.decompose_goal(goal)
            # Enrich the goal with planner guidance on first message,
            # or just update goal mid-session
            if not self.context.commands_run:
                enriched_goal = f"{goal}\n\n{plan.plan_text}"
                await self.agent.set_goal(enriched_goal)
            else:
                await self.agent.update_goal(goal)

    async def _handle_command(self, command: str):
        """Dispatch slash commands."""
        parts = command.split(maxsplit=1)
        cmd = parts[0].lower()
        arg = parts[1] if len(parts) > 1 else ""

        match cmd:
            case "/report" | "/r":
                await self.action_generate_report()

            case "/save" | "/s":
                await self.action_save_session()

            case "/load" | "/l":
                if arg:
                    await self._load_session_by_id(arg)
                else:
                    await self._show_sessions_list()

            case "/tools" | "/t":
                await self._show_tools_list()

            case "/clear" | "/c":
                self.query_one(OutputPane).clear()
                await self._show_system_message("Output pane cleared.")

            case "/backend" | "/b":
                await self._switch_backend()

            case "/phase":
                if arg:
                    self.context.set_phase(arg)
                    await self._show_system_message(f"Phase set to: {arg}")

            case "/help" | "/?":
                await self._show_help()

            case _:
                await self._show_system_message(f"Unknown command: {cmd}. Type /help for commands.")

    # ── Actions (keybindings) ──

    async def action_save_session(self):
        path = self.context.save()
        await self._show_system_message(f"Session saved: {path}")

    async def action_generate_report(self):
        path = self.reporter.save(self.context)
        chat = self.query_one(ChatPane)
        chat.add_system_message(f"Report saved: {path}")
        output = self.query_one(OutputPane)
        output.add_system_line(f"Report generated: {path}")

    async def action_show_help(self):
        await self._show_help()

    async def action_quit(self):
        if self.context.commands_run:
            self.context.save()
        self.exit()

    # ── TUI Callbacks (called from agent asyncio tasks) ──

    async def _stream_output(self, line: str):
        """Called by executor when tool output is available."""
        output_pane = self.query_one(OutputPane)
        output_pane.add_output_line(line)

    async def _show_tool_header(self, tool_name: str, params_summary: str):
        output_pane = self.query_one(OutputPane)
        output_pane.add_tool_header(tool_name, params_summary)

    async def _show_ai_message(self, text: str):
        chat = self.query_one(ChatPane)
        chat.add_ai_message(text)

    def _update_status(self, stats: dict):
        """Called by context manager when findings change."""
        status_pane = self.query_one(StatusPane)
        # Update phase in header
        phase = stats.get("phase", "")
        if phase:
            self.sub_title = f"Phase: {phase} | Backend: {self.config.get('backend', '?').upper()}"
        # Use call_from_thread if needed, but since we're in the same event loop this is fine
        status_pane.update_stats(stats)

    async def _show_system_message(self, text: str):
        chat = self.query_one(ChatPane)
        chat.add_system_message(text)

    # ── Helpers ──

    async def _show_tools_list(self):
        from tools.kali_tools import KALI_TOOLS
        from tools.osint import OSINT_TOOLS
        from tools.database import DATABASE_TOOL_SCHEMAS

        output = self.query_one(OutputPane)
        output.add_separator()
        output.add_system_line("AVAILABLE TOOLS")
        output.add_separator()
        output.add_system_line("[Kali Tools]")
        for name in KALI_TOOLS:
            output.add_system_line(f"  • {name}")
        output.add_system_line("[OSINT Tools]")
        for name in OSINT_TOOLS:
            output.add_system_line(f"  • {name}")
        output.add_system_line("[Database Lookups]")
        for schema in DATABASE_TOOL_SCHEMAS:
            output.add_system_line(f"  • {schema['name']}")
        output.add_system_line("[Special Tools]")
        for name in ["write_and_run_script", "git_clone_and_install", "shell_command"]:
            output.add_system_line(f"  • {name}")
        output.add_separator()

    async def _show_help(self):
        chat = self.query_one(ChatPane)
        chat.add_system_message("Commands: /report | /save | /load [id] | /tools | /clear | /backend | /phase <name>")
        chat.add_system_message("Keys: Ctrl+S=Save, F5=Report, Ctrl+C=Quit")

    async def _show_sessions_list(self):
        sessions = ContextManager.list_sessions(self.config["session"]["sessions_dir"])
        output = self.query_one(OutputPane)
        output.add_system_line("SAVED SESSIONS:")
        for s in sessions[:10]:
            output.add_system_line(f"  {s['id']}  {s['goal'][:50]}  [{s['saved_at'][:19]}]")
        if not sessions:
            output.add_system_line("  No saved sessions found.")

    async def _load_session_by_id(self, session_id: str):
        sessions_dir = Path(self.config["session"]["sessions_dir"])
        # Try exact match first, then prefix match
        candidates = list(sessions_dir.glob(f"{session_id}*.json"))
        if not candidates:
            await self._show_system_message(f"Session not found: {session_id}")
            return
        path = candidates[0]
        self.context.load(path)
        await self._show_system_message(f"Session loaded: {path.stem}")
        # Update status pane
        self._update_status(self.context.get_stats())
        chat = self.query_one(ChatPane)
        chat.add_system_message(f"Resumed: {self.context.goal}")

    async def _switch_backend(self):
        current = self.config.get("backend", "claude")
        new_backend = "ollama" if current == "claude" else "claude"
        try:
            self.config["backend"] = new_backend
            if new_backend == "claude":
                from backends.claude import ClaudeBackend
                self.agent.backend = ClaudeBackend(self.config["claude"])
            else:
                from backends.ollama import OllamaBackend
                self.agent.backend = OllamaBackend(self.config["ollama"])
            self.sub_title = f"Backend: {new_backend.upper()}"
            await self._show_system_message(f"Switched backend to: {new_backend}")
        except Exception as e:
            await self._show_system_message(f"Backend switch failed: {e}")

    async def _auto_save_loop(self, interval: int):
        while True:
            await asyncio.sleep(interval)
            if self.context.commands_run:
                self.context.save()

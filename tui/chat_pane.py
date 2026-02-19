"""
AI conversation pane for AIMAL TUI.
Shows the AI's reasoning and accepts user prompts.
"""

from textual.app import ComposeResult
from textual.containers import Vertical
from textual.widgets import Input, RichLog
from textual.message import Message


class ChatPane(Vertical):
    """
    Bottom-left pane: AI conversation + user input.
    """

    DEFAULT_CSS = """
    ChatPane {
        border: solid $primary;
        width: 60%;
        height: 40%;
    }
    ConversationLog {
        height: 1fr;
        overflow-y: scroll;
        padding: 0 1;
        background: $surface;
    }
    PromptInput {
        dock: bottom;
        height: 3;
        border: solid $primary-darken-2;
        background: $surface-darken-1;
    }
    """

    class Submitted(Message):
        def __init__(self, text: str) -> None:
            self.text = text
            super().__init__()

    def compose(self) -> ComposeResult:
        yield ConversationLog(id="conversation-log")
        yield PromptInput(
            placeholder="Type your goal or /command and press Enter…",
            id="prompt-input",
        )

    def on_mount(self):
        self.border_title = "AI CONVERSATION"
        self.query_one(PromptInput).focus()

    def on_prompt_input_submitted(self, event: "PromptInput.Submitted"):
        self.post_message(self.Submitted(event.value))

    def add_user_message(self, text: str):
        log = self.query_one(ConversationLog)
        log.write(f"\n[bold green]YOU ❯[/bold green] {text}")

    def add_ai_message(self, text: str):
        log = self.query_one(ConversationLog)
        log.write(f"\n[bold blue]AIMAL ❯[/bold blue]")
        # Render markdown-like formatting
        for line in text.split("\n"):
            log.write(line)

    def add_system_message(self, text: str):
        log = self.query_one(ConversationLog)
        log.write(f"[dim italic]{text}[/dim italic]")

    def add_welcome(self):
        log = self.query_one(ConversationLog)
        log.write("[bold cyan]╔══════════════════════════════════════╗[/bold cyan]")
        log.write("[bold cyan]║   AIMAL — Autonomous Pentest Agent   ║[/bold cyan]")
        log.write("[bold cyan]╚══════════════════════════════════════╝[/bold cyan]")
        log.write("[dim]Type your goal and press Enter to begin.[/dim]")
        log.write("[dim]Commands: /report /save /load /tools /clear /backend[/dim]")
        log.write("")


class ConversationLog(RichLog):
    DEFAULT_CSS = """
    ConversationLog {
        height: 1fr;
        background: $surface;
        padding: 0 1;
        scrollbar-gutter: stable;
    }
    """

    def on_mount(self):
        self.markup = True
        self.auto_scroll = True
        self.max_lines = 2000


class PromptInput(Input):
    """Input widget with command history (Up/Down navigation)."""

    _history: list[str] = []
    _history_index: int = -1

    class Submitted(Message):
        def __init__(self, value: str) -> None:
            self.value = value
            super().__init__()

    def on_key(self, event) -> None:
        if event.key == "up":
            if self._history and self._history_index < len(self._history) - 1:
                self._history_index += 1
                self.value = self._history[-(self._history_index + 1)]
                self.cursor_position = len(self.value)
            event.prevent_default()

        elif event.key == "down":
            if self._history_index > 0:
                self._history_index -= 1
                self.value = self._history[-(self._history_index + 1)]
                self.cursor_position = len(self.value)
            elif self._history_index == 0:
                self._history_index = -1
                self.value = ""
            event.prevent_default()

        elif event.key == "enter":
            text = self.value.strip()
            if text:
                self._history.append(text)
                self._history_index = -1
                self.post_message(self.Submitted(text))
                self.value = ""
            event.prevent_default()

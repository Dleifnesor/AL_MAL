"""
Live tool output pane for AIMAL TUI.
Streams real-time tool output with syntax highlighting.
"""

import re
from textual.widgets import RichLog


TOOL_HEADER_WIDTH = 60

# Regex patterns for highlighting
_PATTERNS = [
    # CVE references — bold red
    (re.compile(r'(CVE-\d{4}-\d+)'), r'[bold red]\1[/bold red]'),
    # VULNERABLE, CRITICAL keywords — bold red
    (re.compile(r'\b(VULNERABLE|CRITICAL|EXPLOIT|PWNED)\b', re.IGNORECASE), r'[bold red]\1[/bold red]'),
    # HIGH severity keywords — red
    (re.compile(r'\b(HIGH|COMPROMISED|EXPOSED)\b', re.IGNORECASE), r'[red]\1[/red]'),
    # Port/protocol patterns like 22/tcp, 80/tcp — green
    (re.compile(r'\b(\d{1,5}/(tcp|udp))\b'), r'[green]\1[/green]'),
    # Open status — green
    (re.compile(r'\b(open)\b'), r'[green]\1[/green]'),
    # IP addresses — cyan
    (re.compile(r'\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b'), r'[cyan]\1[/cyan]'),
    # URLs — underline
    (re.compile(r'(https?://\S+)'), r'[underline]\1[/underline]'),
    # Error/fail keywords — yellow
    (re.compile(r'\b(ERROR|FAILED|FAIL|WARNING|WARN)\b', re.IGNORECASE), r'[yellow]\1[/yellow]'),
    # Found/success — bold green
    (re.compile(r'\b(FOUND|SUCCESS|VALID|LOGIN)\b', re.IGNORECASE), r'[bold green]\1[/bold green]'),
]

MAX_LINES = 5000


def _highlight(line: str) -> str:
    """Apply Rich markup syntax highlighting to a line of tool output."""
    # Skip lines that already contain Rich markup
    if '[/' in line or '[\b' in line:
        return line
    for pattern, replacement in _PATTERNS:
        line = pattern.sub(replacement, line)
    return line


class OutputPane(RichLog):
    """
    Top pane: streaming live tool output with syntax highlighting.
    """

    DEFAULT_CSS = """
    OutputPane {
        border: solid $accent;
        height: 60%;
        overflow-y: scroll;
        background: $surface;
        padding: 0 1;
    }
    """

    def on_mount(self):
        self.border_title = "LIVE TOOL OUTPUT"
        self.max_lines = MAX_LINES
        self.markup = True
        self.highlight = False  # We handle highlighting ourselves
        self.auto_scroll = True

    def add_tool_header(self, tool_name: str, params_summary: str = ""):
        """Add a visually distinct header when a new tool starts."""
        bar = "─" * TOOL_HEADER_WIDTH
        self.write(f"\n[bold cyan]{bar}[/bold cyan]")
        self.write(f"[bold cyan]▶ {tool_name.upper()}[/bold cyan] [dim]{params_summary}[/dim]")
        self.write(f"[bold cyan]{bar}[/bold cyan]")

    def add_output_line(self, line: str):
        """Add a line of tool output with syntax highlighting."""
        highlighted = _highlight(line.rstrip("\n"))
        self.write(highlighted)

    def add_system_line(self, text: str):
        """Add a system/status message (italic dim)."""
        self.write(f"[dim italic]{text}[/dim italic]")

    def add_separator(self):
        self.write("[dim]" + "─" * TOOL_HEADER_WIDTH + "[/dim]")

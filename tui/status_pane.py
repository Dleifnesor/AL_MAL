"""
Live status and findings pane for AIMAL TUI.
Shows real-time stats: phase, hosts, ports, vulnerabilities, tools used.
"""

from textual.reactive import reactive
from textual.widgets import Static


class StatusPane(Static):
    """
    Bottom-right pane: live stats and findings summary.
    """

    DEFAULT_CSS = """
    StatusPane {
        border: solid $warning;
        width: 40%;
        height: 40%;
        padding: 0 1;
        overflow-y: scroll;
        background: $surface;
    }
    """

    stats: reactive[dict] = reactive({}, layout=True)

    def on_mount(self):
        self.border_title = "STATUS & FINDINGS"
        self.update(self._render_stats({}))

    def watch_stats(self, new_stats: dict):
        self.update(self._render_stats(new_stats))

    def update_stats(self, new_stats: dict):
        self.stats = new_stats

    def _render_stats(self, s: dict) -> str:
        lines = []

        # Phase
        phase = s.get("phase", "Idle")
        phase_color = self._phase_color(phase)
        lines.append(f"[bold yellow]Phase:[/bold yellow] [{phase_color}]{phase}[/{phase_color}]")
        lines.append("")

        # Hosts
        host_count = s.get("host_count", 0)
        total_ports = s.get("total_ports", 0)
        lines.append(f"[bold]Hosts:[/bold] [green]{host_count}[/green]")
        if s.get("hosts"):
            for ip in s["hosts"][:8]:
                lines.append(f"  [dim]•[/dim] [cyan]{ip}[/cyan]")
            if len(s["hosts"]) > 8:
                lines.append(f"  [dim]... +{len(s['hosts'])-8} more[/dim]")
        lines.append(f"[bold]Open Ports:[/bold] [green]{total_ports}[/green]")
        lines.append("")

        # Vulnerabilities
        crit = s.get("vuln_critical", 0)
        high = s.get("vuln_high", 0)
        med = s.get("vuln_medium", 0)
        low = s.get("vuln_low", 0)
        info = s.get("vuln_info", 0)
        total_vulns = s.get("total_vulns", 0)
        lines.append(f"[bold]Vulnerabilities:[/bold] [{'red' if total_vulns > 0 else 'dim'}]{total_vulns}[/{'red' if total_vulns > 0 else 'dim'}]")
        if total_vulns > 0:
            if crit: lines.append(f"  [bold red]  Critical: {crit}[/bold red]")
            if high:  lines.append(f"  [red]  High:     {high}[/red]")
            if med:   lines.append(f"  [yellow]  Medium:   {med}[/yellow]")
            if low:   lines.append(f"  [green]  Low:      {low}[/green]")
            if info:  lines.append(f"  [dim]  Info:     {info}[/dim]")
        lines.append("")

        # Credentials
        cred_count = s.get("credentials", 0)
        if cred_count:
            lines.append(f"[bold red]Credentials:[/bold red] [bold]{cred_count}[/bold]")
            lines.append("")

        # Paths / Emails
        paths = s.get("paths", 0)
        emails = s.get("emails", 0)
        if paths:
            lines.append(f"[bold]Web Paths:[/bold] [green]{paths}[/green]")
        if emails:
            lines.append(f"[bold]Emails:[/bold] [cyan]{emails}[/cyan]")
        if paths or emails:
            lines.append("")

        # Tools used
        tools = s.get("tools_used", [])
        cmds = s.get("commands_run", 0)
        scripts = s.get("scripts_created", [])
        if tools:
            lines.append(f"[bold]Tools Used ({len(tools)}):[/bold]")
            for tool in tools[:10]:
                lines.append(f"  [dim]✓[/dim] {tool}")
            if len(tools) > 10:
                lines.append(f"  [dim]... +{len(tools)-10} more[/dim]")
            lines.append("")
        if scripts:
            lines.append(f"[bold]Scripts:[/bold] [magenta]{len(scripts)}[/magenta]")
            lines.append("")
        if cmds:
            lines.append(f"[dim]Commands run: {cmds}[/dim]")

        return "\n".join(lines)

    @staticmethod
    def _phase_color(phase: str) -> str:
        colors = {
            "Reconnaissance": "cyan",
            "Scanning & Enumeration": "blue",
            "Vulnerability Analysis": "yellow",
            "Exploitation": "red",
            "Post-Exploitation": "bold red",
            "Reporting": "green",
        }
        return colors.get(phase, "white")

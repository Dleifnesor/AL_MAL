"""
Session and context management for AIMAL.
Stores full conversation history, all tool outputs, and structured findings.
Every tool result is persisted and fed back into the AI context.
"""

import json
import logging
import re
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

# ──────────────────────────────────────────────
# Data structures
# ──────────────────────────────────────────────

@dataclass
class HostInfo:
    ip: str
    hostname: str = ""
    os_guess: str = ""
    open_ports: list[int] = field(default_factory=list)
    services: dict[int, str] = field(default_factory=dict)  # port → service/version


@dataclass
class Vulnerability:
    title: str
    severity: str          # Critical / High / Medium / Low / Info
    host: str = ""
    port: int = 0
    description: str = ""
    cve: str = ""
    evidence: str = ""     # raw snippet from tool output
    tool: str = ""
    recommendation: str = ""


@dataclass
class Credential:
    host: str
    service: str
    username: str
    password: str
    tool: str = ""


@dataclass
class CommandLog:
    tool: str
    params: dict
    command_str: str
    full_output: str       # unlimited — full tool output
    timestamp: str
    return_code: int = 0
    timed_out: bool = False


@dataclass
class Findings:
    hosts: list[HostInfo] = field(default_factory=list)
    vulnerabilities: list[Vulnerability] = field(default_factory=list)
    credentials: list[Credential] = field(default_factory=list)
    discovered_paths: list[str] = field(default_factory=list)
    emails: list[str] = field(default_factory=list)
    subdomains: list[str] = field(default_factory=list)
    phase: str = "Reconnaissance"
    tools_used: list[str] = field(default_factory=list)
    scripts_created: list[str] = field(default_factory=list)

    @property
    def total_open_ports(self) -> int:
        return sum(len(h.open_ports) for h in self.hosts)

    def get_host(self, ip: str) -> HostInfo | None:
        return next((h for h in self.hosts if h.ip == ip), None)

    def get_or_create_host(self, ip: str) -> HostInfo:
        host = self.get_host(ip)
        if not host:
            host = HostInfo(ip=ip)
            self.hosts.append(host)
        return host

    def vuln_counts(self) -> dict[str, int]:
        counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
        for v in self.vulnerabilities:
            counts[v.severity] = counts.get(v.severity, 0) + 1
        return counts


# ──────────────────────────────────────────────
# Context Manager
# ──────────────────────────────────────────────

MAX_TOOL_OUTPUT_FOR_AI = 10_000   # chars fed to AI per tool result
FULL_MESSAGE_HISTORY = 20         # messages kept in full before compression


class ContextManager:
    def __init__(self, sessions_dir: str = "sessions/"):
        self.session_id: str = datetime.now().strftime("%Y%m%d_%H%M%S") + "_" + uuid.uuid4().hex[:6]
        self.sessions_dir = Path(sessions_dir)
        self.goal: str = ""
        self.messages: list[dict] = []    # Anthropic-format conversation history
        self.commands_run: list[CommandLog] = []
        self.findings: Findings = Findings()
        self._stats_callback = None       # called when findings change (updates TUI)

    def set_stats_callback(self, callback):
        self._stats_callback = callback

    def _notify_stats(self):
        if self._stats_callback:
            self._stats_callback(self.get_stats())

    # ── Message management ──

    def set_goal(self, goal: str):
        self.goal = goal

    def add_user_message(self, text: str):
        self.messages.append({"role": "user", "content": text})

    def add_assistant_message(self, text: str):
        self.messages.append({"role": "assistant", "content": text})

    def add_assistant_with_tool_calls(self, text: str, tool_calls: list):
        """Add an assistant message that includes both text and tool_use blocks."""
        content = []
        if text:
            content.append({"type": "text", "text": text})
        for tc in tool_calls:
            content.append({
                "type": "tool_use",
                "id": tc.id,
                "name": tc.name,
                "input": tc.input,
            })
        self.messages.append({"role": "assistant", "content": content})

    def add_tool_results(self, tool_results: list[dict]):
        """
        Add tool results as a user message (Anthropic format).
        Each result: {"tool_use_id": str, "content": str}
        Full outputs are stored in commands_run; truncated versions go into messages.
        """
        content_blocks = []
        for result in tool_results:
            content_blocks.append({
                "type": "tool_result",
                "tool_use_id": result["tool_use_id"],
                "content": result["content_for_ai"],  # truncated
            })
        self.messages.append({"role": "user", "content": content_blocks})

    def log_command(self, tool: str, params: dict, command_str: str,
                    full_output: str, return_code: int = 0, timed_out: bool = False):
        """Store complete tool output in the audit log (no truncation)."""
        entry = CommandLog(
            tool=tool,
            params=params,
            command_str=command_str,
            full_output=full_output,
            timestamp=datetime.now().isoformat(),
            return_code=return_code,
            timed_out=timed_out,
        )
        self.commands_run.append(entry)

        # Track tools used
        if tool not in self.findings.tools_used:
            self.findings.tools_used.append(tool)

    def truncate_for_ai(self, full_output: str, tool_name: str) -> str:
        """Truncate tool output to fit AI context window while preserving structure."""
        if len(full_output) <= MAX_TOOL_OUTPUT_FOR_AI:
            return full_output
        truncated = full_output[:MAX_TOOL_OUTPUT_FOR_AI]
        line_count = full_output.count("\n")
        truncated += f"\n\n[output truncated — {len(full_output):,} chars / {line_count:,} lines total. Key findings extracted to session context.]"
        return truncated

    def build_messages(self) -> list[dict]:
        """
        Build the messages array for the next API call.
        - Last FULL_MESSAGE_HISTORY messages kept in full
        - Older tool_result content compressed to summaries
        """
        if len(self.messages) <= FULL_MESSAGE_HISTORY:
            return list(self.messages)

        recent = self.messages[-FULL_MESSAGE_HISTORY:]
        older = self.messages[:-FULL_MESSAGE_HISTORY]
        compressed = self._compress_older_messages(older)
        return compressed + recent

    def _compress_older_messages(self, messages: list[dict]) -> list[dict]:
        """Replace large tool_result blocks with compact summaries."""
        compressed = []
        for msg in messages:
            if msg["role"] == "user" and isinstance(msg["content"], list):
                new_content = []
                for block in msg["content"]:
                    if block.get("type") == "tool_result":
                        content = block.get("content", "")
                        if len(content) > 500:
                            block = {
                                **block,
                                "content": f"[compressed — {len(content):,} chars. Findings extracted to session context.]"
                            }
                    new_content.append(block)
                compressed.append({**msg, "content": new_content})
            else:
                compressed.append(msg)
        return compressed

    def build_system_prompt(self, base_system_prompt: str) -> str:
        """Inject current findings summary into the system prompt."""
        findings_summary = self.generate_findings_summary()
        phase = self.findings.phase
        return f"{base_system_prompt}\n\n## CURRENT SESSION STATE\nPhase: {phase}\n\n{findings_summary}"

    def generate_findings_summary(self) -> str:
        """Compact text summary of all findings for system prompt injection."""
        f = self.findings
        lines = ["### Accumulated Findings"]

        if f.hosts:
            lines.append(f"\n**Hosts ({len(f.hosts)}):**")
            for h in f.hosts:
                ports_str = ", ".join(str(p) for p in h.open_ports[:20])
                if len(h.open_ports) > 20:
                    ports_str += f" (+{len(h.open_ports)-20} more)"
                lines.append(f"  - {h.ip} {f'({h.hostname})' if h.hostname else ''}: ports [{ports_str}] {f'OS: {h.os_guess}' if h.os_guess else ''}")

        if f.vulnerabilities:
            counts = f.vuln_counts()
            lines.append(f"\n**Vulnerabilities:** Critical:{counts['Critical']} High:{counts['High']} Medium:{counts['Medium']} Low:{counts['Low']} Info:{counts['Info']}")
            for v in f.vulnerabilities[-10:]:  # last 10
                lines.append(f"  - [{v.severity}] {v.title} @ {v.host}{':%d' % v.port if v.port else ''} {f'({v.cve})' if v.cve else ''}")

        if f.credentials:
            lines.append(f"\n**Credentials ({len(f.credentials)}):**")
            for c in f.credentials:
                lines.append(f"  - {c.service}://{c.username}:{c.password}@{c.host}")

        if f.discovered_paths:
            lines.append(f"\n**Discovered Paths ({len(f.discovered_paths)}):** {', '.join(f.discovered_paths[:15])}")

        if f.emails:
            lines.append(f"\n**Emails ({len(f.emails)}):** {', '.join(f.emails[:10])}")

        if f.subdomains:
            lines.append(f"\n**Subdomains ({len(f.subdomains)}):** {', '.join(f.subdomains[:10])}")

        if not any([f.hosts, f.vulnerabilities, f.credentials, f.discovered_paths]):
            lines.append("No findings yet — session just started.")

        return "\n".join(lines)

    # ── Findings extraction ──

    def process_findings(self, tool_name: str, output: str):
        """Parse tool output and update structured findings."""
        extractors = {
            "nmap": self._extract_nmap,
            "nikto": self._extract_nikto,
            "gobuster": self._extract_gobuster,
            "dirb": self._extract_dirb,
            "wfuzz": self._extract_wfuzz,
            "hydra": self._extract_hydra,
            "sqlmap": self._extract_sqlmap,
            "theHarvester": self._extract_theharvester,
            "shodan_lookup": self._extract_shodan,
        }
        extractor = extractors.get(tool_name)
        if extractor:
            extractor(output)

        # Generic CVE extraction for any tool
        self._extract_cves(tool_name, output)
        self._notify_stats()

    def _extract_nmap(self, output: str):
        # Extract hosts that are up
        host_pattern = re.compile(r"Nmap scan report for (?:(\S+) \()?(\d+\.\d+\.\d+\.\d+)\)?")
        port_pattern = re.compile(r"(\d+)/(tcp|udp)\s+open\s+(\S+)(?:\s+(.+))?")
        os_pattern = re.compile(r"OS details?: (.+)")

        current_ip = None
        for line in output.splitlines():
            m = host_pattern.search(line)
            if m:
                hostname = m.group(1) or ""
                current_ip = m.group(2)
                host = self.findings.get_or_create_host(current_ip)
                if hostname:
                    host.hostname = hostname
                continue

            if current_ip:
                m = port_pattern.search(line)
                if m:
                    port = int(m.group(1))
                    service = m.group(3)
                    version = (m.group(4) or "").strip()
                    host = self.findings.get_or_create_host(current_ip)
                    if port not in host.open_ports:
                        host.open_ports.append(port)
                    host.services[port] = f"{service} {version}".strip()

                m = os_pattern.search(line)
                if m and current_ip:
                    self.findings.get_or_create_host(current_ip).os_guess = m.group(1).strip()

    def _extract_nikto(self, output: str):
        vuln_pattern = re.compile(r"\+ (.*(?:OSVDB|CVE|vulnerability|vulnerable|XSS|injection|exposed|disclosure).*)", re.IGNORECASE)
        host_pattern = re.compile(r"Target IP:\s+(\S+)")
        port_pattern = re.compile(r"Target Port:\s+(\d+)")

        current_host = ""
        current_port = 0
        for line in output.splitlines():
            m = host_pattern.search(line)
            if m:
                current_host = m.group(1)
            m = port_pattern.search(line)
            if m:
                current_port = int(m.group(1))
            m = vuln_pattern.search(line)
            if m:
                desc = m.group(1).strip()
                cve = re.search(r"CVE-\d{4}-\d+", desc)
                self.findings.vulnerabilities.append(Vulnerability(
                    title=desc[:100],
                    severity="Medium",
                    host=current_host,
                    port=current_port,
                    description=desc,
                    cve=cve.group(0) if cve else "",
                    evidence=line.strip(),
                    tool="nikto",
                ))

    def _extract_gobuster(self, output: str):
        path_pattern = re.compile(r"/([\w./\-_%]+)\s+\(Status:\s*(\d+)\)")
        for line in output.splitlines():
            m = path_pattern.search(line)
            if m:
                path = "/" + m.group(1)
                status = m.group(2)
                if status.startswith("2") or status.startswith("3"):
                    if path not in self.findings.discovered_paths:
                        self.findings.discovered_paths.append(path)

    def _extract_dirb(self, output: str):
        path_pattern = re.compile(r"==> DIRECTORY: (https?://\S+)|URL: (https?://\S+)")
        for line in output.splitlines():
            m = path_pattern.search(line)
            if m:
                path = (m.group(1) or m.group(2)).strip()
                if path not in self.findings.discovered_paths:
                    self.findings.discovered_paths.append(path)

    def _extract_wfuzz(self, output: str):
        # wfuzz CSV-like output: ID | Response | Lines | Words | Chars | Payload
        path_pattern = re.compile(r'"(/[^"]+)"')
        for line in output.splitlines():
            m = path_pattern.search(line)
            if m:
                path = m.group(1)
                if path not in self.findings.discovered_paths:
                    self.findings.discovered_paths.append(path)

    def _extract_hydra(self, output: str):
        cred_pattern = re.compile(
            r"\[(\d+)\]\[(\w+)\] host: (\S+)\s+login: (\S+)\s+password: (\S+)"
        )
        for line in output.splitlines():
            m = cred_pattern.search(line)
            if m:
                self.findings.credentials.append(Credential(
                    host=m.group(3),
                    service=m.group(2),
                    username=m.group(4),
                    password=m.group(5),
                    tool="hydra",
                ))

    def _extract_sqlmap(self, output: str):
        vuln_pattern = re.compile(r"Parameter: (.+) \((.+)\)\s*Type: (.+)", re.IGNORECASE)
        host_pattern = re.compile(r"target URL content is stable")
        for line in output.splitlines():
            m = vuln_pattern.search(line)
            if m:
                self.findings.vulnerabilities.append(Vulnerability(
                    title=f"SQL Injection: {m.group(1)} ({m.group(2)})",
                    severity="Critical",
                    description=f"SQLi type: {m.group(3)}",
                    evidence=line.strip(),
                    tool="sqlmap",
                ))

    def _extract_theharvester(self, output: str):
        email_pattern = re.compile(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}")
        subdomain_pattern = re.compile(r"(?:^|\s)([a-zA-Z0-9\-]+\.[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,})")
        for line in output.splitlines():
            for email in email_pattern.findall(line):
                if email not in self.findings.emails:
                    self.findings.emails.append(email)
            for sub in subdomain_pattern.findall(line):
                if sub not in self.findings.subdomains:
                    self.findings.subdomains.append(sub)

    def _extract_shodan(self, output: str):
        # output is JSON-like text from the database lookup tool
        try:
            data = json.loads(output)
            ip = data.get("ip_str", "")
            if ip:
                host = self.findings.get_or_create_host(ip)
                for port_data in data.get("data", []):
                    port = port_data.get("port")
                    if port and port not in host.open_ports:
                        host.open_ports.append(port)
                        host.services[port] = port_data.get("product", "") or port_data.get("transport", "")
                vulns = data.get("vulns", {})
                for cve_id, vuln_info in vulns.items():
                    self.findings.vulnerabilities.append(Vulnerability(
                        title=f"Shodan: {cve_id}",
                        severity="High",
                        host=ip,
                        description=str(vuln_info),
                        cve=cve_id,
                        tool="shodan",
                    ))
        except (json.JSONDecodeError, AttributeError):
            pass

    def _extract_cves(self, tool_name: str, output: str):
        cve_pattern = re.compile(r"(CVE-\d{4}-\d+)")
        found = cve_pattern.findall(output)
        existing_cves = {v.cve for v in self.findings.vulnerabilities}
        for cve in set(found):
            if cve not in existing_cves:
                self.findings.vulnerabilities.append(Vulnerability(
                    title=f"CVE Reference: {cve}",
                    severity="High",
                    cve=cve,
                    evidence=f"Found in {tool_name} output",
                    tool=tool_name,
                ))
                existing_cves.add(cve)

    # ── Stats for TUI ──

    def get_stats(self) -> dict:
        counts = self.findings.vuln_counts()
        return {
            "phase": self.findings.phase,
            "hosts": [h.ip for h in self.findings.hosts],
            "host_count": len(self.findings.hosts),
            "total_ports": self.findings.total_open_ports,
            "open_ports": [p for h in self.findings.hosts for p in h.open_ports],
            "vuln_critical": counts["Critical"],
            "vuln_high": counts["High"],
            "vuln_medium": counts["Medium"],
            "vuln_low": counts["Low"],
            "vuln_info": counts["Info"],
            "total_vulns": len(self.findings.vulnerabilities),
            "credentials": len(self.findings.credentials),
            "paths": len(self.findings.discovered_paths),
            "emails": len(self.findings.emails),
            "tools_used": self.findings.tools_used,
            "scripts_created": self.findings.scripts_created,
            "commands_run": len(self.commands_run),
        }

    def set_phase(self, phase: str):
        self.findings.phase = phase
        self._notify_stats()

    # ── Persistence ──

    def save(self) -> Path:
        self.sessions_dir.mkdir(parents=True, exist_ok=True)
        path = self.sessions_dir / f"{self.session_id}.json"

        data = {
            "session_id": self.session_id,
            "goal": self.goal,
            "messages": self.messages,
            "commands_run": [asdict(c) for c in self.commands_run],
            "findings": asdict(self.findings),
            "saved_at": datetime.now().isoformat(),
        }
        with open(path, "w") as f:
            json.dump(data, f, indent=2, default=str)
        logger.info(f"Session saved: {path}")
        return path

    def load(self, session_path: Path):
        with open(session_path) as f:
            data = json.load(f)
        self.session_id = data["session_id"]
        self.goal = data["goal"]
        self.messages = data["messages"]
        self.commands_run = [CommandLog(**c) for c in data["commands_run"]]
        self.findings = self._deserialize_findings(data["findings"])
        logger.info(f"Session loaded: {session_path}")

    def _deserialize_findings(self, data: dict) -> Findings:
        f = Findings()
        f.hosts = [HostInfo(**h) for h in data.get("hosts", [])]
        f.vulnerabilities = [Vulnerability(**v) for v in data.get("vulnerabilities", [])]
        f.credentials = [Credential(**c) for c in data.get("credentials", [])]
        f.discovered_paths = data.get("discovered_paths", [])
        f.emails = data.get("emails", [])
        f.subdomains = data.get("subdomains", [])
        f.phase = data.get("phase", "Reconnaissance")
        f.tools_used = data.get("tools_used", [])
        f.scripts_created = data.get("scripts_created", [])
        return f

    @classmethod
    def list_sessions(cls, sessions_dir: str = "sessions/") -> list[dict]:
        sessions = []
        for f in sorted(Path(sessions_dir).glob("*.json"), reverse=True):
            try:
                with open(f) as fp:
                    data = json.load(fp)
                sessions.append({
                    "id": data.get("session_id", f.stem),
                    "goal": data.get("goal", ""),
                    "saved_at": data.get("saved_at", ""),
                    "path": str(f),
                })
            except Exception:
                pass
        return sessions

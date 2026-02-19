"""
Goal decomposition and initial planning for AIMAL.
Pattern-matches the user's goal and generates structured guidance
that is injected into the first user message.
"""

import re
from dataclasses import dataclass, field
from enum import Enum


class PentestPhase(str, Enum):
    RECON = "Reconnaissance"
    SCANNING = "Scanning & Enumeration"
    VULN_ANALYSIS = "Vulnerability Analysis"
    EXPLOITATION = "Exploitation"
    POST_EXPLOITATION = "Post-Exploitation"
    REPORTING = "Reporting"


@dataclass
class TargetInfo:
    raw: str
    target_type: str  # ip, cidr, domain, url, application
    hosts: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)


@dataclass
class PentestPlan:
    goal: str
    target: TargetInfo
    suggested_phases: list[PentestPhase]
    starting_tools: list[str]
    scope_notes: str
    plan_text: str  # injected into first user message


class Planner:
    def decompose_goal(self, goal: str) -> PentestPlan:
        target = self._extract_target(goal)
        phases = self._suggest_phases(goal, target)
        starting_tools = self._suggest_starting_tools(target)
        scope_notes = self._extract_scope_notes(goal)
        plan_text = self._generate_plan_text(goal, target, phases, starting_tools, scope_notes)

        return PentestPlan(
            goal=goal,
            target=target,
            suggested_phases=phases,
            starting_tools=starting_tools,
            scope_notes=scope_notes,
            plan_text=plan_text,
        )

    def _extract_target(self, goal: str) -> TargetInfo:
        raw_target = ""
        target_type = "unknown"
        hosts = []
        domains = []
        urls = []

        # URL pattern
        url_match = re.search(r'https?://[^\s]+', goal)
        if url_match:
            url = url_match.group(0)
            urls.append(url)
            target_type = "url"
            raw_target = url
            domain_match = re.search(r'https?://([^/\s]+)', url)
            if domain_match:
                domains.append(domain_match.group(1))

        # CIDR pattern
        cidr_match = re.search(r'\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/\d{1,2})\b', goal)
        if cidr_match and not raw_target:
            raw_target = cidr_match.group(1)
            target_type = "cidr"
            hosts.append(raw_target)

        # IP range (e.g. 192.168.1.1-50)
        range_match = re.search(r'\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}-\d+)\b', goal)
        if range_match and not raw_target:
            raw_target = range_match.group(1)
            target_type = "range"
            hosts.append(raw_target)

        # Single IP
        ip_match = re.search(r'\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b', goal)
        if ip_match and not raw_target:
            raw_target = ip_match.group(1)
            target_type = "ip"
            hosts.append(raw_target)

        # Domain name
        domain_match = re.search(r'\b([a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.(?:com|org|net|io|co|uk|de|fr|local|internal|lan|htb|thm))\b', goal)
        if domain_match and not raw_target:
            raw_target = domain_match.group(0)
            target_type = "domain"
            domains.append(raw_target)

        if not raw_target:
            raw_target = goal
            target_type = "unknown"

        return TargetInfo(
            raw=raw_target,
            target_type=target_type,
            hosts=hosts,
            domains=domains,
            urls=urls,
        )

    def _suggest_phases(self, goal: str, target: TargetInfo) -> list[PentestPhase]:
        goal_lower = goal.lower()

        # Full pentest → all phases
        if any(kw in goal_lower for kw in ["full", "complete", "all", "pentest", "assessment", "audit"]):
            return list(PentestPhase)

        # Web-focused
        if any(kw in goal_lower for kw in ["web", "http", "api", "sql", "xss", "injection"]) or target.target_type in ("url", "domain"):
            return [PentestPhase.RECON, PentestPhase.SCANNING, PentestPhase.VULN_ANALYSIS, PentestPhase.EXPLOITATION, PentestPhase.REPORTING]

        # OSINT only
        if any(kw in goal_lower for kw in ["osint", "recon", "reconnaissance", "information gathering"]):
            return [PentestPhase.RECON, PentestPhase.REPORTING]

        # Network scan
        if any(kw in goal_lower for kw in ["scan", "discover", "enumerate", "port"]):
            return [PentestPhase.RECON, PentestPhase.SCANNING, PentestPhase.VULN_ANALYSIS, PentestPhase.REPORTING]

        # Exploitation
        if any(kw in goal_lower for kw in ["exploit", "compromise", "hack", "pwn", "shell"]):
            return [PentestPhase.SCANNING, PentestPhase.VULN_ANALYSIS, PentestPhase.EXPLOITATION, PentestPhase.POST_EXPLOITATION, PentestPhase.REPORTING]

        # Default: full
        return list(PentestPhase)

    def _suggest_starting_tools(self, target: TargetInfo) -> list[str]:
        if target.target_type in ("ip", "cidr", "range"):
            return ["nmap", "masscan"]
        elif target.target_type == "domain":
            return ["whois", "dig", "theHarvester", "nmap"]
        elif target.target_type == "url":
            return ["whatweb", "nikto", "gobuster", "curl"]
        elif target.target_type == "unknown":
            return ["nmap", "theHarvester"]
        return ["nmap"]

    def _extract_scope_notes(self, goal: str) -> str:
        notes = []
        goal_lower = goal.lower()

        if "web" in goal_lower or "http" in goal_lower:
            notes.append("Focus on web application attack surface")
        if "passive" in goal_lower or "osint" in goal_lower:
            notes.append("Passive/OSINT only — no active scanning")
        if "stealth" in goal_lower or "quiet" in goal_lower:
            notes.append("Use stealth techniques — slow nmap timing, avoid IDS triggers")
        if "internal" in goal_lower or "lan" in goal_lower:
            notes.append("Internal network assessment")
        if "ctf" in goal_lower or "hackthebox" in goal_lower or "htb" in goal_lower or "tryhackme" in goal_lower or "thm" in goal_lower:
            notes.append("CTF/lab environment — escalating exploitation is appropriate")

        return "; ".join(notes) if notes else "Standard penetration test engagement"

    def _generate_plan_text(
        self,
        goal: str,
        target: TargetInfo,
        phases: list[PentestPhase],
        starting_tools: list[str],
        scope_notes: str,
    ) -> str:
        phase_list = " → ".join(p.value for p in phases)
        tools_str = ", ".join(starting_tools)
        target_str = f"{target.target_type.upper()}: {target.raw}" if target.raw != goal else "target as described"

        return (
            f"**Target**: {target_str}\n"
            f"**Scope**: {scope_notes}\n"
            f"**Suggested Phases**: {phase_list}\n"
            f"**Suggested Starting Tools**: {tools_str}\n\n"
            f"Begin the assessment. Follow the methodology and adapt based on what you discover. "
            f"Be thorough and document all findings."
        )

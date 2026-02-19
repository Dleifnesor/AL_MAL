"""
OSINT tool definitions for AIMAL.
theHarvester, sherlock, spiderfoot, recon-ng, and others.
"""

import shlex
from tools.kali_tools import ToolDefinition


def _build_theharvester(p: dict) -> list[str]:
    cmd = ["theHarvester", "-d", p["domain"], "-b", p.get("sources", "all")]
    if p.get("limit"):
        cmd.extend(["-l", str(p["limit"])])
    if p.get("shodan"):
        cmd.append("-s")
    if p.get("dns_brute"):
        cmd.extend(["-c"])
    return cmd


def _build_sherlock(p: dict) -> list[str]:
    cmd = ["sherlock"]
    if p.get("timeout"):
        cmd.extend(["--timeout", str(p["timeout"])])
    if p.get("print_found"):
        cmd.append("--print-found")
    cmd.extend(p["usernames"] if isinstance(p["usernames"], list) else [p["usernames"]])
    return cmd


def _build_spiderfoot(p: dict) -> list[str]:
    # SpiderFoot CLI scan
    cmd = ["python3", "/opt/spiderfoot/sf.py"]
    cmd.extend(["-s", p["target"]])
    if p.get("modules"):
        cmd.extend(["-m", p["modules"]])
    else:
        cmd.extend(["-t", p.get("target_type", "INTERNET_NAME")])
    cmd.extend(["-o", "csv"])
    return cmd


def _build_recon_ng(p: dict) -> list[str]:
    # recon-ng with marketplace module
    commands = p.get("commands", "")
    cmd = ["recon-ng", "--no-check"]
    if commands:
        cmd.extend(["-x", commands])
    return cmd


def _build_whois(p: dict) -> list[str]:
    cmd = ["whois", p["target"]]
    return cmd


def _build_dig(p: dict) -> list[str]:
    cmd = ["dig"]
    if p.get("record_type"):
        cmd.extend([p["record_type"]])
    cmd.append(p["domain"])
    if p.get("nameserver"):
        cmd.extend(["@" + p["nameserver"]])
    if p.get("extra_flags"):
        cmd.extend(shlex.split(p["extra_flags"]))
    return cmd


def _build_dnsenum(p: dict) -> list[str]:
    cmd = ["dnsenum", "--nocolor"]
    if p.get("wordlist"):
        cmd.extend(["-f", p["wordlist"]])
    if p.get("threads"):
        cmd.extend(["--threads", str(p["threads"])])
    cmd.append(p["domain"])
    return cmd


def _build_dnsrecon(p: dict) -> list[str]:
    cmd = ["dnsrecon", "-d", p["domain"]]
    if p.get("scan_type"):
        cmd.extend(["-t", p["scan_type"]])
    if p.get("wordlist"):
        cmd.extend(["-D", p["wordlist"]])
    return cmd


def _build_sublist3r(p: dict) -> list[str]:
    cmd = ["sublist3r", "-d", p["domain"]]
    if p.get("threads"):
        cmd.extend(["-t", str(p["threads"])])
    if p.get("output_file"):
        cmd.extend(["-o", p["output_file"]])
    if p.get("brute_force"):
        cmd.append("-b")
    return cmd


def _build_amass(p: dict) -> list[str]:
    cmd = ["amass", p.get("mode", "enum")]
    cmd.extend(["-d", p["domain"]])
    if p.get("passive"):
        cmd.append("-passive")
    if p.get("output_file"):
        cmd.extend(["-o", p["output_file"]])
    if p.get("extra_flags"):
        cmd.extend(shlex.split(p["extra_flags"]))
    return cmd


def _build_metagoofil(p: dict) -> list[str]:
    cmd = ["metagoofil", "-d", p["domain"], "-t", p.get("file_types", "pdf,doc,xls")]
    if p.get("limit"):
        cmd.extend(["-l", str(p["limit"])])
    cmd.extend(["-o", "/tmp/aimal_workspace/metagoofil"])
    return cmd


OSINT_TOOLS: dict[str, ToolDefinition] = {
    "theHarvester": ToolDefinition(
        name="theHarvester",
        binary="theHarvester",
        apt_package="theharvester",
        description=(
            "OSINT tool for gathering emails, subdomains, hosts, employee names, "
            "open ports from public sources (Google, Bing, LinkedIn, Shodan, etc.)."
        ),
        parameter_schema={
            "type": "object",
            "properties": {
                "domain": {"type": "string", "description": "Target domain to harvest"},
                "sources": {
                    "type": "string",
                    "description": "Data sources: 'all', or comma-separated: 'google,bing,linkedin,shodan,virustotal'",
                    "default": "all",
                },
                "limit": {"type": "integer", "description": "Max results per source", "default": 500},
                "shodan": {"type": "boolean", "description": "Include Shodan lookup"},
                "dns_brute": {"type": "boolean", "description": "Perform DNS brute force"},
            },
            "required": ["domain"],
        },
        command_builder=_build_theharvester,
        timeout=300,
    ),

    "sherlock": ToolDefinition(
        name="sherlock",
        binary="sherlock",
        apt_package="",  # installed via pip / GitHub
        description="Search for username across 300+ social media platforms and websites.",
        parameter_schema={
            "type": "object",
            "properties": {
                "usernames": {
                    "oneOf": [
                        {"type": "string"},
                        {"type": "array", "items": {"type": "string"}},
                    ],
                    "description": "Username or list of usernames to search",
                },
                "timeout": {"type": "integer", "default": 60},
                "print_found": {"type": "boolean", "description": "Print only found accounts", "default": True},
            },
            "required": ["usernames"],
        },
        command_builder=_build_sherlock,
        timeout=300,
    ),

    "spiderfoot": ToolDefinition(
        name="spiderfoot",
        binary="python3",
        apt_package="",  # installed from GitHub
        description=(
            "Automated OSINT framework. Collects data from 200+ sources including "
            "DNS, WHOIS, Shodan, social media, dark web, and more."
        ),
        parameter_schema={
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "IP, domain, email, username, or phone"},
                "target_type": {
                    "type": "string",
                    "description": "INTERNET_NAME, IP_ADDRESS, EMAILADDR, USERNAME",
                    "default": "INTERNET_NAME",
                },
                "modules": {"type": "string", "description": "Comma-separated module names (empty = all)"},
            },
            "required": ["target"],
        },
        command_builder=_build_spiderfoot,
        timeout=600,
    ),

    "recon_ng": ToolDefinition(
        name="recon_ng",
        binary="recon-ng",
        apt_package="recon-ng",
        description="Modular OSINT framework similar to Metasploit. Use for structured reconnaissance.",
        parameter_schema={
            "type": "object",
            "properties": {
                "commands": {
                    "type": "string",
                    "description": "Semicolon-separated recon-ng commands to run",
                },
            },
            "required": ["commands"],
        },
        command_builder=_build_recon_ng,
        timeout=300,
    ),

    "whois": ToolDefinition(
        name="whois",
        binary="whois",
        apt_package="whois",
        description="Domain/IP WHOIS lookup. Gets registration info, owner details, registrar, dates.",
        parameter_schema={
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Domain name or IP address"},
            },
            "required": ["target"],
        },
        command_builder=_build_whois,
        timeout=30,
    ),

    "dig": ToolDefinition(
        name="dig",
        binary="dig",
        apt_package="dnsutils",
        description="DNS lookup tool. Query A, AAAA, MX, NS, TXT, SOA, CNAME records. Use for DNS enumeration.",
        parameter_schema={
            "type": "object",
            "properties": {
                "domain": {"type": "string"},
                "record_type": {
                    "type": "string",
                    "description": "DNS record type: A, AAAA, MX, NS, TXT, SOA, CNAME, ANY",
                    "default": "ANY",
                },
                "nameserver": {"type": "string", "description": "DNS server to query"},
                "extra_flags": {"type": "string"},
            },
            "required": ["domain"],
        },
        command_builder=_build_dig,
        timeout=30,
    ),

    "dnsenum": ToolDefinition(
        name="dnsenum",
        binary="dnsenum",
        apt_package="dnsenum",
        description="DNS enumeration tool. Zone transfers, brute-force subdomains, reverse lookups.",
        parameter_schema={
            "type": "object",
            "properties": {
                "domain": {"type": "string"},
                "wordlist": {"type": "string", "description": "Subdomain wordlist"},
                "threads": {"type": "integer", "default": 10},
            },
            "required": ["domain"],
        },
        command_builder=_build_dnsenum,
        timeout=300,
    ),

    "dnsrecon": ToolDefinition(
        name="dnsrecon",
        binary="dnsrecon",
        apt_package="dnsrecon",
        description="DNS reconnaissance. Standard enum, zone transfers, reverse lookups, subdomain brute force.",
        parameter_schema={
            "type": "object",
            "properties": {
                "domain": {"type": "string"},
                "scan_type": {
                    "type": "string",
                    "description": "std, rvl, brt, srv, axfr, zonewalk. Default: std",
                    "default": "std",
                },
                "wordlist": {"type": "string"},
            },
            "required": ["domain"],
        },
        command_builder=_build_dnsrecon,
        timeout=300,
    ),

    "sublist3r": ToolDefinition(
        name="sublist3r",
        binary="sublist3r",
        apt_package="sublist3r",
        description="Subdomain enumeration using OSINT sources: Google, Yahoo, Bing, DNSDumpster, VirusTotal.",
        parameter_schema={
            "type": "object",
            "properties": {
                "domain": {"type": "string"},
                "threads": {"type": "integer", "default": 30},
                "brute_force": {"type": "boolean", "description": "Enable brute-force subdomain enumeration"},
                "output_file": {"type": "string"},
            },
            "required": ["domain"],
        },
        command_builder=_build_sublist3r,
        timeout=300,
    ),

    "amass": ToolDefinition(
        name="amass",
        binary="amass",
        apt_package="amass",
        description="In-depth subdomain enumeration and DNS attack surface mapping.",
        parameter_schema={
            "type": "object",
            "properties": {
                "domain": {"type": "string"},
                "mode": {"type": "string", "enum": ["enum", "intel", "viz", "track"], "default": "enum"},
                "passive": {"type": "boolean", "description": "Passive mode (no active DNS brute force)"},
                "output_file": {"type": "string"},
                "extra_flags": {"type": "string"},
            },
            "required": ["domain"],
        },
        command_builder=_build_amass,
        timeout=600,
    ),

    "metagoofil": ToolDefinition(
        name="metagoofil",
        binary="metagoofil",
        apt_package="metagoofil",
        description="Extract metadata from public documents (PDF, DOC, XLS) to find usernames, software versions, paths.",
        parameter_schema={
            "type": "object",
            "properties": {
                "domain": {"type": "string"},
                "file_types": {"type": "string", "description": "File types: 'pdf,doc,xls,ppt'", "default": "pdf,doc,xls"},
                "limit": {"type": "integer", "description": "Max files to download", "default": 20},
            },
            "required": ["domain"],
        },
        command_builder=_build_metagoofil,
        timeout=300,
    ),
}


def get_osint_tool_schemas() -> list[dict]:
    """Return OSINT tool schemas in Anthropic tool_use format."""
    return [
        {
            "name": td.name,
            "description": td.description,
            "input_schema": td.parameter_schema,
        }
        for td in OSINT_TOOLS.values()
    ]


def get_osint_tool(name: str) -> ToolDefinition | None:
    return OSINT_TOOLS.get(name)

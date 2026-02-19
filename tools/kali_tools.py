"""
Kali Linux tool definitions for AIMAL.
Each ToolDefinition provides the AI with a schema and maps to a command builder.
"""

import shlex
from dataclasses import dataclass, field
from typing import Callable


@dataclass
class ToolDefinition:
    name: str
    binary: str
    description: str
    parameter_schema: dict
    command_builder: Callable[[dict], list[str]]
    timeout: int = 300
    requires_root: bool = False
    apt_package: str = ""  # package name for apt install if missing


# ──────────────────────────────────────────────
# Command builders
# ──────────────────────────────────────────────

def _build_nmap(p: dict) -> list[str]:
    cmd = ["nmap"]
    scan_type = p.get("scan_type", "-sV")
    if scan_type:
        cmd.extend(scan_type.split())
    if p.get("ports"):
        cmd.extend(["-p", p["ports"]])
    if p.get("scripts"):
        cmd.extend(["--script", p["scripts"]])
    if p.get("os_detection"):
        cmd.append("-O")
    if p.get("timing"):
        cmd.append(f"-T{p['timing']}")
    else:
        cmd.append("-T4")
    if p.get("output_file"):
        cmd.extend(["-oN", p["output_file"]])
    if p.get("extra_flags"):
        cmd.extend(shlex.split(p["extra_flags"]))
    cmd.append(p["target"])
    return cmd


def _build_nikto(p: dict) -> list[str]:
    cmd = ["nikto", "-h", p["target"]]
    if p.get("port"):
        cmd.extend(["-p", str(p["port"])])
    if p.get("ssl"):
        cmd.append("-ssl")
    if p.get("plugins"):
        cmd.extend(["-Plugins", p["plugins"]])
    if p.get("extra_flags"):
        cmd.extend(shlex.split(p["extra_flags"]))
    return cmd


def _build_gobuster(p: dict) -> list[str]:
    mode = p.get("mode", "dir")
    cmd = ["gobuster", mode, "-u", p["url"]]
    if p.get("wordlist"):
        cmd.extend(["-w", p["wordlist"]])
    else:
        cmd.extend(["-w", "/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt"])
    if p.get("extensions"):
        cmd.extend(["-x", p["extensions"]])
    if p.get("threads"):
        cmd.extend(["-t", str(p["threads"])])
    else:
        cmd.extend(["-t", "50"])
    if p.get("status_codes"):
        cmd.extend(["-s", p["status_codes"]])
    if p.get("extra_flags"):
        cmd.extend(shlex.split(p["extra_flags"]))
    return cmd


def _build_sqlmap(p: dict) -> list[str]:
    cmd = ["sqlmap", "-u", p["url"], "--batch"]
    if p.get("data"):
        cmd.extend(["--data", p["data"]])
    if p.get("cookie"):
        cmd.extend(["--cookie", p["cookie"]])
    if p.get("level"):
        cmd.extend(["--level", str(p["level"])])
    if p.get("risk"):
        cmd.extend(["--risk", str(p["risk"])])
    if p.get("technique"):
        cmd.extend(["--technique", p["technique"]])
    if p.get("dump"):
        cmd.append("--dump")
    if p.get("dbms"):
        cmd.extend(["--dbms", p["dbms"]])
    if p.get("extra_flags"):
        cmd.extend(shlex.split(p["extra_flags"]))
    return cmd


def _build_hydra(p: dict) -> list[str]:
    cmd = ["hydra"]
    if p.get("username"):
        cmd.extend(["-l", p["username"]])
    elif p.get("username_file"):
        cmd.extend(["-L", p["username_file"]])
    if p.get("password"):
        cmd.extend(["-p", p["password"]])
    elif p.get("password_file"):
        cmd.extend(["-P", p["password_file"]])
    else:
        cmd.extend(["-P", "/usr/share/wordlists/rockyou.txt"])
    if p.get("threads"):
        cmd.extend(["-t", str(p["threads"])])
    if p.get("extra_flags"):
        cmd.extend(shlex.split(p["extra_flags"]))
    cmd.extend([p["target"], p["service"]])
    return cmd


def _build_enum4linux(p: dict) -> list[str]:
    cmd = ["enum4linux"]
    flags = p.get("flags", "-a")
    if flags:
        cmd.extend(flags.split())
    cmd.append(p["target"])
    return cmd


def _build_john(p: dict) -> list[str]:
    cmd = ["john"]
    if p.get("wordlist"):
        cmd.extend(["--wordlist=" + p["wordlist"]])
    else:
        cmd.append("--wordlist=/usr/share/wordlists/rockyou.txt")
    if p.get("format"):
        cmd.extend(["--format=" + p["format"]])
    if p.get("rules"):
        cmd.append("--rules")
    cmd.append(p["hash_file"])
    return cmd


def _build_hashcat(p: dict) -> list[str]:
    cmd = ["hashcat", "-m", str(p.get("hash_mode", 0))]
    cmd.append(p["hash_file"])
    if p.get("wordlist"):
        cmd.append(p["wordlist"])
    else:
        cmd.append("/usr/share/wordlists/rockyou.txt")
    if p.get("attack_mode"):
        cmd.extend(["-a", str(p["attack_mode"])])
    if p.get("rules"):
        cmd.extend(["-r", p["rules"]])
    cmd.append("--force")
    if p.get("extra_flags"):
        cmd.extend(shlex.split(p["extra_flags"]))
    return cmd


def _build_dirb(p: dict) -> list[str]:
    cmd = ["dirb", p["url"]]
    if p.get("wordlist"):
        cmd.append(p["wordlist"])
    if p.get("extensions"):
        cmd.extend(["-X", p["extensions"]])
    if p.get("extra_flags"):
        cmd.extend(shlex.split(p["extra_flags"]))
    return cmd


def _build_wfuzz(p: dict) -> list[str]:
    cmd = ["wfuzz"]
    if p.get("wordlist"):
        cmd.extend(["-w", p["wordlist"]])
    else:
        cmd.extend(["-w", "/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt"])
    if p.get("filter_code"):
        cmd.extend(["--hc", p["filter_code"]])
    if p.get("threads"):
        cmd.extend(["-t", str(p["threads"])])
    if p.get("extra_flags"):
        cmd.extend(shlex.split(p["extra_flags"]))
    cmd.append(p["url"])
    return cmd


def _build_netcat(p: dict) -> list[str]:
    cmd = ["nc", "-v", "-z", "-w", "3"]
    if p.get("udp"):
        cmd.append("-u")
    cmd.append(p["target"])
    cmd.append(str(p["port"]))
    return cmd


def _build_smbclient(p: dict) -> list[str]:
    cmd = ["smbclient", "-L", f"//{p['target']}"]
    if p.get("username"):
        cmd.extend(["-U", p["username"]])
    else:
        cmd.extend(["-N"])
    return cmd


def _build_medusa(p: dict) -> list[str]:
    cmd = ["medusa", "-h", p["target"], "-M", p["module"]]
    if p.get("username"):
        cmd.extend(["-u", p["username"]])
    elif p.get("username_file"):
        cmd.extend(["-U", p["username_file"]])
    if p.get("password_file"):
        cmd.extend(["-P", p["password_file"]])
    if p.get("threads"):
        cmd.extend(["-t", str(p["threads"])])
    return cmd


def _build_masscan(p: dict) -> list[str]:
    cmd = ["masscan", p["target"], "--ports", p.get("ports", "0-65535")]
    cmd.extend(["--rate", str(p.get("rate", 1000))])
    if p.get("extra_flags"):
        cmd.extend(shlex.split(p["extra_flags"]))
    return cmd


def _build_whatweb(p: dict) -> list[str]:
    cmd = ["whatweb"]
    aggression = p.get("aggression", 1)
    cmd.extend([f"-a{aggression}"])
    cmd.append(p["url"])
    return cmd


def _build_curl(p: dict) -> list[str]:
    cmd = ["curl", "-s", "-i"]
    if p.get("method"):
        cmd.extend(["-X", p["method"]])
    if p.get("headers"):
        for h in p["headers"]:
            cmd.extend(["-H", h])
    if p.get("data"):
        cmd.extend(["-d", p["data"]])
    if p.get("follow_redirects"):
        cmd.append("-L")
    if p.get("insecure"):
        cmd.append("-k")
    cmd.append(p["url"])
    return cmd


def _build_ffuf(p: dict) -> list[str]:
    cmd = ["ffuf", "-u", p["url"]]
    if p.get("wordlist"):
        cmd.extend(["-w", p["wordlist"]])
    else:
        cmd.extend(["-w", "/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt"])
    if p.get("method"):
        cmd.extend(["-X", p["method"]])
    if p.get("filter_code"):
        cmd.extend(["-fc", p["filter_code"]])
    if p.get("match_code"):
        cmd.extend(["-mc", p["match_code"]])
    if p.get("threads"):
        cmd.extend(["-t", str(p["threads"])])
    if p.get("extra_flags"):
        cmd.extend(shlex.split(p["extra_flags"]))
    return cmd


def _build_msfconsole(p: dict) -> list[str]:
    # Run a metasploit resource script or one-liner via -x
    cmd = ["msfconsole", "-q"]
    if p.get("resource_file"):
        cmd.extend(["-r", p["resource_file"]])
    elif p.get("commands"):
        cmd.extend(["-x", p["commands"]])
    return cmd


# ──────────────────────────────────────────────
# Tool registry
# ──────────────────────────────────────────────

KALI_TOOLS: dict[str, ToolDefinition] = {
    "nmap": ToolDefinition(
        name="nmap",
        binary="nmap",
        apt_package="nmap",
        description=(
            "Network scanner for host discovery, port scanning, service/version detection, "
            "OS detection, and NSE script execution. Use for initial recon and enumeration."
        ),
        parameter_schema={
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "IP, CIDR, hostname, or range. e.g. '192.168.1.0/24' or '10.0.0.1-50'"},
                "scan_type": {"type": "string", "description": "Scan flags: -sS (SYN), -sV (version), -sU (UDP), -sC (default scripts), -A (aggressive), -sn (ping only). Can combine: '-sV -sC'"},
                "ports": {"type": "string", "description": "Port spec: '22,80,443' or '1-1000' or '--top-ports 1000' or '-' for all"},
                "scripts": {"type": "string", "description": "NSE scripts: 'vuln', 'safe', 'smb-vuln-*', 'http-*', etc."},
                "os_detection": {"type": "boolean", "description": "Enable OS detection (-O)"},
                "timing": {"type": "integer", "description": "Timing template 0-5 (default 4)", "default": 4},
                "output_file": {"type": "string", "description": "Save output to file"},
                "extra_flags": {"type": "string", "description": "Any additional nmap flags"},
            },
            "required": ["target"],
        },
        command_builder=_build_nmap,
        timeout=600,
        requires_root=True,
    ),

    "nikto": ToolDefinition(
        name="nikto",
        binary="nikto",
        apt_package="nikto",
        description="Web server vulnerability scanner. Finds outdated software, dangerous files, misconfigurations, and common vulnerabilities.",
        parameter_schema={
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Target URL or IP/hostname"},
                "port": {"type": "integer", "description": "Port number (default 80 or 443)"},
                "ssl": {"type": "boolean", "description": "Use SSL/HTTPS"},
                "plugins": {"type": "string", "description": "Specific Nikto plugins to run"},
                "extra_flags": {"type": "string", "description": "Additional nikto flags"},
            },
            "required": ["target"],
        },
        command_builder=_build_nikto,
        timeout=600,
    ),

    "gobuster": ToolDefinition(
        name="gobuster",
        binary="gobuster",
        apt_package="gobuster",
        description="Directory, file, and subdomain brute-forcer. Use dir mode for web paths, dns mode for subdomains, vhost for virtual hosts.",
        parameter_schema={
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "Target URL (dir/vhost mode) or domain (dns mode)"},
                "mode": {"type": "string", "enum": ["dir", "dns", "vhost"], "description": "Scan mode", "default": "dir"},
                "wordlist": {"type": "string", "description": "Path to wordlist. Defaults to dirbuster medium list"},
                "extensions": {"type": "string", "description": "File extensions to search: 'php,html,txt,js'"},
                "threads": {"type": "integer", "description": "Number of threads (default 50)"},
                "status_codes": {"type": "string", "description": "Status codes to show: '200,204,301,302'"},
                "extra_flags": {"type": "string"},
            },
            "required": ["url"],
        },
        command_builder=_build_gobuster,
        timeout=600,
    ),

    "ffuf": ToolDefinition(
        name="ffuf",
        binary="ffuf",
        apt_package="ffuf",
        description="Fast web fuzzer. More flexible than gobuster. Fuzz any part of request with FUZZ keyword in URL/headers/body.",
        parameter_schema={
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "URL with FUZZ keyword: 'http://target/FUZZ' or 'http://target/page?param=FUZZ'"},
                "wordlist": {"type": "string"},
                "method": {"type": "string", "description": "HTTP method", "default": "GET"},
                "filter_code": {"type": "string", "description": "Filter out these status codes: '404,403'"},
                "match_code": {"type": "string", "description": "Only show these status codes: '200,301'"},
                "threads": {"type": "integer", "default": 40},
                "extra_flags": {"type": "string"},
            },
            "required": ["url"],
        },
        command_builder=_build_ffuf,
        timeout=600,
    ),

    "sqlmap": ToolDefinition(
        name="sqlmap",
        binary="sqlmap",
        apt_package="sqlmap",
        description="Automated SQL injection detection and exploitation. Tests GET/POST parameters, cookies for injection vulnerabilities.",
        parameter_schema={
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "Target URL with parameter: 'http://target/page.php?id=1'"},
                "data": {"type": "string", "description": "POST data: 'username=test&password=test'"},
                "cookie": {"type": "string", "description": "Cookie string"},
                "level": {"type": "integer", "description": "Test level 1-5 (default 1)", "default": 1},
                "risk": {"type": "integer", "description": "Risk level 1-3 (default 1)", "default": 1},
                "technique": {"type": "string", "description": "SQLi techniques: 'BEUSTQ' (default all)"},
                "dump": {"type": "boolean", "description": "Dump database contents"},
                "dbms": {"type": "string", "description": "Force DBMS: 'mysql', 'mssql', 'oracle', 'postgresql'"},
                "extra_flags": {"type": "string"},
            },
            "required": ["url"],
        },
        command_builder=_build_sqlmap,
        timeout=600,
    ),

    "hydra": ToolDefinition(
        name="hydra",
        binary="hydra",
        apt_package="hydra",
        description="Password brute-force tool. Supports ssh, ftp, http-form-post, rdp, smb, telnet, vnc, and many more services.",
        parameter_schema={
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Target IP or hostname"},
                "service": {"type": "string", "description": "Service: ssh, ftp, http-form-post, rdp, smb, telnet, vnc, mysql, etc."},
                "username": {"type": "string", "description": "Single username"},
                "username_file": {"type": "string", "description": "File with usernames"},
                "password": {"type": "string", "description": "Single password"},
                "password_file": {"type": "string", "description": "File with passwords (default: rockyou.txt)"},
                "threads": {"type": "integer", "default": 16},
                "extra_flags": {"type": "string", "description": "e.g. 'http-form-post': '/login:user=^USER^&pass=^PASS^:F=incorrect'"},
            },
            "required": ["target", "service"],
        },
        command_builder=_build_hydra,
        timeout=900,
    ),

    "enum4linux": ToolDefinition(
        name="enum4linux",
        binary="enum4linux",
        apt_package="enum4linux",
        description="SMB/NetBIOS enumeration tool. Enumerates users, shares, groups, policies from Windows/Samba systems.",
        parameter_schema={
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Target IP"},
                "flags": {"type": "string", "description": "-a (all), -u (users), -s (shares), -G (groups), -P (password policy). Default: -a"},
            },
            "required": ["target"],
        },
        command_builder=_build_enum4linux,
        timeout=300,
    ),

    "john": ToolDefinition(
        name="john",
        binary="john",
        apt_package="john",
        description="Password hash cracker. Supports MD5, SHA, bcrypt, NTLM, and hundreds of other formats.",
        parameter_schema={
            "type": "object",
            "properties": {
                "hash_file": {"type": "string", "description": "Path to file containing hashes"},
                "wordlist": {"type": "string", "description": "Wordlist path (default: rockyou.txt)"},
                "format": {"type": "string", "description": "Hash format: nt, md5crypt, sha256crypt, bcrypt, etc."},
                "rules": {"type": "boolean", "description": "Enable wordlist mangling rules"},
            },
            "required": ["hash_file"],
        },
        command_builder=_build_john,
        timeout=1800,
    ),

    "hashcat": ToolDefinition(
        name="hashcat",
        binary="hashcat",
        apt_package="hashcat",
        description="GPU-accelerated password hash cracker. Faster than john for large cracking jobs.",
        parameter_schema={
            "type": "object",
            "properties": {
                "hash_file": {"type": "string", "description": "File containing hash(es) to crack"},
                "hash_mode": {"type": "integer", "description": "Hash type: 0=MD5, 100=SHA1, 1000=NTLM, 1800=sha512crypt, 3200=bcrypt"},
                "wordlist": {"type": "string", "description": "Wordlist path"},
                "attack_mode": {"type": "integer", "description": "0=dictionary, 3=brute-force, 6=hybrid", "default": 0},
                "rules": {"type": "string", "description": "Rules file path"},
                "extra_flags": {"type": "string"},
            },
            "required": ["hash_file", "hash_mode"],
        },
        command_builder=_build_hashcat,
        timeout=3600,
    ),

    "dirb": ToolDefinition(
        name="dirb",
        binary="dirb",
        apt_package="dirb",
        description="Web content scanner using dictionary-based attacks. Finds hidden directories and files.",
        parameter_schema={
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "wordlist": {"type": "string"},
                "extensions": {"type": "string", "description": "Extensions to append: .php,.html"},
                "extra_flags": {"type": "string"},
            },
            "required": ["url"],
        },
        command_builder=_build_dirb,
        timeout=600,
    ),

    "wfuzz": ToolDefinition(
        name="wfuzz",
        binary="wfuzz",
        apt_package="wfuzz",
        description="Web application fuzzer. Use FUZZ keyword in URL/headers/body for parameter fuzzing.",
        parameter_schema={
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "URL with FUZZ placeholder"},
                "wordlist": {"type": "string"},
                "filter_code": {"type": "string", "description": "Hide responses with these codes: '404'"},
                "threads": {"type": "integer", "default": 20},
                "extra_flags": {"type": "string"},
            },
            "required": ["url"],
        },
        command_builder=_build_wfuzz,
        timeout=600,
    ),

    "netcat": ToolDefinition(
        name="netcat",
        binary="nc",
        apt_package="netcat-openbsd",
        description="TCP/UDP connection tool. Use for port checking, banner grabbing, simple shell connections.",
        parameter_schema={
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "port": {"type": "integer"},
                "udp": {"type": "boolean", "description": "Use UDP instead of TCP"},
            },
            "required": ["target", "port"],
        },
        command_builder=_build_netcat,
        timeout=15,
    ),

    "smbclient": ToolDefinition(
        name="smbclient",
        binary="smbclient",
        apt_package="smbclient",
        description="SMB client for enumerating and accessing shares. List shares or connect to one.",
        parameter_schema={
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "username": {"type": "string", "description": "Leave empty for anonymous"},
            },
            "required": ["target"],
        },
        command_builder=_build_smbclient,
        timeout=30,
    ),

    "masscan": ToolDefinition(
        name="masscan",
        binary="masscan",
        apt_package="masscan",
        description="Ultra-fast port scanner. Can scan entire internet in minutes. Use for initial large-scale discovery.",
        parameter_schema={
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "IP range or CIDR"},
                "ports": {"type": "string", "description": "Port range: '0-65535' or '80,443,8080'"},
                "rate": {"type": "integer", "description": "Packets per second (default 1000)", "default": 1000},
                "extra_flags": {"type": "string"},
            },
            "required": ["target"],
        },
        command_builder=_build_masscan,
        timeout=300,
        requires_root=True,
    ),

    "whatweb": ToolDefinition(
        name="whatweb",
        binary="whatweb",
        apt_package="whatweb",
        description="Web technology fingerprinting. Identifies CMS, frameworks, server software, analytics, etc.",
        parameter_schema={
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "aggression": {"type": "integer", "description": "1-4 (1=passive, 4=aggressive)", "default": 1},
            },
            "required": ["url"],
        },
        command_builder=_build_whatweb,
        timeout=60,
    ),

    "curl": ToolDefinition(
        name="curl",
        binary="curl",
        apt_package="curl",
        description="HTTP request tool. Fetch URLs, test API endpoints, submit forms, check headers and responses.",
        parameter_schema={
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "method": {"type": "string", "description": "GET, POST, PUT, DELETE, etc."},
                "headers": {"type": "array", "items": {"type": "string"}, "description": "Headers: ['Content-Type: application/json']"},
                "data": {"type": "string", "description": "Request body"},
                "follow_redirects": {"type": "boolean", "default": False},
                "insecure": {"type": "boolean", "description": "Skip SSL cert verification", "default": False},
            },
            "required": ["url"],
        },
        command_builder=_build_curl,
        timeout=30,
    ),

    "msfconsole": ToolDefinition(
        name="msfconsole",
        binary="msfconsole",
        apt_package="metasploit-framework",
        description=(
            "Metasploit Framework console. Run exploit modules, auxiliary scanners, post-exploitation modules. "
            "Pass commands via 'commands' parameter separated by semicolons, or a resource file path."
        ),
        parameter_schema={
            "type": "object",
            "properties": {
                "commands": {
                    "type": "string",
                    "description": "Semicolon-separated msfconsole commands: 'use exploit/multi/handler; set PAYLOAD ...; run'"
                },
                "resource_file": {
                    "type": "string",
                    "description": "Path to a .rc resource script file"
                },
            },
        },
        command_builder=_build_msfconsole,
        timeout=300,
    ),
}


# ──────────────────────────────────────────────
# Special tools (handled differently by agent)
# ──────────────────────────────────────────────

SPECIAL_TOOL_SCHEMAS: list[dict] = [
    {
        "name": "write_and_run_script",
        "description": (
            "Write a Python or bash script to disk and execute it. "
            "Use for custom exploitation, automation, parsing, or tasks no existing tool covers."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "filename": {"type": "string", "description": "Script filename (no path, e.g. 'exploit.py')"},
                "language": {"type": "string", "enum": ["python3", "bash"]},
                "content": {"type": "string", "description": "Full script content"},
                "args": {"type": "string", "description": "Command line arguments to pass to the script"},
            },
            "required": ["filename", "language", "content"],
        },
    },
    {
        "name": "git_clone_and_install",
        "description": (
            "Clone a GitHub repository and optionally run an install command. "
            "Use when a needed tool isn't available in Kali or the standard toolset."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "repo_url": {"type": "string", "description": "GitHub repository URL"},
                "install_command": {
                    "type": "string",
                    "description": "Command to run after cloning, e.g. 'pip install -r requirements.txt' or 'make install'"
                },
            },
            "required": ["repo_url"],
        },
    },
    {
        "name": "shell_command",
        "description": (
            "Run an arbitrary shell command. Use as LAST RESORT when no other specific tool fits. "
            "Prefer nmap, nikto, gobuster, etc. over this when possible."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "command": {"type": "string", "description": "Shell command to execute"},
                "timeout": {"type": "integer", "description": "Timeout in seconds", "default": 60},
            },
            "required": ["command"],
        },
    },
]


def get_all_tool_schemas() -> list[dict]:
    """Return all tool schemas in Anthropic tool_use format."""
    schemas = []
    for name, td in KALI_TOOLS.items():
        schemas.append({
            "name": td.name,
            "description": td.description,
            "input_schema": td.parameter_schema,
        })
    schemas.extend(SPECIAL_TOOL_SCHEMAS)
    return schemas


def get_tool_definition(name: str) -> ToolDefinition | None:
    return KALI_TOOLS.get(name)

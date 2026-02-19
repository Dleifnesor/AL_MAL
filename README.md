```
  ╔══════════════════════════════════════════════════════════╗
  ║   █████╗ ██╗███╗   ███╗ █████╗ ██╗                       ║
  ║  ██╔══██╗██║████╗ ████║██╔══██╗██║                       ║
  ║  ███████║██║██╔████╔██║███████║██║                       ║
  ║  ██╔══██║██║██║╚██╔╝██║██╔══██║██║                       ║
  ║  ██║  ██║██║██║ ╚═╝ ██║██║  ██║███████╗                  ║
  ║  ╚═╝  ╚═╝╚═╝╚═╝     ╚═╝╚═╝  ╚═╝╚══════╝                  ║
  ║  Autonomous Intelligence for Machine-Assisted Linux      ║
  ║  Penetration Testing Agent  v1.0                         ║
  ╚══════════════════════════════════════════════════════════╝
```

Autonomous AI-powered penetration testing agent for Kali Linux. Type a goal in plain English — AIMAL plans, selects tools, executes them, reads the output, and adapts until the task is complete.

---

## ⚠️ Legal Disclaimer

> **AIMAL is for use on explicitly authorized systems only.**
> Unauthorized use against systems you do not own or have written permission to test is illegal. Your organization is responsible for ensuring all engagements are authorized. A human operator **must monitor the session at all times** and is responsible for cancelling any action that exceeds the agreed scope.

---

## Features

- **Three-pane TUI** — live streaming tool output / AI conversation / live findings panel
- **Two AI backends** — Claude API (`claude-sonnet-4-6`) or Ollama + Codestral (local, offline, no API cost)
- **17 Kali built-in tools** — nmap, nikto, gobuster, ffuf, sqlmap, hydra, enum4linux, john, hashcat, dirb, wfuzz, netcat, smbclient, masscan, whatweb, msfconsole, curl
- **11 OSINT tools** — theHarvester, sherlock, spiderfoot, recon-ng, whois, dig, dnsenum, dnsrecon, sublist3r, amass, metagoofil
- **5 database / API lookups** — Shodan, VirusTotal, NVD/CVE (free, no auth), HIBP, Censys
- **AI-generated scripts** — AI writes and executes custom Python or bash scripts on the fly
- **On-demand tool installation** — AI can `git clone` and install any GitHub tool mid-session
- **Automatic Markdown reports** — structured pentest report with severity-sorted findings
- **Full session persistence** — auto-saves every 60s, full resume including all tool outputs and AI context

---

## Prerequisites

| Requirement | Notes |
|-------------|-------|
| Kali Linux (2024+) | Required. Installer warns if not detected. |
| Python 3.11+ | Included in Kali by default |
| sudo / root | Required for apt installs, nmap -sS, masscan |
| Internet access | For Claude API backend; or run Ollama locally for offline use |
| API keys (optional) | Shodan, VirusTotal, HIBP, Censys — enhances database lookups |

---

## Installation

```bash
git clone <repo-url>
cd AIMAL
chmod +x install.sh
sudo bash install.sh
```

The installer will:

1. **Verify Kali Linux** — warns and prompts if not detected
2. **Install all Kali tools** via apt:
   `nmap nikto gobuster ffuf sqlmap hydra enum4linux john hashcat dirb wfuzz masscan whatweb smbclient dnsutils whois dnsenum dnsrecon amass sublist3r theharvester metagoofil recon-ng metasploit-framework`
3. **Create Python virtualenv** at `~/.aimal/venv` and install Python dependencies
4. **Ask: which AI backend?**
   - **Option 1 — Claude API**: enter your `sk-ant-...` key → saved to `config.yaml`
   - **Option 2 — Ollama/Codestral**: installs Ollama automatically, pulls the `codestral` model (may take several minutes depending on connection)
5. **Optional API keys**: prompts for Shodan, VirusTotal, HIBP, Censys (press Enter to skip any)
6. **Clone GitHub tools** to `/opt/aimal-tools/`: sherlock, spiderfoot, OSINT Framework
7. **Create `/usr/local/bin/aimal`** wrapper launcher (activates venv automatically)
8. **Verify installation** with `aimal --version`

> **Note:** The installer is idempotent — safe to run again if something fails or to update API keys.

---

## Launching

```bash
# Start a fresh session
aimal

# Resume a previously saved session
aimal --session 20250219_143022_a1b2c3

# Use a custom config file
aimal --config /path/to/my-config.yaml

# Print version
aimal --version
```

---

## TUI Layout

```
┌─────────────────────────────────────────────────────────────┐
│  AIMAL v1.0  [Phase: Scanning & Enumeration]    12:34:56    │
├─────────────────────────────────────────────────────────────┤
│                     LIVE TOOL OUTPUT                         │
│  ────────────────────────────────────────────────────────   │
│  ▶ NMAP  target=192.168.1.0/24, scan_type=-sV               │
│  ────────────────────────────────────────────────────────   │
│  Nmap scan report for 192.168.1.10                          │
│  22/tcp   open  ssh     OpenSSH 8.9p1                       │
│  80/tcp   open  http    Apache httpd 2.4.52                 │
│  443/tcp  open  https                                       │
├──────────────────────────────┬──────────────────────────────┤
│      AI CONVERSATION         │      STATUS & FINDINGS       │
│                              │  Phase: Scanning             │
│  AIMAL ❯                     │  Hosts: 3                    │
│  Scan complete. Found 3      │    • 192.168.1.10            │
│  live hosts with web         │    • 192.168.1.20            │
│  services on 80/443.         │    • 192.168.1.50            │
│  Running nikto on each       │  Open Ports: 12              │
│  web host next...            │  Vulns: Critical:0 High:2    │
│                              │  Credentials: 0              │
│  YOU ❯ [type goal here]      │  Tools: nmap                 │
└──────────────────────────────┴──────────────────────────────┘
```

| Pane | Description |
|------|-------------|
| **Top (60%)** | Streaming tool output. Syntax-highlighted: CVEs in red, open ports in green, IPs in cyan, errors in yellow. Scrollable. |
| **Bottom-left (60% width)** | AI reasoning and your prompt input. Navigate history with ↑↓. |
| **Bottom-right (40% width)** | Live stats: current phase, discovered hosts, open port count, vulnerability counts by severity, credentials obtained, tools used. |

---

## Entering Goals

Type any natural-language goal and press **Enter**. No special syntax required — AIMAL interprets the goal, decomposes it into phases, and executes tools autonomously.

```
full pentest on 192.168.1.0/24
web application assessment on http://10.0.0.5:8080
osint reconnaissance on example.com
scan for SMB vulnerabilities on 10.10.10.4
crack the hashes in /tmp/hashes.txt
enumerate subdomains and find exposed services for target.htb
check 10.0.0.10 for privilege escalation paths
run a stealth nmap scan on 172.16.0.0/16 then enumerate web services
```

### Mid-Session Goal Changes

Type a new goal at any time while the agent is running or waiting. AIMAL cancels the current task, integrates the new goal with all prior findings and conversation context, and continues — **no context is lost**.

```
# Mid-session: you discovered a login form, update the goal:
brute force the login at http://10.0.0.5/admin using admin as username
```

---

## Slash Commands

Type these in the prompt input at any time:

| Command | Aliases | Action |
|---------|---------|--------|
| `/report` | `/r` | Generate Markdown pentest report now → saved to `reports/` |
| `/save` | `/s` | Save current session to `sessions/` |
| `/load <id>` | `/l <id>` | Resume a previous session by ID prefix |
| `/load` | `/l` | List all saved sessions |
| `/tools` | `/t` | List all available tools in the output pane |
| `/clear` | `/c` | Clear the output pane |
| `/backend` | `/b` | Toggle AI backend: Claude ↔ Ollama (hot-swap, no restart) |
| `/phase <name>` | | Manually set the current phase (shown in status pane) |
| `/help` | `/?` | Show command reference |

---

## Keyboard Shortcuts

| Key | Action |
|-----|--------|
| `Enter` | Submit goal or command |
| `↑` | Previous input (history) |
| `↓` | Next input (history) |
| `Ctrl+S` | Save session |
| `F5` | Generate report |
| `F1` | Show help |
| `Ctrl+C` | Quit (auto-saves session before exit) |

---

## Tool Inventory

### Kali Built-in Tools

| Tool | Purpose |
|------|---------|
| `nmap` | Host discovery, port scanning, service/version detection, OS detection, NSE scripts |
| `nikto` | Web server vulnerability scanner — outdated software, dangerous files, misconfigs |
| `gobuster` | Directory, file, and subdomain brute-force (dir / dns / vhost modes) |
| `ffuf` | Fast web fuzzer — use `FUZZ` keyword anywhere in URL, headers, or body |
| `sqlmap` | Automated SQL injection detection and exploitation |
| `hydra` | Password brute-force: ssh, ftp, http-form-post, rdp, smb, telnet, vnc, and more |
| `enum4linux` | SMB/NetBIOS enumeration — users, shares, groups, password policies |
| `john` | Password hash cracker (dictionary + rules) |
| `hashcat` | GPU-accelerated hash cracker — faster for large cracking jobs |
| `dirb` | Web content scanner via dictionary |
| `wfuzz` | Web application fuzzer with `FUZZ` keyword support |
| `netcat` | TCP/UDP port check and banner grabbing |
| `smbclient` | SMB share enumeration and access |
| `masscan` | Ultra-fast large-scale port scanner (thousands of hosts per second) |
| `whatweb` | Web technology fingerprinting — CMS, frameworks, server software |
| `msfconsole` | Metasploit Framework — exploit modules, auxiliary scanners, post-exploitation |
| `curl` | HTTP requests, API endpoint testing, header inspection |

### OSINT Tools

| Tool | Purpose |
|------|---------|
| `theHarvester` | Emails, subdomains, hosts, employee names from Google, Bing, LinkedIn, Shodan, etc. |
| `sherlock` | Username search across 300+ social media platforms and websites |
| `spiderfoot` | Automated OSINT framework — 200+ modules, passive and active |
| `recon-ng` | Modular OSINT framework (Metasploit-style) |
| `whois` | Domain/IP registration info: owner, registrar, dates, nameservers |
| `dig` | DNS record queries: A, AAAA, MX, NS, TXT, SOA, CNAME, ANY |
| `dnsenum` | DNS enumeration + zone transfer attempts |
| `dnsrecon` | DNS reconnaissance: standard, brute-force, reverse lookup, zone walk |
| `sublist3r` | Subdomain enumeration via Google, Yahoo, Bing, DNSDumpster, VirusTotal |
| `amass` | In-depth subdomain enumeration and DNS attack surface mapping |
| `metagoofil` | Extract metadata from public documents (PDF, DOC, XLS) — usernames, paths, versions |

### Database / API Lookups

These make async HTTP calls — no subprocess, near-instant results. API keys configured in `config.yaml`.

| Tool | API Key Required | Purpose |
|------|-----------------|---------|
| `shodan_lookup` | Shodan | Look up a single IP — ports, services, banners, CVEs |
| `shodan_search` | Shodan | Search Shodan with a query string |
| `virustotal_lookup` | VirusTotal | Check IP, domain, URL, or hash for malware/reputation |
| `cve_lookup` | None (NVD free) | Look up a specific CVE — CVSS score, description, affected products |
| `cve_search` | None (NVD free) | Search for CVEs by product and version |
| `hibp_check` | HIBP | Check if an email appears in known data breaches |
| `censys_lookup` | Censys ID + Secret | Host certificate, banner, and service info |

### Special Tools (Always Available)

| Tool | Purpose |
|------|---------|
| `write_and_run_script` | AI writes a Python or bash script to disk and executes it |
| `git_clone_and_install` | Clone any GitHub repo and run an install command |
| `shell_command` | Arbitrary shell command — last resort when no specific tool fits |

---

## Reports

Reports are generated as Markdown and saved to the `reports/` directory.

**Filename format:** `reports/YYYY-MM-DD_HH-MM-SS_<goal>.md`

**Trigger:** `/report`, `F5`, or automatically on exit if findings exist.

**Report sections:**
1. Executive Summary (host count, port count, vulnerability totals)
2. Risk Table (Critical / High / Medium / Low / Info counts)
3. Discovered Hosts (IP, hostname, OS, open ports, services)
4. Discovered Subdomains and Email Addresses
5. Methodology (phase reached, tools used, scripts created)
6. **Findings** — sorted by severity (Critical → Info), each with:
   - Title, severity, target, CVE reference
   - Description and evidence (raw output snippet)
   - Recommendation
7. Obtained Credentials (service, host, username, password)
8. Discovered Web Paths
9. Appendix — all commands executed with output snippets

---

## Sessions

| Feature | Details |
|---------|---------|
| Auto-save | Every 60 seconds (configurable via `session.save_interval`) |
| Location | `sessions/<timestamp>_<id>.json` |
| Contents | Full conversation history, all tool outputs (unlimited), structured findings |
| Resume at launch | `aimal --session <id>` |
| Resume in TUI | `/load <id>` or `/l <id>` |
| List sessions | `/load` (no argument) |

Session files contain the **complete audit trail** — every command run, every line of output, every AI reasoning step. Nothing is truncated in storage.

---

## Configuration

All settings are in `config.yaml` in the project root. The installer writes this for you, but you can edit it directly at any time.

| Key | Default | Description |
|-----|---------|-------------|
| `backend` | `claude` | AI backend: `claude` or `ollama` |
| `claude.api_key` | `""` | Anthropic API key (`sk-ant-...`) |
| `claude.model` | `claude-sonnet-4-6` | Claude model name |
| `claude.max_tokens` | `8192` | Max tokens per AI response |
| `ollama.host` | `http://localhost:11434` | Ollama server URL |
| `ollama.model` | `codestral` | Ollama model to use |
| `tools.timeout_default` | `300` | Seconds before a tool is killed (per tool) |
| `tools.max_parallel` | `3` | Max tools running concurrently |
| `tools.workspace` | `/tmp/aimal_workspace` | Working directory for tool execution |
| `session.auto_save` | `true` | Enable periodic auto-save |
| `session.save_interval` | `60` | Seconds between auto-saves |
| `session.sessions_dir` | `sessions/` | Directory for session JSON files |
| `reports.output_dir` | `reports/` | Directory for generated reports |
| `apis.shodan_key` | `""` | Shodan API key (optional) |
| `apis.virustotal_key` | `""` | VirusTotal API key (optional) |
| `apis.censys_id` | `""` | Censys API ID (optional) |
| `apis.censys_secret` | `""` | Censys API secret (optional) |
| `apis.hibp_key` | `""` | Have I Been Pwned API key (optional) |

---

## Project Structure

```
AIMAL/
├── install.sh              # Kali Linux installer
├── aimal.py                # Entry point
├── config.yaml             # All settings (edit here or via install.sh)
├── requirements.txt        # Python dependencies
├── backends/
│   ├── __init__.py         # BaseBackend ABC (AIResponse, ToolCall types)
│   ├── claude.py           # Anthropic API backend
│   └── ollama.py           # Ollama local backend
├── core/
│   ├── agent.py            # ReAct AI agent loop
│   ├── context.py          # Session state, message history, findings
│   ├── planner.py          # Goal → phase decomposition
│   └── reporter.py         # Markdown report generation
├── tools/
│   ├── executor.py         # Async subprocess runner with streaming
│   ├── kali_tools.py       # Kali tool definitions and command builders
│   ├── osint.py            # OSINT tool definitions
│   ├── database.py         # Shodan, VT, CVE, HIBP, Censys API clients
│   └── script_runner.py    # AI script write + execute + GitHub clone
├── tui/
│   ├── app.py              # Main Textual TUI application
│   ├── aimal.tcss          # TUI dark theme stylesheet
│   ├── output_pane.py      # Live streaming output widget (top pane)
│   ├── chat_pane.py        # AI conversation + prompt input (bottom-left)
│   └── status_pane.py      # Live findings/stats display (bottom-right)
├── sessions/               # Auto-created — saved session JSON files
└── reports/                # Auto-created — generated Markdown reports
```

---

## Python Dependencies

```
anthropic>=0.40.0    # Claude API backend
ollama>=0.4.0        # Ollama local backend
textual>=0.80.0      # TUI framework
aiohttp>=3.10.0      # Async HTTP for API lookups
aiofiles>=24.0.0     # Async file I/O
pyyaml>=6.0          # Config file parsing
rich>=13.0           # Terminal formatting (bundled with Textual)
```

Installed automatically in `~/.aimal/venv` by `install.sh`.

#!/usr/bin/env bash
# AIMAL Installer for Kali Linux
# Usage: bash install.sh

set -e

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

AIMAL_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV_DIR="$HOME/.aimal/venv"
CONFIG_FILE="$AIMAL_DIR/config.yaml"
LAUNCHER="/usr/local/bin/aimal"

echo -e "${CYAN}${BOLD}"
echo "  ╔══════════════════════════════════════════════╗"
echo "  ║   AIMAL — Autonomous Pentest Agent           ║"
echo "  ║   Installer v1.0                             ║"
echo "  ╚══════════════════════════════════════════════╝"
echo -e "${NC}"

# ── 1. Verify Kali Linux ──
echo -e "${YELLOW}[*] Checking operating system...${NC}"
if ! grep -qi "kali" /etc/os-release 2>/dev/null; then
    echo -e "${RED}[!] WARNING: This does not appear to be Kali Linux.${NC}"
    echo -e "${RED}    AIMAL is designed for Kali Linux and relies on its toolset.${NC}"
    read -p "    Continue anyway? [y/N] " yn
    [[ "$yn" =~ ^[Yy]$ ]] || { echo "Aborting."; exit 1; }
fi
echo -e "${GREEN}[+] OS check passed${NC}"

# ── 2. Check root ──
if [ "$EUID" -ne 0 ]; then
    echo -e "${YELLOW}[!] Not running as root. Some tools require root. Consider running with sudo.${NC}"
fi

# ── 3. Update apt ──
echo -e "${YELLOW}[*] Updating apt package list...${NC}"
apt-get update -qq

# ── 4. Install system dependencies ──
echo -e "${YELLOW}[*] Installing system packages...${NC}"
PKGS=(
    python3 python3-pip python3-venv python3-dev
    git curl wget
    nmap nikto gobuster ffuf sqlmap hydra
    enum4linux john hashcat dirb wfuzz
    netcat-openbsd smbclient masscan whatweb
    dnsutils whois dnsenum dnsrecon
    amass sublist3r theharvester metagoofil
    recon-ng metasploit-framework
)
for pkg in "${PKGS[@]}"; do
    if ! dpkg -s "$pkg" &>/dev/null; then
        echo -e "  ${CYAN}Installing $pkg...${NC}"
        apt-get install -y "$pkg" -qq 2>&1 | tail -1 || echo -e "  ${YELLOW}[!] Could not install $pkg (may not be in repos)${NC}"
    else
        echo -e "  ${GREEN}[✓] $pkg${NC}"
    fi
done

# ── 5. Set up Python virtual environment ──
echo -e "${YELLOW}[*] Setting up Python virtual environment at $VENV_DIR...${NC}"
mkdir -p "$(dirname "$VENV_DIR")"
python3 -m venv "$VENV_DIR"
source "$VENV_DIR/bin/activate"

echo -e "${YELLOW}[*] Installing Python dependencies...${NC}"
pip install --upgrade pip -q
pip install -r "$AIMAL_DIR/requirements.txt" -q
echo -e "${GREEN}[+] Python dependencies installed${NC}"

# ── 6. Choose AI backend ──
echo ""
echo -e "${BOLD}${CYAN}Choose AI Backend:${NC}"
echo -e "  ${BOLD}1)${NC} Claude API (Anthropic) — Best reasoning, requires API key"
echo -e "  ${BOLD}2)${NC} Ollama + Codestral     — Local model, no API cost, works offline"
echo ""
read -p "Enter choice [1/2]: " backend_choice

if [ "$backend_choice" = "1" ] || [ "$backend_choice" = "" ]; then
    # ── Claude API ──
    echo ""
    read -p "Enter your Anthropic API key (sk-ant-...): " api_key
    if [ -z "$api_key" ]; then
        echo -e "${YELLOW}[!] No API key entered. You can add it later to config.yaml${NC}"
        api_key=""
    fi

    # Write config
    python3 - <<PYEOF
import yaml
from pathlib import Path

config_path = Path("$CONFIG_FILE")
with open(config_path) as f:
    config = yaml.safe_load(f)

config['backend'] = 'claude'
config['claude']['api_key'] = '$api_key'

with open(config_path, 'w') as f:
    yaml.dump(config, f, default_flow_style=False)

print("Config updated: backend=claude")
PYEOF
    echo -e "${GREEN}[+] Claude backend configured${NC}"

else
    # ── Ollama + Codestral ──
    echo -e "${YELLOW}[*] Installing Ollama...${NC}"
    if command -v ollama &>/dev/null; then
        echo -e "${GREEN}[+] Ollama already installed${NC}"
    else
        curl -fsSL https://ollama.ai/install.sh | sh
        echo -e "${GREEN}[+] Ollama installed${NC}"
    fi

    echo -e "${YELLOW}[*] Pulling Codestral model (this may take a while)...${NC}"
    ollama pull codestral

    # Write config
    python3 - <<PYEOF
import yaml
from pathlib import Path

config_path = Path("$CONFIG_FILE")
with open(config_path) as f:
    config = yaml.safe_load(f)

config['backend'] = 'ollama'
config['ollama']['model'] = 'codestral'

with open(config_path, 'w') as f:
    yaml.dump(config, f, default_flow_style=False)

print("Config updated: backend=ollama, model=codestral")
PYEOF
    echo -e "${GREEN}[+] Ollama/Codestral backend configured${NC}"
fi

# ── 7. Optional API keys ──
echo ""
echo -e "${BOLD}Optional API Keys (press Enter to skip):${NC}"
read -p "  Shodan API key:      " shodan_key
read -p "  VirusTotal API key:  " vt_key
read -p "  HIBP API key:        " hibp_key
read -p "  Censys ID:           " censys_id
read -p "  Censys Secret:       " censys_secret

if [ -n "$shodan_key" ] || [ -n "$vt_key" ] || [ -n "$hibp_key" ]; then
    python3 - <<PYEOF
import yaml
from pathlib import Path

config_path = Path("$CONFIG_FILE")
with open(config_path) as f:
    config = yaml.safe_load(f)

config.setdefault('apis', {})
if '$shodan_key':    config['apis']['shodan_key'] = '$shodan_key'
if '$vt_key':        config['apis']['virustotal_key'] = '$vt_key'
if '$hibp_key':      config['apis']['hibp_key'] = '$hibp_key'
if '$censys_id':     config['apis']['censys_id'] = '$censys_id'
if '$censys_secret': config['apis']['censys_secret'] = '$censys_secret'

with open(config_path, 'w') as f:
    yaml.dump(config, f, default_flow_style=False)

print("API keys saved.")
PYEOF
    echo -e "${GREEN}[+] API keys configured${NC}"
fi

# ── 8. Install GitHub-based tools ──
echo -e "${YELLOW}[*] Installing additional tools from GitHub...${NC}"
TOOLS_DIR="/opt/aimal-tools"
mkdir -p "$TOOLS_DIR"

install_github_tool() {
    local name="$1"
    local url="$2"
    local install_cmd="$3"
    if [ -d "$TOOLS_DIR/$name" ]; then
        echo -e "  ${GREEN}[✓] $name already installed${NC}"
    else
        echo -e "  ${CYAN}Cloning $name...${NC}"
        git clone --depth 1 "$url" "$TOOLS_DIR/$name" -q && \
        (cd "$TOOLS_DIR/$name" && eval "$install_cmd" -q 2>/dev/null) && \
        echo -e "  ${GREEN}[✓] $name installed${NC}" || \
        echo -e "  ${YELLOW}[!] $name install may have had issues${NC}"
    fi
}

install_github_tool "sherlock" "https://github.com/sherlock-project/sherlock" \
    "pip install -r requirements.txt"

install_github_tool "spiderfoot" "https://github.com/smicallef/spiderfoot" \
    "pip install -r requirements.txt"

install_github_tool "osintfwk" "https://github.com/lockfale/OSINT-Framework" \
    "echo 'OSINT Framework (no install needed)'"

# Add sherlock to PATH
if [ -f "$TOOLS_DIR/sherlock/sherlock/__main__.py" ]; then
    ln -sf "$TOOLS_DIR/sherlock/sherlock/__main__.py" /usr/local/bin/sherlock 2>/dev/null || true
fi

echo -e "${GREEN}[+] GitHub tools installed${NC}"

# ── 9. Create launcher script ──
echo -e "${YELLOW}[*] Creating /usr/local/bin/aimal launcher...${NC}"
cat > "$LAUNCHER" << LAUNCHEREOF
#!/usr/bin/env bash
source "$VENV_DIR/bin/activate"
exec python "$AIMAL_DIR/aimal.py" "\$@"
LAUNCHEREOF
chmod +x "$LAUNCHER"
echo -e "${GREEN}[+] Launcher created: $LAUNCHER${NC}"

# ── 10. Create workspace directory ──
mkdir -p /tmp/aimal_workspace
chmod 777 /tmp/aimal_workspace

# ── 11. Verify installation ──
echo ""
echo -e "${YELLOW}[*] Verifying installation...${NC}"
deactivate 2>/dev/null || true
if "$LAUNCHER" --version 2>&1 | grep -q "AIMAL"; then
    echo -e "${GREEN}[+] AIMAL installed successfully!${NC}"
else
    echo -e "${YELLOW}[!] Verification returned unexpected output (may still work)${NC}"
fi

echo ""
echo -e "${GREEN}${BOLD}Installation complete!${NC}"
echo ""
echo -e "  Run AIMAL with: ${BOLD}aimal${NC}"
echo -e "  Or:             ${BOLD}aimal --session <id>${NC} to resume a session"
echo ""
echo -e "${CYAN}${BOLD}Usage examples:${NC}"
echo -e "  aimal"
echo -e "  Then type: full pentest on 192.168.1.0/24"
echo -e "  Or type:   osint reconnaissance on example.com"
echo ""

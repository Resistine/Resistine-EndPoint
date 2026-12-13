"""
Wazuh Agent Plugin — Centralized Configuration
All changeable values (package URL, version, manager address) live here.
Author: Resistine Team
Copyright (c) Resistine 2025
Licensed under the GNU General Public License v2 or later
"""

# --- Agent Release ---
# Wazuh 5.0 agents. While 5.0 is in release-candidate stage the packages live
# on Wazuh's staging host under /pre-release/5.x/ and carry the stage in their
# file names (e.g. wazuh-agent-5.0.0-rc2.arm64.pkg). When 5.0 goes GA, switch
# WAZUH_PKG_BASE to "https://packages.wazuh.com/5.x" and WAZUH_AGENT_VERSION to
# the GA file version (e.g. "5.0.0-1") — every URL below derives from these two.
WAZUH_PKG_BASE = "https://packages-staging.xdrsiem.wazuh.info/pre-release/5.x"
WAZUH_AGENT_VERSION = "5.0.0-rc2"

# --- macOS Package ---
WAZUH_BASE_URL = f"{WAZUH_PKG_BASE}/macos"
WAZUH_VERSION = WAZUH_AGENT_VERSION

# Maps platform.machine() output to the expected filename component
WAZUH_PKG_ARCH_MAP = {
    "arm64": "arm64",
    "x86_64": "intel64",
}

# --- Linux Packages ---
LINUX_WAZUH_VERSION = WAZUH_AGENT_VERSION
LINUX_WAZUH_DEB_URL = f"{WAZUH_PKG_BASE}/apt/pool/main/w/wazuh-agent/wazuh-agent_{LINUX_WAZUH_VERSION}_{{arch}}.deb"
LINUX_WAZUH_RPM_URL = f"{WAZUH_PKG_BASE}/yum/wazuh-agent-{LINUX_WAZUH_VERSION}.{{arch}}.rpm"

LINUX_PKG_ARCH_MAP_DEB = {
    "x86_64": "amd64",
    "aarch64": "arm64",
}

LINUX_PKG_ARCH_MAP_RPM = {
    "x86_64": "x86_64",
    "aarch64": "aarch64",
}

# --- Manager Connection ---
# Wazuh 5.0 agents enroll AND communicate over HTTPS on 1517/TCP. The manager
# address, enrollment credential and CA pin all come from the enrollment token
# (see plugins/wazuh/agent/enrollment.py); WAZUH_MANAGER is only the address
# shown in the UI and must match the address the token was created for.
WAZUH_MANAGER = "dashboard.resisti.net"
WAZUH_AGENT_PORT = "1517"

# wazuh-api, reachable over the VPN, hands out the enrollment token, agent
# name and groups (installer-enrollment-contract.md). Plain HTTP on 8899:
# the traffic runs inside the WireGuard tunnel. TODO before going live: TLS
# on this link (verified with the Resistine root CA, see utils/tls.py) — an
# https:// base is verified automatically.
# Override with the setting wazuh.api_base or RESISTINE_WAZUH_API_BASE.
WAZUH_API_BASE = "http://dashboard.resisti.net:8899"

# Group every agent is in. wazuh-api returns it together with the customer's
# group; enrollment falls back to it alone if the manager refuses the list.
WAZUH_DEFAULT_GROUP = "default"

# --- Paths ---
WAZUH_INSTALL_DIR = "/Library/Ossec"
WAZUH_LAUNCHD_PLIST = "/Library/LaunchDaemons/com.wazuh.agent.plist"
WAZUH_ENV_FILE = "/tmp/wazuh_envs"

LINUX_WAZUH_DIR = "/var/ossec"

# --- Windows Config ---
WINDOWS_WAZUH_VERSION = WAZUH_AGENT_VERSION
WINDOWS_WAZUH_MSI_URL = f"{WAZUH_PKG_BASE}/windows/wazuh-agent-{WINDOWS_WAZUH_VERSION}.msi"
WINDOWS_WAZUH_DIR = r"C:\Program Files (x86)\ossec-agent"

# --- Sysmon ---
WINDOWS_SYSMON_ZIP_URL = "https://download.sysinternals.com/files/Sysmon.zip"
WINDOWS_SYSMON_CONFIG_URL = "https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml"

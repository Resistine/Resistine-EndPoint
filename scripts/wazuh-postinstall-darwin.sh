#!/bin/bash
# Wazuh Agent Post-Install Script for macOS
# Runs as root (via osascript with administrator privileges), detached from
# the Resistine UI process.  Survives app quit.
#
# Author: Resistine Team
# Copyright (c) Resistine 2025
# Licensed under the GNU General Public License v2 or later

set -euo pipefail

# --- Argument Parsing ---
PKG_PATH=""
AGENT_NAME=""
AGENT_GROUP=""
TOKEN_FILE=""
STATUS_FILE=""
LOG_FILE=""
RESTORE_KEYS="false"

while [ $# -gt 0 ]; do
    case "$1" in
        --pkg-path)
            PKG_PATH="$2"
            shift 2
            ;;
        --agent-name)
            AGENT_NAME="$2"
            shift 2
            ;;
        --agent-group)
            AGENT_GROUP="$2"
            shift 2
            ;;
        --token-file)
            TOKEN_FILE="$2"
            shift 2
            ;;
        --manager)
            # Accepted for compatibility; Wazuh 5.0 takes the manager address
            # from the enrollment token.
            shift 2
            ;;
        --status-file)
            STATUS_FILE="$2"
            shift 2
            ;;
        --log-file)
            LOG_FILE="$2"
            shift 2
            ;;
        --restore-keys)
            RESTORE_KEYS="true"
            shift
            ;;
        *)
            echo "Unknown argument: $1" >&2
            exit 1
            ;;
    esac
done

# --- Validation ---
if [ -z "$PKG_PATH" ] || [ -z "$AGENT_NAME" ] || [ -z "$AGENT_GROUP" ] \
    || [ -z "$TOKEN_FILE" ] || [ -z "$STATUS_FILE" ] || [ -z "$LOG_FILE" ]; then
    echo "Missing required arguments" >&2
    exit 1
fi

# The token file holds the enrollment secret: delete it however we exit.
trap 'rm -f "$TOKEN_FILE"' EXIT

if ! [[ "$AGENT_NAME" =~ ^[A-Za-z0-9._-]+$ ]]; then
    echo "Invalid agent name: $AGENT_NAME" >&2
    exit 1
fi

# Comma-separated list, e.g. "default,user.example.com".
if ! [[ "$AGENT_GROUP" =~ ^[A-Za-z0-9._-]+(,[A-Za-z0-9._-]+)*$ ]]; then
    echo "Invalid agent group: $AGENT_GROUP" >&2
    exit 1
fi

if [ ! -s "$TOKEN_FILE" ]; then
    echo "Enrollment token file missing or empty: $TOKEN_FILE" >&2
    exit 1
fi

if [ ! -f "$PKG_PATH" ]; then
    echo "Package not found: $PKG_PATH" >&2
    exit 1
fi

# --- Helpers ---
write_status() {
    local tmp="${STATUS_FILE}.tmp"
    printf '%s' "$1" > "$tmp"
    mv "$tmp" "$STATUS_FILE"
}

# Binary overrides — let the test harness substitute fakes without us having to
# search PATH (real installs always use the absolute paths below).
INSTALLER_BIN="${INSTALLER_BIN:-installer}"
PERL_BIN="${PERL_BIN:-/usr/bin/perl}"
SECURITY_BIN="${SECURITY_BIN:-security}"
LAUNCHCTL_BIN="${LAUNCHCTL_BIN:-launchctl}"
AGENT_AUTH_BIN="${AGENT_AUTH_BIN:-/Library/Ossec/bin/wazuh-agent-auth}"
WAZUH_CONTROL_BIN="${WAZUH_CONTROL_BIN:-/Library/Ossec/bin/wazuh-control}"
OSSEC_CONF_OVERRIDE="${OSSEC_CONF_OVERRIDE:-/Library/Ossec/etc/ossec.conf}"
CLIENT_KEYS_OVERRIDE="${CLIENT_KEYS_OVERRIDE:-/Library/Ossec/etc/client.keys}"
KEY_BACKUP_OVERRIDE="${KEY_BACKUP_OVERRIDE:-/Library/Application Support/Resistine/wazuh_client.keys}"
PLIST_OVERRIDE="${PLIST_OVERRIDE:-/Library/LaunchDaemons/com.wazuh.agent.plist}"

CURRENT_STEP="init"

# --- Logging ---
exec 2>>"$LOG_FILE"
set -x

# --- Error Trap ---
trap 'write_status "{\"status\":\"failed\",\"step\":\"$CURRENT_STEP\",\"error\":\"unexpected error on line $LINENO\"}"' ERR

# --- Step 1: Install Package ---
CURRENT_STEP="install_pkg"
write_status '{"status":"running","step":"install_pkg","pid":'"$$"'}'
"$INSTALLER_BIN" -pkg "$PKG_PATH" -target /

# --- Step 2: Pin enrollment name + groups in ossec.conf ---
# Wazuh 5.0 reads them from <agent><enrollment>. The package already wrote
# them from /tmp/wazuh_envs; this re-pins them (and inserts the tags if the
# package didn't) so the enrollment below uses exactly what we expect.
# perl instead of sed: BSD sed can't insert newlines.
CURRENT_STEP="patch_config"
write_status '{"status":"running","step":"patch_config","pid":'"$$"'}'
OSSEC_CONF="$OSSEC_CONF_OVERRIDE"
EFFECTIVE_AGENT_NAME="$AGENT_NAME"
EFFECTIVE_GROUPS="$AGENT_GROUP"
DEFAULT_GROUP="default"

# Only edit inside <enrollment>...</enrollment>: other modules have tags of
# the same name (syscollector's <groups>yes</groups>) that must stay.
in_enrollment_block() {
    sed -n '/<enrollment>/,/<\/enrollment>/p' "$OSSEC_CONF" | grep -q "$1"
}

set_enrollment_conf() {
    if ! grep -q '<enrollment>' "$OSSEC_CONF"; then
        "$PERL_BIN" -pi -e "s|</agent>|  <enrollment>\n      <agent_name>${EFFECTIVE_AGENT_NAME}</agent_name>\n      <groups>${EFFECTIVE_GROUPS}</groups>\n    </enrollment>\n  </agent>|" "$OSSEC_CONF"
        return
    fi
    if in_enrollment_block '<agent_name>'; then
        "$PERL_BIN" -pi -e "s|<agent_name>[^<]*</agent_name>|<agent_name>${EFFECTIVE_AGENT_NAME}</agent_name>| if /<enrollment>/../<\/enrollment>/" "$OSSEC_CONF"
    else
        "$PERL_BIN" -pi -e "s|<enrollment>|<enrollment>\n      <agent_name>${EFFECTIVE_AGENT_NAME}</agent_name>|" "$OSSEC_CONF"
    fi
    if in_enrollment_block '<groups>'; then
        "$PERL_BIN" -pi -e "s|<groups>[^<]*</groups>|<groups>${EFFECTIVE_GROUPS}</groups>| if /<enrollment>/../<\/enrollment>/" "$OSSEC_CONF"
    else
        "$PERL_BIN" -pi -e "s|<enrollment>|<enrollment>\n      <groups>${EFFECTIVE_GROUPS}</groups>|" "$OSSEC_CONF"
    fi
}
set_enrollment_conf

# --- Step 3: Enrollment (wazuh-agent-auth --token-file) ---
CURRENT_STEP="enrollment"
write_status '{"status":"running","step":"enrollment","pid":'"$$"'}'

CLIENT_KEYS="$CLIENT_KEYS_OVERRIDE"
KEY_BACKUP="$KEY_BACKUP_OVERRIDE"
KEYCHAIN="/Library/Keychains/System.keychain"
KC_SERVICE="com.resistine.wazuh.agent"
KC_ACCOUNT="client_key"
AGENT_AUTH_LOG="${LOG_FILE%.log}-agent-auth.log"

# Always enroll fresh so the manager records the current name + groups.
# wazuh-agent-auth also refuses to enroll while a client.keys exists.
rm -f "$CLIENT_KEYS"

# Exit codes (wazuh-agent-auth): 0 done, 1 could not run, 2 token rejected,
# 3 CA not established, 4 enrollment refused, 5 not committed,
# 6 configuration not updated.
ENROLLMENT_RESULT="enroll_failed"
ENROLLMENT_ERROR=""
MAX_ENROLL_ATTEMPTS="${MAX_ENROLL_ATTEMPTS:-4}"
ENROLL_RETRY_SECONDS="${ENROLL_RETRY_SECONDS:-3}"

attempt=0
while [ "$attempt" -lt "$MAX_ENROLL_ATTEMPTS" ]; do
    attempt=$((attempt + 1))
    set +e
    "$AGENT_AUTH_BIN" --token-file "$TOKEN_FILE" > "$AGENT_AUTH_LOG" 2>&1
    AUTH_RC=$?
    set -e

    # Mirror the tool's output into the main install log for diagnostics.
    cat "$AGENT_AUTH_LOG" >&2 || true

    if [ "$AUTH_RC" -eq 0 ]; then
        ENROLLMENT_RESULT="enrolled"
        break
    fi

    # Duplicate name (manager error 9008): the name comes from wazuh-api and
    # must be used as-is, so stop instead of renaming.
    if grep -qE "9008|[Dd]uplicate.*name" "$AGENT_AUTH_LOG"; then
        ENROLLMENT_ERROR="duplicate_name"
        break
    fi

    case "$AUTH_RC" in
        2)
            ENROLLMENT_ERROR="token_rejected"
            break
            ;;
        4)
            # Refused. Most likely one of the groups (the user's own group)
            # doesn't exist on the manager yet: fall back to "default" so the
            # agent is still enrolled and reporting.
            if [ "$EFFECTIVE_GROUPS" != "$DEFAULT_GROUP" ]; then
                echo "enrollment refused with groups ${EFFECTIVE_GROUPS}; retrying with ${DEFAULT_GROUP} only" >&2
                EFFECTIVE_GROUPS="$DEFAULT_GROUP"
                set_enrollment_conf
                continue
            fi
            ENROLLMENT_ERROR="enrollment_refused"
            break
            ;;
        3) ENROLLMENT_ERROR="ca_not_established" ;;
        *) ENROLLMENT_ERROR="enroll_rc_${AUTH_RC}" ;;
    esac

    if grep -qE "onnection refused|nreachable|nable to connect|timed out|esolve" "$AGENT_AUTH_LOG"; then
        ENROLLMENT_ERROR="manager_unreachable"
    fi

    # Transient failures (TLS / routing not settled right after the VPN comes
    # up) usually succeed on a later attempt.
    if [ "$attempt" -lt "$MAX_ENROLL_ATTEMPTS" ]; then
        echo "wazuh-agent-auth attempt ${attempt} failed (${ENROLLMENT_ERROR}); retrying in ${ENROLL_RETRY_SECONDS}s" >&2
        sleep "$ENROLL_RETRY_SECONDS"
    fi
done

rm -f "$TOKEN_FILE"

# Hard stop: an agent that never enrolled can't start (it would crash-loop
# and launchd would throttle it).
if [ "$ENROLLMENT_RESULT" != "enrolled" ]; then
    write_status "{\"status\":\"failed\",\"step\":\"enrollment\",\"error\":\"${ENROLLMENT_ERROR:-enroll_failed}\",\"attempted_name\":\"${EFFECTIVE_AGENT_NAME}\",\"groups\":\"${EFFECTIVE_GROUPS}\"}"
    exit 1
fi
AGENT_NAME="$EFFECTIVE_AGENT_NAME"

# --- Step 4: Back Up Key ---
CURRENT_STEP="key_backup"
write_status '{"status":"running","step":"key_backup","pid":'"$$"'}'
if [ -s "$CLIENT_KEYS" ]; then
    mkdir -p "$(dirname "$KEY_BACKUP")"
    cp "$CLIENT_KEYS" "$KEY_BACKUP"
    "$SECURITY_BIN" add-generic-password -U \
        -k "$KEYCHAIN" -s "$KC_SERVICE" -a "$KC_ACCOUNT" \
        -w "$(cat "$CLIENT_KEYS")" 2>/dev/null || true
fi

# --- Step 5: Bootstrap Launchd ---
CURRENT_STEP="launchd"
write_status '{"status":"running","step":"launchd","pid":'"$$"'}'
PLIST="$PLIST_OVERRIDE"

# Tear down any prior daemon state and wait briefly for launchd to release the
# label.  Without the sleep, a fast re-bootstrap collides with launchd's
# throttling on a service that just exited and returns "5: Input/output error".
"$LAUNCHCTL_BIN" bootout system "$PLIST" 2>/dev/null || true
"$WAZUH_CONTROL_BIN" stop 2>/dev/null || true
# Re-enable the service in case a prior uninstall left it disabled (the
# uninstall path issues `launchctl disable system/com.wazuh.agent` to dodge
# Wazuh's anti-tampering retaliation, and that flag persists across reboots).
# bootstrap returns "5: Input/output error" on a disabled label.
"$LAUNCHCTL_BIN" enable system/com.wazuh.agent 2>/dev/null || true
sleep "${BOOTSTRAP_SETTLE_SECONDS:-2}"

BOOTSTRAP_RC=1
BOOTSTRAP_ERROR=""
for attempt in 1 2 3; do
    set +e
    BOOTSTRAP_OUT="$("$LAUNCHCTL_BIN" bootstrap system "$PLIST" 2>&1)"
    BOOTSTRAP_RC=$?
    set -e
    echo "$BOOTSTRAP_OUT" >&2
    if [ "$BOOTSTRAP_RC" -eq 0 ]; then
        break
    fi
    BOOTSTRAP_ERROR="$BOOTSTRAP_OUT"
    "$LAUNCHCTL_BIN" bootout system "$PLIST" 2>/dev/null || true
    sleep $((attempt * ${BOOTSTRAP_RETRY_BACKOFF_SECONDS:-3}))
done

if [ "$BOOTSTRAP_RC" -ne 0 ]; then
    SAFE_BOOTSTRAP_ERROR="$(printf '%s' "$BOOTSTRAP_ERROR" | tr -d '\n\r"' | cut -c1-160)"
    write_status "{\"status\":\"failed\",\"step\":\"launchd\",\"error\":\"launchctl bootstrap failed\",\"detail\":\"${SAFE_BOOTSTRAP_ERROR}\"}"
    exit 1
fi

# --- Make live agent state readable for the UI's connection status ---
# wazuh-agentd.state + ossec.log are root-owned and /Library/Ossec/var/run isn't
# traversable by the (non-root) app, so get_agent_connection() reads "unknown".
# Loosen the dirs + files so the UI can show connected/pending/disconnected.
# wazuh-agentd truncate-writes the state file, so the mode persists.
sleep 2
chmod o+rx /Library/Ossec/var /Library/Ossec/var/run /Library/Ossec/logs 2>/dev/null || true
chmod o+r /Library/Ossec/var/run/wazuh-agentd.state 2>/dev/null || true
chmod o+r /Library/Ossec/logs/ossec.log 2>/dev/null || true

# --- Done ---
write_status "{\"status\":\"success\",\"step\":\"done\",\"enrollment\":\"${ENROLLMENT_RESULT}\",\"agent_name\":\"${AGENT_NAME}\",\"groups\":\"${EFFECTIVE_GROUPS}\"}"

# --- Self-cleanup: remove our one-shot LaunchDaemon plist ---
INSTALLER_PLIST="${INSTALLER_PLIST_OVERRIDE:-/Library/LaunchDaemons/com.resistine.wazuh-installer.plist}"
if [ -f "$INSTALLER_PLIST" ]; then
    "$LAUNCHCTL_BIN" bootout system "$INSTALLER_PLIST" 2>/dev/null || true
    rm -f "$INSTALLER_PLIST"
fi

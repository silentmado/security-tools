#!/usr/bin/env bash
#===============================================================================
# CIS Red Hat Enterprise Linux 9 Benchmark v3.0.1 (11-30-2026) - Audit & Interactive Remediation
#===============================================================================
# Includes all 352 recommendations from the CIS Red Hat Enterprise Linux 9 Benchmark v3.0.1.
# Reports manual review guidance and prompts before supported remediations.
#
# Usage:
#   sudo ./cis_rhel9_audit_remediate.sh [OPTIONS]
#
# Options:
#   -l, --level <1|2|all>       Filter by CIS Level (default: all)
#   -s, --section <1..7>        Run only a specific top-level section (e.g. 5)
#   -i, --id <check_id>         Run only a specific check ID (e.g. 5.1.21)
#   --include-workstation       Include Workstation profiles alongside Server
#   --audit-only                Audit only; do not prompt for remediation
#   --auto-yes                  Auto-accept non-interactive remediations
#   --log <file>                Custom log file path
#   -v, --verbose               Log remediation output/errors and return codes
#   -h, --help                  Show this help message
#===============================================================================

set -u
shopt -s nullglob globstar
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:${PATH}"

# --- Globals & Defaults -------------------------------------------------------
FILTER_LEVEL="all"
FILTER_SECTION=""
FILTER_ID=""
INCLUDE_WORKSTATION=0
AUDIT_ONLY=0
AUTO_YES=0
VERBOSE=0
SKIP_ALL=0
LOG_FILE=""
CNT_TOTAL=0
CNT_PASS=0
CNT_FAIL=0
CNT_FIXED=0
CNT_FIX_FAIL=0
CNT_MANUAL=0
CNT_CHOICE=0
CNT_SKIPPED=0
CNT_NA=0

CHECK_DETAIL=""

# Colors (disabled if not a TTY)
if [[ -t 1 ]]; then
    C_RED='\033[0;31m'
    C_GREEN='\033[0;32m'
    C_YELLOW='\033[1;33m'
    C_CYAN='\033[0;36m'
    C_BLUE='\033[1;34m'
    C_BOLD='\033[1m'
    C_RESET='\033[0m'
else
    C_RED='' C_GREEN='' C_YELLOW='' C_CYAN='' C_BLUE='' C_BOLD='' C_RESET=''
fi

usage() {
    sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'
    exit 0
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -l|--level|-s|--section|-i|--id|--log)
            if [[ -z "${2:-}" || "$2" == -* ]]; then
                printf 'Missing value for %s. See --help.\n' "$1" >&2
                exit 1
            fi
            case "$1" in
                -l|--level) FILTER_LEVEL="$2" ;;
                -s|--section) FILTER_SECTION="$2" ;;
                -i|--id) FILTER_ID="$2" ;;
                --log) LOG_FILE="$2" ;;
            esac
            shift 2
            ;;
        --include-workstation) INCLUDE_WORKSTATION=1; shift ;;
        --audit-only) AUDIT_ONLY=1; shift ;;
        --auto-yes) AUTO_YES=1; shift ;;
        -v|--verbose) VERBOSE=1; shift ;;
        -h|--help) usage ;;
        *) echo "Unknown option: $1" >&2; exit 1 ;;
    esac
done

if [[ ! "$FILTER_LEVEL" =~ ^(1|2|all)$ ||
      ! "$FILTER_SECTION" =~ ^[1-7]?$ ||
      ( -n "$FILTER_ID" && ! "$FILTER_ID" =~ ^[1-7](\.[0-9]+)+$ ) ]]; then
    printf 'Invalid level, section, or check ID. See --help.\n' >&2
    exit 1
fi

if [[ -z "$LOG_FILE" ]]; then
    if [[ -w /var/log ]]; then
        LOG_FILE="/var/log/cis_rhel9_audit_$(date +%Y%m%d_%H%M%S).log"
    else
        LOG_FILE="./cis_rhel9_audit_$(date +%Y%m%d_%H%M%S).log"
    fi
fi

log_msg() {
    printf '%s %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" >> "$LOG_FILE"
}

# Run a command, optionally teeing its stdout/stderr into the log file.
# Usage: run_logged "<label>" <command> [args...]
# When VERBOSE=1, command output is shown normally and also appended to the
# log with start/end markers and the command's exit status.
run_logged() {
    local label="$1"; shift
    local rc
    if [[ "$VERBOSE" -eq 0 ]]; then
        "$@"
        return $?
    fi
    log_msg "[VERBOSE] START $label: $*"
    "$@" > >(tee -a "$LOG_FILE") 2> >(tee -a "$LOG_FILE" >&2)
    rc=$?
    wait
    # Keep log markers on their own line even if the command's last output
    # (for example an interactive prompt) did not end with a newline.
    if [[ -s "$LOG_FILE" && "$(tail -c 1 "$LOG_FILE" | wc -l)" -eq 0 ]]; then
        printf '\n' >> "$LOG_FILE"
    fi
    log_msg "[VERBOSE] END $label (exit $rc)"
    return "$rc"
}

# Prompt user for a value with optional default
# Usage: ask_input "Prompt text" "default_value" result_var [is_secret]
ask_input() {
    local prompt="$1" default="$2" __var="$3" secret="${4:-0}"
    local val=""
    if [[ "$secret" -eq 1 ]]; then
        read -r -s -p "  -> ${prompt}: " val
        echo ""
    else
        if [[ -n "$default" ]]; then
            read -r -p "  -> ${prompt} [${default}]: " val
            [[ -z "$val" ]] && val="$default"
        else
            read -r -p "  -> ${prompt}: " val
        fi
    fi
    printf -v "$__var" '%s' "$val"
}

# Check if a check matches active CLI filters
should_run() {
    local id="$1" profiles="$2"
    if [[ -n "$FILTER_ID" && "$id" != "$FILTER_ID" ]]; then
        return 1
    fi
    if [[ -n "$FILTER_SECTION" && "${id%%.*}" != "$FILTER_SECTION" ]]; then
        return 1
    fi
    local profile
    local -a profile_list
    IFS=, read -r -a profile_list <<< "$profiles"
    for profile in "${profile_list[@]}"; do
        [[ "$profile" == *S || "$INCLUDE_WORKSTATION" -eq 1 ]] || continue
        [[ "$FILTER_LEVEL" == all || "$profile" == L"$FILTER_LEVEL"? ]] && return 0
    done
    return 1
}

# Print CHECK_DETAIL, indenting continuation lines under the "Details:" label.
# Usage: print_detail <indent>
print_detail() {
    local indent="$1" line first=1
    while IFS= read -r line; do
        if [[ "$first" -eq 1 ]]; then
            printf "%sDetails: %s\n" "$indent" "$line"
            first=0
        else
            printf "%s       %s\n" "$indent" "$line"
        fi
    done <<< "$CHECK_DETAIL"
}

# Core runner for each CIS recommendation
# Audit functions may return:
#   0 = compliant (PASS)
#   1 = non-compliant (FAIL)
#   2 = not applicable (N/A)
#   3 = policy choice (ctype CHOICE; shown in blue, no pass/fail verdict)
# Usage: run_check <id> <profiles> <AUTO|MANUAL|CHOICE> <title> <audit_fn> <rem_fn> <rem_desc> [needs_input:0|1]
run_check() {
    local id="$1" profiles="$2" ctype="$3" title="$4" audit_fn="$5" rem_fn="$6" rem_desc="$7" needs_input="${8:-0}"

    should_run "$id" "$profiles" || return 0
    ((CNT_TOTAL++))

    CHECK_DETAIL=""

    local rc=0
    eval "$audit_fn" || rc=$?

    if [[ "$rc" -eq 0 && ( "$ctype" != "MANUAL" || -z "$CHECK_DETAIL" ) ]]; then
        printf "${C_GREEN}[PASS]${C_RESET} %s - %s\n" "$id" "$title"
        log_msg "[PASS] $id - $title"
        ((CNT_PASS++))
        return 0
    elif [[ "$rc" -eq 2 ]]; then
        printf "${C_CYAN}[N/A]${C_RESET}  %s - %s\n" "$id" "$title"
        [[ -n "$CHECK_DETAIL" ]] && print_detail "       "
        log_msg "[N/A] $id - $title | $CHECK_DETAIL"
        ((CNT_NA++))
        return 0
    fi

    if [[ "$ctype" == "MANUAL" && ( "$rem_fn" == "manual_only" || "$rc" -eq 0 ) ]]; then
        printf "${C_YELLOW}[MANUAL]${C_RESET} %s - %s\n" "$id" "$title"
        [[ -n "$CHECK_DETAIL" ]] && print_detail "         "
        log_msg "[MANUAL] $id - $title | $CHECK_DETAIL"
        ((CNT_MANUAL++))
        printf "         Guidance: %s\n" "$rem_desc"
        return 0
    fi

    local is_choice=0
    if [[ "$ctype" == "CHOICE" ]]; then
        # Policy decision (e.g. IPv6 enabled vs disabled): report it as a
        # choice, not a failure, and let the operator pick the site policy.
        is_choice=1
        printf "${C_BLUE}[CHOICE]${C_RESET} %s - %s\n" "$id" "$title"
        [[ -n "$CHECK_DETAIL" ]] && print_detail "         "
        log_msg "[CHOICE] $id - $title | $CHECK_DETAIL"
        ((CNT_CHOICE++))
    else
        printf "${C_RED}[FAIL]${C_RESET} %s - %s\n" "$id" "$title"
        [[ -n "$CHECK_DETAIL" ]] && print_detail "       "
        log_msg "[FAIL] $id - $title | $CHECK_DETAIL"
        ((CNT_FAIL++))
    fi

    if [[ "$rem_fn" == manual_only ]]; then
        log_msg "[GUIDANCE] $id - $rem_desc"
        printf "       Guidance: %s\n" "$rem_desc"
        return 0
    fi
    if [[ "$AUDIT_ONLY" -eq 1 || "$SKIP_ALL" -eq 1 ]]; then
        [[ "$SKIP_ALL" -eq 1 ]] && ((CNT_SKIPPED++))
        return 0
    fi

    local ans=""
    if [[ "$is_choice" -eq 1 ]]; then
        # The remediation function presents the policy menu itself.
        ans="y"
    elif [[ "$AUTO_YES" -eq 1 && "$needs_input" -eq 0 ]]; then
        ans="y"
    else
        if ! read -r -p "Do you want to fix issue $id by $rem_desc? [Y/n/s(kip all)/q(uit)] " ans; then
            ans="s"
        fi
    fi

    case "${ans,,}" in
        ""|y|yes)
            if run_logged "remediation $id ($rem_fn)" eval "$rem_fn"; then
                CHECK_DETAIL=""
                local rrc=0
                run_logged "re-audit $id ($audit_fn)" eval "$audit_fn" || rrc=$?
                if [[ "$rrc" -eq 0 ]]; then
                    printf "${C_GREEN}[FIXED]${C_RESET} %s remediated and verified.\n" "$id"
                    [[ -n "$CHECK_DETAIL" ]] && print_detail "        "
                    log_msg "[FIXED] $id | $CHECK_DETAIL"
                    ((CNT_FIXED++))
                elif [[ "$rrc" -eq 2 ]]; then
                    printf "${C_GREEN}[FIXED]${C_RESET} %s remediated; check is now not applicable: %s\n" "$id" "$CHECK_DETAIL"
                    log_msg "[FIXED] $id | not applicable: $CHECK_DETAIL"
                    ((CNT_FIXED++))
                elif [[ "$is_choice" -eq 1 ]]; then
                    printf "${C_BLUE}[CHOICE]${C_RESET} %s policy choice recorded.\n" "$id"
                    log_msg "[CHOICE_RECORDED] $id"
                else
                    printf "${C_YELLOW}[WARN]${C_RESET} %s remediation ran, but re-audit still reports non-compliant: %s\n" "$id" "$CHECK_DETAIL"
                    log_msg "[FIX_INCOMPLETE] $id | $CHECK_DETAIL"
                    ((CNT_FIX_FAIL++))
                fi
            else
                printf "${C_RED}[ERROR]${C_RESET} %s remediation failed.\n" "$id"
                log_msg "[FIX_ERROR] $id"
                ((CNT_FIX_FAIL++))
            fi
            ;;
        s|skip)
            SKIP_ALL=1
            ((CNT_SKIPPED++))
            log_msg "[SKIP_ALL] $id"
            ;;
        q|quit)
            log_msg "[ABORTED] at $id"
            print_summary
            exit 0
            ;;
        *)
            printf "       Skipped %s.\n" "$id"
            log_msg "[SKIPPED] $id"
            ((CNT_SKIPPED++))
            ;;
    esac
}

manual_only() { return 1; }

# Return 2 (N/A) if any required command is missing
require_cmd() {
    local c
    for c in "$@"; do
        if ! command -v "$c" >/dev/null 2>&1; then
            CHECK_DETAIL="Required command '$c' is not available on this system."
            return 2
        fi
    done
    return 0
}

# Return 2 (N/A) if not running as root
require_root() {
    if [[ "$EUID" -ne 0 ]]; then
        CHECK_DETAIL="Requires root privileges to evaluate."
        return 2
    fi
    return 0
}

# Return 2 (N/A) if file is not readable
require_readable() {
    if [[ ! -r "$1" ]]; then
        CHECK_DETAIL="Cannot read '$1' (missing or requires root privileges)."
        return 2
    fi
    return 0
}

#===============================================================================
# Reusable Audit & Remediation Helpers
#===============================================================================

# --- Kernel Modules (1.1.1.1-1.1.1.10, 3.2.1-3.2.6) ---------------------------
audit_kmod() {
    local mod="$1" mtype="${2:-fs}"
    require_cmd lsmod modprobe || return $?
    local found_mod=0 path
    while IFS= read -r path; do
        if [[ -d "$path/${mod//-/\/}" ]] && [[ -n "$(ls -A "$path/${mod//-/\/}" 2>/dev/null)" ]]; then
            found_mod=1
            break
        fi
    done < <(readlink -e /usr/lib/modules/**/kernel/$mtype /lib/modules/**/kernel/$mtype 2>/dev/null | sort -u)

    [[ "$found_mod" -eq 0 ]] && return 0

    if lsmod | grep -qE "^${mod//-/_}\b|\b${mod}\b"; then
        CHECK_DETAIL="Kernel module '$mod' is currently loaded."
        return 1
    fi
    local cfg
    cfg="$(modprobe --showconfig 2>/dev/null)"
    if ! grep -Pq "\bblacklist\h+${mod}\b" <<< "$cfg" || ! grep -Pq "\binstall\h+${mod}\h+/bin/(false|true)\b" <<< "$cfg"; then
        CHECK_DETAIL="Kernel module '$mod' is available and not disabled in modprobe.d."
        return 1
    fi
    return 0
}

fix_kmod() {
    local mod="$1"
    modprobe -r "$mod" 2>/dev/null || rmmod "$mod" 2>/dev/null || true
    printf '%s\n' "install $mod /bin/false" "blacklist $mod" > "/etc/modprobe.d/60-${mod}.conf"
}

# --- 1.1.1.11 — Discover unused filesystem kernel modules ----------------------
filesystem_module_inventory() {
    require_cmd findmnt lsmod modprobe || return $?
    local mounted loaded config modules_root module file

    if ! mounted="$(findmnt -knro fstype)" || ! loaded="$(lsmod)" ||
       ! config="$(modprobe --showconfig)"; then
        CHECK_DETAIL="Unable to inventory filesystem modules or the effective modprobe configuration."
        return 1
    fi

    modules_root="$(readlink -e /usr/lib/modules || readlink -e /lib/modules)"
    if [[ -z "$modules_root" ]]; then
        CHECK_DETAIL="No installed kernel module directory was found."
        return 1
    fi

    local -a installed=()
    for file in "$modules_root"/*/kernel/fs/**/*.ko "$modules_root"/*/kernel/fs/**/*.ko.*; do
        [[ "$file" != */kernel/fs/nls/* && -f "$file" ]] || continue
        module="${file##*/}"
        module="${module%%.ko*}"
        installed+=("${module//-/_}")
    done

    awk '
        { gsub(/-/, "_", $2) }
        source == "mounted" { mounted[$1] = 1 }
        source == "loaded" { loaded[$1] = 1 }
        source == "config" && $1 == "blacklist" { deny[$2] = 1 }
        source == "config" && $1 == "install" && $3 ~ /^\/(usr\/)?bin\/(true|false)$/ && NF == 3 {
            blocked[$2] = 1
        }
        source == "installed" && NF {
            if (mounted[$1] || loaded[$1])
                print "active", $1
            else if (!deny[$1] || !blocked[$1])
                print "candidate", $1
        }
    ' source=mounted <(printf '%s\n' "$mounted") \
      source=loaded <(printf '%s\n' "$loaded") \
      source=config <(printf '%s\n' "$config") \
      source=installed <(printf '%s\n' "${installed[@]}" | LC_ALL=C sort -u)
}

audit_1_1_1_11() {
    local inventory
    if ! inventory="$(filesystem_module_inventory)"; then
        CHECK_DETAIL="Unable to inventory filesystem modules on this host."
        return 2
    fi
    CHECK_DETAIL="$(awk '
        $1 == "active" { print $2 ": mounted or loaded; verify it is needed" }
        $1 == "candidate" { print $2 ": available; review dependencies before disabling" }
    ' <<< "$inventory")"
    ! grep -q '^candidate ' <<< "$inventory"
}

fix_1_1_1_11() {
    local inventory status module answer loaded mounted rc=0
    inventory="$(filesystem_module_inventory)" || return 1
    while read -r status module <&3; do
        [[ "$status" == candidate && "$module" =~ ^[a-zA-Z0-9_]+$ ]] || continue
        printf 'Disable unused filesystem module %s? Confirm its dependencies are unused. [y/N] ' "$module" >&2
        read -r answer || break
        [[ "${answer,,}" == y || "${answer,,}" == yes ]] || continue
        loaded="$(lsmod)" || return 1
        mounted="$(findmnt -knro fstype)" || return 1
        if awk -v module="$module" '$1 == module { found=1 } END { exit !found }' <<< "$loaded"$'\n'"$mounted"; then
            printf 'Skipping %s because it is now mounted or loaded.\n' "$module"
            continue
        fi
        printf 'install %s /bin/false\nblacklist %s\n' "$module" "$module" \
            > "/etc/modprobe.d/61-cis-unused-$module.conf" || rc=1
    done 3<<< "$inventory"
    return "$rc"
}

# --- Mount Points & Options (1.1.2.*) -----------------------------------------
audit_mount_exists() {
    local mnt="$1"
    require_cmd findmnt || return $?
    if ! findmnt -kn "$mnt" >/dev/null 2>&1; then
        CHECK_DETAIL="$mnt is not mounted as a separate partition or tmpfs."
        return 1
    fi
    return 0
}

audit_mount_opt() {
    local mnt="$1" opt="$2"
    require_cmd findmnt || return $?
    if ! findmnt -kn "$mnt" >/dev/null 2>&1; then
        # If partition doesn't exist, CIS notes option applies if partition exists
        return 0
    fi
    if ! findmnt -kn "$mnt" | grep -qE "\b${opt}\b"; then
        CHECK_DETAIL="Mount option '$opt' is not set on $mnt."
        return 1
    fi
    return 0
}

fix_mount_opt() {
    local mnt="$1" opt="$2"
    if [[ "$mnt" == "/tmp" ]] && systemctl is-enabled tmp.mount >/dev/null 2>&1; then
        mkdir -p /etc/systemd/system/tmp.mount.d
        local cur_opts
        cur_opts="$(findmnt -n -o OPTIONS /tmp 2>/dev/null | tr ' ' ',')"
        [[ -z "$cur_opts" ]] && cur_opts="mode=1777,strictatime,nosuid,nodev,noexec"
        [[ ",$cur_opts," != *",$opt,"* ]] && cur_opts="${cur_opts},${opt}"
        printf '[Mount]\nOptions=%s\n' "$cur_opts" > /etc/systemd/system/tmp.mount.d/cis-options.conf
        systemctl daemon-reload
        mount -o remount,"$opt" "$mnt" 2>/dev/null || true
        return 0
    fi
    if grep -qE "^[^#].*\s+${mnt}\s+" /etc/fstab; then
        awk -v m="$mnt" -v o="$opt" '
            $0 !~ /^#/ && $2 == m {
                if ($4 !~ "(^|,)" o "(,|$)") $4 = $4 "," o
            }
            { print }
        ' /etc/fstab > /etc/fstab.cis.tmp && mv /etc/fstab.cis.tmp /etc/fstab
        mount -o remount "$mnt" 2>/dev/null || mount -o remount,"$opt" "$mnt" 2>/dev/null || true
    elif [[ "$mnt" == "/dev/shm" ]]; then
        printf 'tmpfs /dev/shm tmpfs defaults,nodev,nosuid,noexec 0 0\n' >> /etc/fstab
        mount -o remount,"$opt" /dev/shm 2>/dev/null || true
    else
        echo "  [INFO] $mnt is not in /etc/fstab; attempting live remount with $opt."
        mount -o remount,"$opt" "$mnt" 2>/dev/null || true
    fi
}

# --- Packages -----------------------------------------------------------------
audit_pkg_installed() {
    local pkg="$1"
    require_cmd rpm || return $?
    if ! rpm -q "$pkg" >/dev/null 2>&1; then
        CHECK_DETAIL="Package '$pkg' is not installed."
        return 1
    fi
    return 0
}
fix_pkg_installed() { dnf -y install "$1"; }

audit_pkg_removed() {
    local pkg="$1"
    require_cmd rpm || return $?
    if rpm -q "$pkg" >/dev/null 2>&1; then
        CHECK_DETAIL="Package '$pkg' is installed."
        return 1
    fi
    return 0
}
fix_pkg_removed() { dnf -y remove "$1"; }

# --- Server Services (2.1.*) --------------------------------------------------
audit_svc_disabled() {
    local pkg="$1"; shift
    local units=("$@")
    require_cmd rpm systemctl || return $?
    if rpm -q "$pkg" >/dev/null 2>&1; then
        local u
        for u in "${units[@]}"; do
            if systemctl is-enabled "$u" 2>/dev/null | grep -qE '^(enabled|indirect)' || systemctl is-active "$u" 2>/dev/null | grep -q '^active'; then
                CHECK_DETAIL="Package '$pkg' is installed and unit '$u' is enabled or active."
                return 1
            fi
        done
    fi
    return 0
}

fix_svc_disabled() {
    local pkg="$1"; shift
    local units=("$@")
    local u
    for u in "${units[@]}"; do
        systemctl stop "$u" 2>/dev/null || true
    done
    if rpm -q "$pkg" >/dev/null 2>&1; then
        if ! dnf -y remove "$pkg" 2>/dev/null; then
            for u in "${units[@]}"; do
                systemctl mask "$u" 2>/dev/null || true
            done
        fi
    fi
}

# --- Sysctl (1.5.*, 3.3.*) ----------------------------------------------------
audit_sysctl() {
    local key="$1" expected="$2"
    require_cmd sysctl || return $?
    local cur rc
    cur="$(sysctl -n "$key" 2>/dev/null)"
    rc=$?
    if [[ "$rc" -ne 0 || -z "$cur" ]]; then
        # IPv6 parameters are not applicable when IPv6 is disabled on the system.
        if [[ "$key" == net.ipv6.* ]]; then
            local dis=""
            dis="$(sysctl -n net.ipv6.conf.all.disable_ipv6 2>/dev/null || true)"
            if [[ "$dis" == "1" || ! -e "/proc/sys/${key//./\/}" ]]; then
                CHECK_DETAIL="IPv6 is disabled on this system; $key is not available (not applicable)."
                return 2
            fi
        fi
        CHECK_DETAIL="sysctl $key is not available or returned no value."
        return 1
    fi
    cur="${cur//$'\n'/ }"
    if [[ "$cur" != "$expected" ]]; then
        CHECK_DETAIL="sysctl $key is '$cur' (expected '$expected')."
        return 1
    fi
    if ! grep -Prqs "^\h*${key//./\\.}\h*=\h*${expected}\b" /etc/sysctl.conf /etc/sysctl.d/*.conf /run/sysctl.d/*.conf /usr/local/lib/sysctl.d/*.conf /usr/lib/sysctl.d/*.conf /lib/sysctl.d/*.conf 2>/dev/null; then
        CHECK_DETAIL="sysctl $key=$expected is not persisted in sysctl configuration."
        return 1
    fi
    return 0
}

fix_sysctl() {
    local key="$1" val="$2"
    local conf="${3:-/etc/sysctl.d/60-cis.conf}"
    touch "$conf" &&
        sed -ri "/^\s*${key//./\\.}\s*=/d" "$conf" &&
        printf '%s = %s\n' "$key" "$val" >> "$conf" || return 1
    sysctl -w "${key}=${val}" >/dev/null 2>&1 || true
    # Flush route cache for IPv4/IPv6 network parameters
    [[ "$key" == net.ipv4.* ]] && sysctl -w net.ipv4.route.flush=1 >/dev/null 2>&1 || true
    [[ "$key" == net.ipv6.* ]] && sysctl -w net.ipv6.route.flush=1 >/dev/null 2>&1 || true
}

# --- File Access (permissions & ownership) ------------------------------------
# audit_file_access <path> <allowed_mode_regex> <owner> <group_regex> [allow_missing:0|1]
audit_file_access() {
    local path="$1" mode_re="$2" owner="$3" group_re="$4" allow_missing="${5:-0}"
    if [[ ! -e "$path" ]]; then
        [[ "$allow_missing" -eq 1 ]] && return 0
        CHECK_DETAIL="File $path does not exist."
        return 1
    fi
    local real_p mode u g
    real_p="$(readlink -e "$path" 2>/dev/null || echo "$path")"
    read -r mode u g <<< "$(stat -Lc '%#a %U %G' "$real_p" 2>/dev/null)"
    # stat's %#a prints "0" for mode 0000 and drops leading zeros for modes
    # such as 400. Normalize to four octal digits so the same mode regex can
    # be used before and after remediation.
    if [[ -z "$mode" ]]; then
        CHECK_DETAIL="Cannot stat '$real_p'."
        return 1
    fi
    mode="$(printf '%04o' "$((8#$mode))")"
    if [[ ! "$mode" =~ ^${mode_re}$ ]] || [[ "$u" != "$owner" ]] || [[ ! "$g" =~ ^${group_re}$ ]]; then
        CHECK_DETAIL="$path has mode=$mode owner=$u group=$g."
        return 1
    fi
    return 0
}

fix_file_access() {
    local path="$1" mode="$2" owner="$3" group="$4"
    local real_p
    [[ ! -e "$path" ]] && touch "$path"
    real_p="$(readlink -e "$path" 2>/dev/null || echo "$path")"
    chown "${owner}:${group}" "$real_p"
    chmod "$mode" "$real_p"
}

# --- SSHD Parameter Helpers (5.1.*) -------------------------------------------
audit_sshd_param() {
    local param="$1" regex="$2" invert="${3:-0}"
    require_cmd sshd || return $?
    require_root || return $?
    local out
    out="$(sshd -T 2>/dev/null | grep -Pi "^\h*${param}\b" || true)"
    if [[ "$invert" -eq 1 ]]; then
        if grep -Pqi "$regex" <<< "$out"; then
            CHECK_DETAIL="sshd -T returned disallowed value: $out"
            return 1
        fi
    else
        if ! grep -Pqi "$regex" <<< "$out"; then
            CHECK_DETAIL="sshd -T '$param' did not match expected ($out)."
            return 1
        fi
    fi
    return 0
}

fix_sshd_param() {
    local param="$1" value="$2"
    local dir="/etc/ssh/sshd_config.d" conf="/etc/ssh/sshd_config.d/00-cis.conf"
    local f
    mkdir -p "$dir"
    # sshd uses the first occurrence of a keyword. Remove conflicting values
    # from the main config and every drop-in, then set ours in a file that
    # sorts before vendor drop-ins such as 50-redhat.conf.
    for f in /etc/ssh/sshd_config "$dir"/*.conf; do
        [[ -f "$f" ]] || continue
        sed -ri "/^[[:space:]]*${param}[[:space:]]+/Id" "$f" 2>/dev/null || true
    done
    printf '%s %s\n' "$param" "$value" >> "$conf"
    chmod 600 "$conf"
    systemctl reload-or-restart sshd 2>/dev/null || true
}

# --- Auditd Config & Rules Helpers (6.2.*) ------------------------------------
audit_auditd_conf() {
    local key="$1" val_re="$2"
    [[ -f /etc/audit/auditd.conf ]] || { CHECK_DETAIL="/etc/audit/auditd.conf missing."; return 1; }
    if ! grep -Pqi "^\h*${key}\h*=\h*${val_re}\b" /etc/audit/auditd.conf; then
        CHECK_DETAIL="auditd.conf '$key' does not match '$val_re'."
        return 1
    fi
    return 0
}

fix_auditd_conf() {
    local key="$1" val="$2"
    sed -ri "/^\s*${key}\s*=/Id" /etc/audit/auditd.conf
    printf '%s = %s\n' "$key" "$val" >> /etc/audit/auditd.conf
    systemctl restart auditd 2>/dev/null || service auditd restart 2>/dev/null || true
}

# Run a command with a hard timeout so a wedged auditctl/augenrules cannot
# leave the whole remediation loop hanging forever.
run_with_timeout() {
    local secs="$1"; shift
    if command -v timeout >/dev/null 2>&1; then
        timeout "$secs" "$@"
    else
        "$@"
    fi
}

audit_auditd_rule() {
    local pat="$1"
    local files=(/etc/audit/rules.d/*.rules)
    require_readable /etc/audit/rules.d || return $?
    # "--" is required because some patterns (e.g. "-S mount...") start with
    # a dash and would otherwise be parsed by grep as an option.
    if [[ "${#files[@]}" -eq 0 ]] || ! grep -Prqs -- "$pat" "${files[@]}" 2>/dev/null; then
        CHECK_DETAIL="Audit rule matching '$pat' not found in /etc/audit/rules.d/."
        return 1
    fi
    if [[ "$EUID" -eq 0 ]] && command -v auditctl >/dev/null 2>&1; then
        if ! run_with_timeout 10 auditctl -l 2>/dev/null | grep -Pqs -- "$pat"; then
            CHECK_DETAIL="Audit rule matching '$pat' not loaded in active auditctl -l."
            return 1
        fi
    fi
    return 0
}

audit_6_2_3_8() {
    local rule='^\h*-[aA]\h+(?:always,exit|exit,always)\h+(?=.*-F\h+perm=(?:wa|aw)(?:\h|$))(?=.*(?:-F\h+key=|-k\h+)system-locale(?:\h|$))'
    audit_auditd_rule "${rule}.*-F\h+path=/etc/sysconfig/network(?:\h|$)" &&
        audit_auditd_rule "${rule}.*-F\h+dir=/etc/NetworkManager/system-connections/?(?:\h|$)"
}

# Auditctl may combine or reorder syscalls. Check each syscall under the
# expected filters, accepting both the on-disk and the live rule spelling.
match_user_syscalls() {
    local key="$1" uid_min="$2" required="$3"
    shift 3
    awk -v key="$key" -v uid_min="$uid_min" -v required="$required" '
        /^[[:space:]]*#/ { next }
        {
            action = arch = threshold = unset_uid = tag = 0
            delete syscalls
            for (i = 1; i < NF && $i !~ /^#/; i++) {
                opt = $i
                value = $(i + 1)
                if (opt ~ /^-[aA]$/ && value ~ /^(always,exit|exit,always)$/) action = 1
                if (opt == "-F" && value ~ /^arch=(b64|x86_64)$/) arch = 1
                if (opt == "-F" && value == "auid>=" uid_min) threshold = 1
                if (opt == "-F" && value ~ /^auid!=(unset|-1|4294967295)$/) unset_uid = 1
                if ((opt == "-F" && value == "key=" key) || (opt == "-k" && value == key)) tag = 1
                if (opt == "-S") {
                    count = split(value, names, ",")
                    for (j = 1; j <= count; j++) syscalls[names[j]] = 1
                }
            }
            if (action && arch && threshold && unset_uid && tag)
                for (name in syscalls) found[name] = 1
        }
        END {
            count = split(required, names, ",")
            for (j = 1; j <= count; j++)
                if (!(names[j] in found)) print names[j]
        }
    ' "$@"
}

audit_user_syscalls() {
    local key="$1" required="$2" uid_min missing live
    local -a files=(/etc/audit/rules.d/*.rules)
    require_readable /etc/audit/rules.d && require_readable /etc/login.defs || return $?
    uid_min="$(awk '$1 == "UID_MIN" {print $2; exit}' /etc/login.defs)"
    if [[ ! "$uid_min" =~ ^[0-9]+$ ]]; then
        CHECK_DETAIL="Unable to read UID_MIN from /etc/login.defs."
        return 2
    fi
    if ! missing="$(match_user_syscalls "$key" "$uid_min" "$required" /dev/null "${files[@]}")"; then
        CHECK_DETAIL="Unable to read the on-disk audit rules."
        return 2
    fi
    if [[ -n "$missing" ]]; then
        CHECK_DETAIL="Missing $key syscalls in /etc/audit/rules.d/: ${missing//$'\n'/, }"
        return 1
    fi
    require_root || return $?
    require_cmd auditctl || return $?
    if ! live="$(run_with_timeout 10 auditctl -l 2>/dev/null)"; then
        CHECK_DETAIL="Unable to read the active audit rules with auditctl -l."
        return 2
    fi
    missing="$(match_user_syscalls "$key" "$uid_min" "$required" <<< "$live")"
    if [[ -n "$missing" ]]; then
        CHECK_DETAIL="Missing $key syscalls in active audit rules: ${missing//$'\n'/, }"
        return 1
    fi
    return 0
}

fix_user_syscalls() {
    local filename="$1" key="$2" syscalls="$3" uid_min
    uid_min="$(awk '$1 == "UID_MIN" {print $2; exit}' /etc/login.defs)"
    [[ "$uid_min" =~ ^[0-9]+$ ]] || return 1
    fix_auditd_rule "/etc/audit/rules.d/$filename" \
        "-a always,exit -F arch=b64 -S $syscalls -F auid>=$uid_min -F auid!=unset -F key=$key"
}

# CIS 6.2.3.34 (-c) and 6.2.3.35 (-e 2) are loader directives, not rules.
# auditctl -l lists kernel rules and never prints them, so validating these
# checks against the running configuration always fails and sends the script
# back into remediation on every pass. The CIS audit is file-based.
audit_auditd_flag() {
    local pat="$1"
    local files=(/etc/audit/rules.d/*.rules)
    require_readable /etc/audit/rules.d || return $?
    if [[ "${#files[@]}" -eq 0 ]] || ! grep -Prqs -- "$pat" "${files[@]}" 2>/dev/null; then
        CHECK_DETAIL="Audit directive matching '$pat' not found in /etc/audit/rules.d/."
        return 1
    fi
    return 0
}

# Reload merged audit rules, but do not wait forever and do not attempt a
# runtime change when the running configuration is already immutable (-e 2).
reload_audit_rules() {
    command -v augenrules >/dev/null 2>&1 || return 0
    if command -v auditctl >/dev/null 2>&1 &&
       run_with_timeout 10 auditctl -s 2>/dev/null | grep -Eq '^enabled[[:space:]]+2$'; then
        printf '       Note: audit rules are immutable (enabled 2); changes apply after reboot.\n'
        log_msg "[NOTE] Audit rules are immutable (enabled 2); reload skipped until reboot."
        return 0
    fi
    run_with_timeout 30 augenrules --load >/dev/null
}

# Read candidate rules from stdin. Keep other rule files in place and retain
# the order and formatting of the surviving lines in the destination.
write_audit_rule_file() (
    local target="$1" mode="$2" dir="${1%/*}" existing=/dev/null
    local file tmp lock_fd
    local -a other_files=()
    mkdir -p -- "$dir" || return 1
    exec {lock_fd}< "$dir" || return 1
    flock -x "$lock_fd" || return 1
    if [[ -e "$target" || -L "$target" ]]; then
        target="$(realpath -e -- "$target")" || return 1
        [[ -f "$target" ]] || return 1
        existing="$target"
    fi
    for file in "$dir"/*.rules; do
        [[ "$file" -ef "$target" ]] || other_files+=("$file")
    done
    tmp="$(mktemp -- "${target}.XXXXXX")" || return 1
    trap 'rm -f -- "$tmp"' EXIT

    if ! awk -v mode="$mode" '
        function rule_key(line) {
            sub(/^[[:blank:]]+/, "", line)
            sub(/[[:blank:]]+$/, "", line)
            # Keep whitespace within quoted or escaped arguments significant.
            if (line !~ /["\047\\]/) {
                gsub(/[[:blank:]]+/, " ", line)
                gsub(/ -F key=/, " -k ", line)
            }
            return line
        }
        { key = rule_key($0) }
        phase == "other" { external[key] = 1; next }
        phase == "existing" {
            if (mode == "replace") next
            # Deletion commands can make a later re-add intentional.
            if (key ~ /^-(d|D|W)( |$)/) delete seen
            if (key ~ /^-e / && key != "-e 2") delete seen["-e 2"]
            if ((key ~ /^-(a|w) / || key == "-c" || key == "-e 2") &&
                seen[key]++) next
            print
            next
        }
        key != "" && !seen[key]++ && !(key in external) { print }
    ' phase=other "${other_files[@]}" phase=existing "$existing" phase=requested - > "$tmp"; then
        return 1
    fi

    if ! cmp -s -- "$existing" "$tmp"; then
        if [[ "$existing" != /dev/null ]]; then
            cp --attributes-only --preserve=all -- "$existing" "$tmp" || return 1
        fi
        mv -fT -- "$tmp" "$target" || return 1
    fi
    # A prior load can have failed even when all candidate rules are on disk.
    reload_audit_rules
)

fix_auditd_rule() {
    local rfile="$1"; shift
    printf '%s\n' "$@" | write_audit_rule_file "$rfile" merge
}

# --- pwquality / faillock / login.defs Helpers --------------------------------
audit_kv_file() {
    local file="$1" dir="$2" key="$3" op="$4" target="$5"
    local val=""
    val="$(grep -Phi "^\h*${key}\h*=" "$file" "$dir"/*.conf 2>/dev/null | tail -n1 | awk -F= '{gsub(/[[:space:]]/,"",$2); print $2}')"
    if [[ -z "$val" ]]; then
        CHECK_DETAIL="$key is not set in $file or $dir/."
        return 1
    fi
    case "$op" in
        ge) [[ "$val" -ge "$target" ]] 2>/dev/null || { CHECK_DETAIL="$key=$val (expected >= $target)"; return 1; } ;;
        le) [[ "$val" -gt 0 && "$val" -le "$target" ]] 2>/dev/null || { CHECK_DETAIL="$key=$val (expected 1..$target)"; return 1; } ;;
        eq) [[ "$val" == "$target" ]] || { CHECK_DETAIL="$key=$val (expected $target)"; return 1; } ;;
    esac
    return 0
}

fix_kv_confd() {
    local dir="$1" file="$2" key="$3" val="$4"
    mkdir -p "$dir"
    sed -ri "/^\s*${key}\s*=/Id" "${dir}"/*.conf 2>/dev/null || true
    printf '%s = %s\n' "$key" "$val" >> "${dir}/${file}"
}

print_summary() {
    echo ""
    echo "==============================================================================="
    echo " CIS Red Hat Enterprise Linux 9 Benchmark v3.0.1 - Summary"
    echo "==============================================================================="
    printf " Total Checks Evaluated : %d\n" "$CNT_TOTAL"
    printf " Passed                 : %d\n" "$CNT_PASS"
    printf " Failed                 : %d\n" "$CNT_FAIL"
    printf " Remediated & Verified  : %d\n" "$CNT_FIXED"
    printf " Remediation Incomplete : %d\n" "$CNT_FIX_FAIL"
    printf " Manual Review Needed   : %d\n" "$CNT_MANUAL"
    printf " Policy Choices         : %d\n" "$CNT_CHOICE"
    printf " Not Applicable / Unavail: %d\n" "$CNT_NA"
    printf " Skipped                : %d\n" "$CNT_SKIPPED"
    printf " Log File               : %s\n" "$LOG_FILE"
    echo "==============================================================================="
}

#===============================================================================
# SECTION 1: Initial Setup
#===============================================================================
run_section_1() {
    echo -e "\n${C_BOLD}=== Section 1: Initial Setup ===${C_RESET}"

    run_check "1.1.1.1" "L1S,L1W" "AUTO" "Ensure cramfs kernel module is not available"        "audit_kmod cramfs fs"        "fix_kmod cramfs"        "blacklisting and disabling cramfs module"
    run_check "1.1.1.2" "L1S,L1W" "AUTO" "Ensure freevxfs kernel module is not available"      "audit_kmod freevxfs fs"      "fix_kmod freevxfs"      "blacklisting and disabling freevxfs module"
    run_check "1.1.1.3" "L1S,L1W" "AUTO" "Ensure hfs kernel module is not available"           "audit_kmod hfs fs"           "fix_kmod hfs"           "blacklisting and disabling hfs module"
    run_check "1.1.1.4" "L1S,L1W" "AUTO" "Ensure hfsplus kernel module is not available"       "audit_kmod hfsplus fs"       "fix_kmod hfsplus"       "blacklisting and disabling hfsplus module"
    run_check "1.1.1.5" "L1S,L1W" "AUTO" "Ensure jffs2 kernel module is not available"         "audit_kmod jffs2 fs"         "fix_kmod jffs2"         "blacklisting and disabling jffs2 module"
    run_check "1.1.1.6" "L2S,L2W" "AUTO" "Ensure overlay kernel module is not available"       "audit_kmod overlay fs"       "fix_kmod overlay"       "blacklisting and disabling overlay module"
    run_check "1.1.1.7" "L2S,L2W" "AUTO" "Ensure squashfs kernel module is not available"      "audit_kmod squashfs fs"      "fix_kmod squashfs"      "blacklisting and disabling squashfs module"
    run_check "1.1.1.8" "L2S,L2W" "AUTO" "Ensure udf kernel module is not available"           "audit_kmod udf fs"           "fix_kmod udf"           "blacklisting and disabling udf module"
    run_check "1.1.1.9" "L1S,L2W" "AUTO" "Ensure firewire-core kernel module is not available" "audit_kmod firewire-core drivers/firewire" "fix_kmod firewire-core" "blacklisting and disabling firewire-core module"
    run_check "1.1.1.10" "L1S,L2W" "AUTO" "Ensure usb-storage kernel module is not available"   "audit_kmod usb-storage drivers/usb/storage" "fix_kmod usb-storage" "blacklisting and disabling usb-storage module"
    run_check "1.1.1.11" "L1S,L1W" "MANUAL" "Ensure unused filesystems kernel modules are not available" "audit_1_1_1_11" "fix_1_1_1_11" "reviewing and individually disabling unused filesystem modules" 1
    run_check "1.1.2.1.1" "L1S,L1W" "AUTO" "Ensure /tmp is tmpfs or a separate partition" "audit_mount_exists /tmp" "fix_1_1_2_1_1" "enabling systemd tmp.mount for /tmp"
    run_check "1.1.2.1.2" "L1S,L1W" "AUTO" "Ensure nodev option set on /tmp partition" "audit_mount_opt /tmp nodev" "fix_mount_opt /tmp nodev" "adding nodev to /tmp mount options"
    run_check "1.1.2.1.3" "L1S,L1W" "AUTO" "Ensure nosuid option set on /tmp partition" "audit_mount_opt /tmp nosuid" "fix_mount_opt /tmp nosuid" "adding nosuid to /tmp mount options"
    run_check "1.1.2.1.4" "L1S,L1W" "AUTO" "Ensure noexec option set on /tmp partition" "audit_mount_opt /tmp noexec" "fix_mount_opt /tmp noexec" "adding noexec to /tmp mount options"
    run_check "1.1.2.2.1" "L1S,L1W" "AUTO" "Ensure /dev/shm is tmpfs or a separate partition" "audit_mount_exists /dev/shm" "fix_mount_opt /dev/shm nodev" "configuring /dev/shm in /etc/fstab"
    run_check "1.1.2.2.2" "L1S,L1W" "AUTO" "Ensure nodev option set on /dev/shm partition" "audit_mount_opt /dev/shm nodev" "fix_mount_opt /dev/shm nodev" "adding nodev to /dev/shm mount options"
    run_check "1.1.2.2.3" "L1S,L1W" "AUTO" "Ensure nosuid option set on /dev/shm partition" "audit_mount_opt /dev/shm nosuid" "fix_mount_opt /dev/shm nosuid" "adding nosuid to /dev/shm mount options"
    run_check "1.1.2.2.4" "L1S,L1W" "AUTO" "Ensure noexec option set on /dev/shm partition" "audit_mount_opt /dev/shm noexec" "fix_mount_opt /dev/shm noexec" "adding noexec to /dev/shm mount options"
    run_check "1.1.2.3.1" "L2S,L2W" "AUTO" "Ensure separate partition exists for /home" "audit_mount_exists /home" "manual_only" "Partitioning /home requires disk/LVM changes; create a separate partition for /home"
    run_check "1.1.2.3.2" "L1S,L1W" "AUTO" "Ensure nodev option set on /home partition" "audit_mount_opt /home nodev" "fix_mount_opt /home nodev" "adding nodev to /home mount options"
    run_check "1.1.2.3.3" "L1S,L1W" "AUTO" "Ensure nosuid option set on /home partition" "audit_mount_opt /home nosuid" "fix_mount_opt /home nosuid" "adding nosuid to /home mount options"
    run_check "1.1.2.4.1" "L2S,L2W" "AUTO" "Ensure separate partition exists for /var" "audit_mount_exists /var" "manual_only" "Partitioning /var requires disk/LVM changes"
    run_check "1.1.2.4.2" "L1S,L1W" "AUTO" "Ensure nodev option set on /var partition" "audit_mount_opt /var nodev" "fix_mount_opt /var nodev" "adding nodev to /var mount options"
    run_check "1.1.2.4.3" "L1S,L1W" "AUTO" "Ensure nosuid option set on /var partition" "audit_mount_opt /var nosuid" "fix_mount_opt /var nosuid" "adding nosuid to /var mount options"
    run_check "1.1.2.5.1" "L2S,L2W" "AUTO" "Ensure separate partition exists for /var/tmp" "audit_mount_exists /var/tmp" "manual_only" "Partitioning /var/tmp requires disk/LVM changes"
    run_check "1.1.2.5.2" "L1S,L1W" "AUTO" "Ensure nodev option set on /var/tmp partition" "audit_mount_opt /var/tmp nodev" "fix_mount_opt /var/tmp nodev" "adding nodev to /var/tmp mount options"
    run_check "1.1.2.5.3" "L1S,L1W" "AUTO" "Ensure nosuid option set on /var/tmp partition" "audit_mount_opt /var/tmp nosuid" "fix_mount_opt /var/tmp nosuid" "adding nosuid to /var/tmp mount options"
    run_check "1.1.2.5.4" "L1S,L1W" "AUTO" "Ensure noexec option set on /var/tmp partition" "audit_mount_opt /var/tmp noexec" "fix_mount_opt /var/tmp noexec" "adding noexec to /var/tmp mount options"
    run_check "1.1.2.6.1" "L2S,L2W" "AUTO" "Ensure separate partition exists for /var/log" "audit_mount_exists /var/log" "manual_only" "Partitioning /var/log requires disk/LVM changes"
    run_check "1.1.2.6.2" "L1S,L1W" "AUTO" "Ensure nodev option set on /var/log partition" "audit_mount_opt /var/log nodev" "fix_mount_opt /var/log nodev" "adding nodev to /var/log mount options"
    run_check "1.1.2.6.3" "L1S,L1W" "AUTO" "Ensure nosuid option set on /var/log partition" "audit_mount_opt /var/log nosuid" "fix_mount_opt /var/log nosuid" "adding nosuid to /var/log mount options"
    run_check "1.1.2.6.4" "L1S,L1W" "AUTO" "Ensure noexec option set on /var/log partition" "audit_mount_opt /var/log noexec" "fix_mount_opt /var/log noexec" "adding noexec to /var/log mount options"
    run_check "1.1.2.7.1" "L2S,L2W" "AUTO" "Ensure separate partition exists for /var/log/audit" "audit_mount_exists /var/log/audit" "manual_only" "Partitioning /var/log/audit requires disk/LVM changes"
    run_check "1.1.2.7.2" "L1S,L1W" "AUTO" "Ensure nodev option set on /var/log/audit partition" "audit_mount_opt /var/log/audit nodev" "fix_mount_opt /var/log/audit nodev" "adding nodev to /var/log/audit mount options"
    run_check "1.1.2.7.3" "L1S,L1W" "AUTO" "Ensure nosuid option set on /var/log/audit partition" "audit_mount_opt /var/log/audit nosuid" "fix_mount_opt /var/log/audit nosuid" "adding nosuid to /var/log/audit mount options"
    run_check "1.1.2.7.4" "L1S,L1W" "AUTO" "Ensure noexec option set on /var/log/audit partition" "audit_mount_opt /var/log/audit noexec" "fix_mount_opt /var/log/audit noexec" "adding noexec to /var/log/audit mount options"
    run_check "1.2.1.1" "L1S,L1W" "MANUAL" "Ensure GPG keys are configured" "audit_1_2_1_1" "manual_only" "Compare installed RPM keys and repository gpgkey URLs with the signing keys published by each repository vendor"
    run_check "1.2.1.2" "L1S,L1W" "AUTO" "Ensure gpgcheck is configured" "audit_1_2_1_2" "fix_1_2_1_2" "setting gpgcheck=1 in /etc/dnf/dnf.conf and /etc/yum.repos.d/*.repo"
    run_check "1.2.1.3" "L2S,L2W" "AUTO" "Ensure repo_gpgcheck is configured" "audit_1_2_1_3" "fix_1_2_1_3" "enabling repository metadata signature checks with Red Hat repository exceptions"
    run_check "1.2.1.4" "L1S,L1W" "MANUAL" "Ensure package manager repositories are configured" "audit_1_2_1_4" "manual_only" "Verify the enabled repositories and their configuration match site policy"
    run_check "1.2.1.5" "L2S,L2W" "AUTO" "Ensure weak dependencies are configured" "audit_1_2_1_5" "fix_1_2_1_5" "setting install_weak_deps=0 in /etc/dnf/dnf.conf"
    run_check "1.2.2.1" "L1S,L1W" "MANUAL" "Ensure updates, patches, and additional security software are installed" "audit_1_2_2_1" "fix_1_2_2_1" "running dnf update"
    run_check "1.3.1.1" "L1S,L1W" "AUTO" "Ensure SELinux is installed" "audit_pkg_installed libselinux" "fix_pkg_installed libselinux" "installing libselinux"
    run_check "1.3.1.2" "L1S,L1W" "AUTO" "Ensure SELinux is not disabled in bootloader configuration" "audit_1_3_1_2" "fix_1_3_1_2" "removing selinux=0 and enforcing=0 from GRUB kernel args"
    run_check "1.3.1.3" "L1S,L1W" "AUTO" "Ensure SELinux policy is configured" "audit_1_3_1_3" "fix_1_3_1_3" "setting SELINUXTYPE=targeted in /etc/selinux/config"
    run_check "1.3.1.4" "L1S,L1W" "AUTO" "Ensure the SELinux mode is not disabled" "audit_1_3_1_4" "fix_1_3_1_4" "setting SELINUX=enforcing in /etc/selinux/config"
    run_check "1.3.1.5" "L2S,L2W" "AUTO" "Ensure the SELinux mode is enforcing" "audit_1_3_1_5" "fix_1_3_1_5" "setting SELINUX=enforcing and running setenforce 1"
    run_check "1.3.1.6" "L2S,L2W" "MANUAL" "Ensure no unconfined services exist" "audit_1_3_1_6" "manual_only" "Investigate processes in 'ps -eZ | grep unconfined_service_t'"
    run_check "1.3.1.7" "L1S,L1W" "AUTO" "Ensure the MCS Translation Service (mcstrans) is not installed" "audit_pkg_removed mcstrans" "fix_pkg_removed mcstrans" "removing mcstrans"
    run_check "1.3.1.8" "L1S" "AUTO" "Ensure SETroubleshoot is not installed" "audit_pkg_removed setroubleshoot" "fix_pkg_removed setroubleshoot" "removing setroubleshoot"
    run_check "1.4.1" "L1S,L1W" "AUTO" "Ensure bootloader password is set" "audit_1_4_1" "fix_1_4_1" "running grub2-setpassword" 1
    run_check "1.4.2" "L1S,L1W" "AUTO" "Ensure access to bootloader config is configured" "audit_1_4_2" "fix_1_4_2" "setting root:root and 0600 permissions on /boot/grub2 files"
    run_check "1.4.3" "L2S,L2W" "AUTO" "Ensure authentication is required when booting into rescue mode" "audit_sulogin rescue" "manual_only" "Restore the vendor rescue.service with systemd-sulogin-shell"
    run_check "1.4.4" "L2S,L2W" "AUTO" "Ensure authentication is required when booting into emergency mode" "audit_sulogin emergency" "manual_only" "Restore the vendor emergency.service with systemd-sulogin-shell"
    run_check "1.4.5" "L1S,L1W" "AUTO" "Ensure systemd ability to spawn an interactive boot process is disabled" "audit_spawn" "grubby --update-kernel=ALL --remove-args=systemd.confirm_spawn" "removing systemd.confirm_spawn from boot entries"
    run_check "1.5.1" "L1S,L1W" "AUTO" "Ensure fs.protected_hardlinks is configured" "audit_sysctl fs.protected_hardlinks 1" "fix_sysctl fs.protected_hardlinks 1" "setting fs.protected_hardlinks = 1"
    run_check "1.5.2" "L2S,L2W" "AUTO" "Ensure fs.protected_symlinks is configured" "audit_sysctl fs.protected_symlinks 1" "fix_sysctl fs.protected_symlinks 1" "setting fs.protected_symlinks = 1"
    run_check "1.5.3" "L1S,L1W" "AUTO" "Ensure fs.suid_dumpable is configured" "audit_sysctl fs.suid_dumpable 0" "fix_sysctl fs.suid_dumpable 0" "setting fs.suid_dumpable = 0"
    run_check "1.5.4" "L1S,L1W" "AUTO" "Ensure kernel.dmesg_restrict is configured" "audit_sysctl kernel.dmesg_restrict 1" "fix_sysctl kernel.dmesg_restrict 1" "setting kernel.dmesg_restrict = 1"
    run_check "1.5.5" "L1S,L1W" "AUTO" "Ensure kernel.kptr_restrict is configured" "audit_sysctl kernel.kptr_restrict 1" "fix_sysctl kernel.kptr_restrict 1" "setting kernel.kptr_restrict = 1"
    run_check "1.5.6" "L1S,L1W" "AUTO" "Ensure kernel.randomize_va_space is configured" "audit_sysctl kernel.randomize_va_space 2" "fix_sysctl kernel.randomize_va_space 2" "setting kernel.randomize_va_space = 2"
    run_check "1.5.7" "L1S,L1W" "AUTO" "Ensure kernel.yama.ptrace_scope is configured" "audit_sysctl kernel.yama.ptrace_scope 1" "fix_sysctl kernel.yama.ptrace_scope 1" "setting kernel.yama.ptrace_scope = 1"
    run_check "1.5.8" "L1S,L1W" "AUTO" "Ensure core file size is configured" "audit_1_5_8" "fix_1_5_8" "setting '* hard core 0' in /etc/security/limits.d/60-cis.conf"
    run_check "1.5.9" "L1S,L1W" "AUTO" "Ensure systemd-coredump ProcessSizeMax is configured" "audit_1_5_9" "fix_1_5_9" "setting ProcessSizeMax=0 in /etc/systemd/coredump.conf.d/61-cis-ProcessSizeMax.conf"
    run_check "1.5.10" "L1S,L1W" "AUTO" "Ensure systemd-coredump Storage is configured" "audit_1_5_10" "fix_1_5_10" "setting Storage=none in /etc/systemd/coredump.conf.d/61-cis-Storage.conf"
    run_check "1.6.1" "L1S,L1W" "AUTO" "Ensure system wide crypto policy is not legacy" "audit_1_6_1" "fix_1_6_1" "setting system crypto policy to DEFAULT"
    run_check "1.6.2" "L1S,L1W" "AUTO" "Ensure system wide crypto policy disables sha1 hash and signature support" "audit_1_6_2" "fix_1_6_2" "enabling NO-SHA1 crypto subpolicy"
    run_check "1.6.3" "L1S,L1W" "AUTO" "Ensure system wide crypto policy macs are configured" "audit_1_6_3" "fix_1_6_3" "enabling NO-WEAKMAC crypto subpolicy"
    run_check "1.6.4" "L1S,L1W" "AUTO" "Ensure system wide crypto policy disables cbc for ssh" "audit_1_6_4" "fix_1_6_4" "enabling NO-SSHCBC and NO-CBC crypto subpolicies"
    run_check "1.6.5" "L1S,L1W" "MANUAL" "Ensure system wide crypto policy disables chacha20poly1305 for ssh" "manual_only" "manual_only" "Review strict key exchange and site policy before disabling CHACHA20-POLY1305 for SSH"
    run_check "1.6.6" "L1S,L1W" "MANUAL" "Ensure system wide crypto policy disables EtM for ssh" "manual_only" "manual_only" "Check strict key exchange and CBC policy before disabling SSH encrypt-then-MAC"
    run_check "1.6.7" "L2S,L2W" "AUTO" "Ensure system wide crypto policy enables post-quantum algorithms" "audit_pq" "manual_only" "Review compatibility before appending :PQ to the current crypto policy"
    run_check "1.7.1" "L1S,L1W" "AUTO" "Ensure /etc/motd is configured" "audit_banner /etc/motd" "fix_banner /etc/motd" "updating /etc/motd without OS info escapes" 1
    run_check "1.7.2" "L1S,L1W" "AUTO" "Ensure /etc/issue is configured" "audit_banner /etc/issue" "fix_banner /etc/issue" "updating /etc/issue without OS info escapes" 1
    run_check "1.7.3" "L1S,L1W" "AUTO" "Ensure /etc/issue.net is configured" "audit_banner /etc/issue.net" "fix_banner /etc/issue.net" "updating /etc/issue.net without OS info escapes" 1
    run_check "1.7.4" "L1S,L1W" "AUTO" "Ensure access to /etc/motd is configured" "audit_file_access /etc/motd 0644 root root 1" "fix_file_access /etc/motd 0644 root root" "setting 0644 root:root on /etc/motd"
    run_check "1.7.5" "L1S,L1W" "AUTO" "Ensure access to /etc/issue is configured" "audit_file_access /etc/issue 0644 root root" "fix_file_access /etc/issue 0644 root root" "setting 0644 root:root on /etc/issue"
    run_check "1.7.6" "L1S,L1W" "AUTO" "Ensure access to /etc/issue.net is configured" "audit_file_access /etc/issue.net 0644 root root" "fix_file_access /etc/issue.net 0644 root root" "setting 0644 root:root on /etc/issue.net"
    run_check "1.8.1" "L1S,L1W" "AUTO" "Ensure GDM login banner is configured" "audit_gdm_setting banner-message-enable true" "fix_gdm_banner" "configuring GDM login banner via dconf" 1
    run_check "1.8.2" "L1S,L1W" "AUTO" "Ensure GDM disable-user-list is configured" "audit_gdm_setting disable-user-list true" "fix_gdm_disable_user_list" "disabling GDM user list via dconf"
    run_check "1.8.3" "L1S,L1W" "AUTO" "Ensure GDM screen lock is configured" "audit_gdm_idle" "fix_gdm_idle" "configuring GDM screen lock idle-delay and lock-delay"
    run_check "1.8.4" "L1S,L2W" "AUTO" "Ensure GDM automount is configured" "audit_gdm_media automount false" "fix_gdm_automount" "disabling GDM automount via dconf"
    run_check "1.8.5" "L1S,L1W" "AUTO" "Ensure GDM autorun-never is configured" "audit_gdm_media autorun-never true" "fix_gdm_autorun" "enabling GDM autorun-never via dconf"
    run_check "1.8.6" "L1S,L1W" "AUTO" "Ensure XDMCP is not enabled" "gdm_setting xdmcp" "gdm_setting xdmcp fix" "removing conflicting xdmcp overrides"
    run_check "1.8.7" "L1S,L1W" "AUTO" "Ensure Wayland is configured" "gdm_setting wayland" "gdm_setting wayland fix" "removing conflicting wayland overrides"
}

# --- Section 1 Implementations ------------------------------------------------
fix_1_1_2_1_1() {
    systemctl unmask tmp.mount 2>/dev/null || true
    systemctl enable --now tmp.mount 2>/dev/null || true
}
audit_1_2_1_1() {
    require_cmd rpm || return $?
    local keys
    if keys="$(rpm -q --qf '%{VERSION} %{SUMMARY}\n' gpg-pubkey 2>&1)"; then
        CHECK_DETAIL="Installed RPM signing keys:"$'\n'"$keys"
    else
        CHECK_DETAIL="Unable to inventory RPM signing keys:"$'\n'"$keys"
    fi
    return 1
}
audit_1_2_1_2() {
    grep -Pqi '^\h*gpgcheck\h*=\h*(1|true|yes)\b' /etc/dnf/dnf.conf 2>/dev/null || { CHECK_DETAIL="gpgcheck=1 not set in /etc/dnf/dnf.conf"; return 1; }
    local f
    for f in /etc/yum.repos.d/*.repo; do
        if grep -Pqi '^\h*gpgcheck\h*=\h*(0|false|no)\b' "$f"; then
            CHECK_DETAIL="gpgcheck disabled in $f"; return 1
        fi
    done
    return 0
}
fix_1_2_1_2() {
    if grep -Pqi '^\h*gpgcheck\h*=' /etc/dnf/dnf.conf; then
        sed -ri 's/^\s*gpgcheck\s*=.*/gpgcheck=1/I' /etc/dnf/dnf.conf
    else
        printf '\ngpgcheck=1\n' >> /etc/dnf/dnf.conf
    fi
    find /etc/yum.repos.d/ -name '*.repo' -exec sed -ri 's/^\s*gpgcheck\s*=.*/gpgcheck=1/I' {} +
}
# Rewrite a config atomically while preserving the original's ownership,
# mode, and SELinux context. Keep the source file for unchanged content.
rewrite_config() (
    local source="$1" target="$2" tmp
    shift 2
    if [[ -L "$target" ]]; then
        target="$(realpath -e -- "$target")" || return 1
    fi
    tmp="$(mktemp -- "${target}.XXXXXX")" || return 1
    trap 'rm -f -- "$tmp"' EXIT
    "$@" "$source" > "$tmp" || return 1
    if [[ "$source" == "$target" ]] && cmp -s -- "$source" "$tmp"; then
        return 0
    fi
    if [[ -f "$target" ]]; then
        cp --attributes-only --preserve=all -- "$target" "$tmp" || return 1
    elif [[ -f "$source" ]]; then
        chmod --reference="$source" "$tmp" || return 1
    fi
    mv -fT -- "$tmp" "$target" || return 1
    if command -v restorecon >/dev/null 2>&1; then
        restorecon "$target" || return 1
    fi
)

# Red Hat's subscription-managed repositories can lack signed metadata.
# Check for an explicit repo-specific decision before enabling the global default.
redhat_repos_inheriting_gpgcheck() {
    local repo_file="$1"
    [[ -f "$repo_file" ]] || return 0
    awk '
        function report() { if (repo != "" && !configured) print repo }
        /^[[:space:]]*\[[^]]+\]/ {
            report()
            repo = $0
            sub(/^[[:space:]]*\[/, "", repo)
            sub(/\].*$/, "", repo)
            configured = 0
        }
        /^[[:space:]]*repo_gpgcheck[[:space:]]*=/ { configured = 1 }
        END { report() }
    ' "$repo_file"
}

audit_1_2_1_3() {
    local setting inherited
    setting="$(awk -F= '
        /^[[:space:]]*\[/ { main = ($0 ~ /^[[:space:]]*\[main\][[:space:]]*$/) }
        main && $1 ~ /^[[:space:]]*repo_gpgcheck[[:space:]]*$/ {
            value = $2
            gsub(/^[[:space:]]+|[[:space:]]+$/, "", value)
        }
        END { print tolower(value) }
    ' /etc/dnf/dnf.conf 2>/dev/null)"
    inherited="$(redhat_repos_inheriting_gpgcheck /etc/yum.repos.d/redhat.repo)" || return 2
    if [[ ! "$setting" =~ ^(1|true|yes)$ || -n "$inherited" ]]; then
        CHECK_DETAIL="Global repo_gpgcheck is '${setting:-unset}' (expected 1)."
        if [[ -n "$inherited" ]]; then
            CHECK_DETAIL+=$'\n'"Subscription-managed repositories without an explicit metadata signature setting:"$'\n'"$inherited"
        fi
        return 1
    fi
}

fix_1_2_1_3() {
    local inherited repo config=/etc/dnf/dnf.conf
    inherited="$(redhat_repos_inheriting_gpgcheck /etc/yum.repos.d/redhat.repo)" || return 1
    if [[ -n "$inherited" ]]; then
        command -v subscription-manager >/dev/null || return 1
        while IFS= read -r repo; do
            subscription-manager repo-override --repo="$repo" --add=repo_gpgcheck:0 || return 1
        done <<< "$inherited"
        inherited="$(redhat_repos_inheriting_gpgcheck /etc/yum.repos.d/redhat.repo)" || return 1
        if [[ -n "$inherited" ]]; then
            printf 'Red Hat metadata exceptions are not yet present in redhat.repo.\n' >&2
            return 1
        fi
    fi
    rewrite_config "$config" "$config" awk '
        /^[[:space:]]*\[/ {
            main = ($0 ~ /^[[:space:]]*\[main\][[:space:]]*$/)
            if (main) {
                print
                print "repo_gpgcheck=1"
                found = 1
                next
            }
        }
        main && /^[[:space:]]*repo_gpgcheck[[:space:]]*=/ { next }
        { print }
        END { if (!found) print "\n[main]\nrepo_gpgcheck=1" }
    '
}
audit_1_2_1_4() {
    require_cmd dnf || return $?
    local repositories
    if repositories="$(LC_ALL=C dnf -q --cacheonly --disableplugin=subscription-manager repolist 2>/dev/null)"; then
        CHECK_DETAIL="Enabled DNF repositories:"$'\n'"${repositories:-None listed.}"
    else
        CHECK_DETAIL="Unable to list repositories with 'dnf repolist'."
    fi
    return 1
}
audit_1_2_1_5() {
    grep -Pqi '^\h*install_weak_deps\h*=\h*(0|false|no)\b' /etc/dnf/dnf.conf 2>/dev/null || { CHECK_DETAIL="install_weak_deps=0 not set in /etc/dnf/dnf.conf"; return 1; }
}
fix_1_2_1_5() {
    if grep -Pqi '^\h*install_weak_deps\h*=' /etc/dnf/dnf.conf; then
        sed -ri 's/^\s*install_weak_deps\s*=.*/install_weak_deps=0/I' /etc/dnf/dnf.conf
    else
        printf '\ninstall_weak_deps=0\n' >> /etc/dnf/dnf.conf
    fi
}
audit_1_2_2_1() {
    require_cmd dnf || return $?
    local -a options=(-q)
    if [[ "$AUDIT_ONLY" -eq 1 ]]; then
        options+=(--cacheonly --disableplugin=subscription-manager)
    fi
    dnf "${options[@]}" check-update >/dev/null 2>&1
    local rc=$?
    case "$rc" in
        0) return 0 ;;
        100) CHECK_DETAIL="Pending package updates available (dnf check-update)."; return 1 ;;
        *) CHECK_DETAIL="Unable to check for package updates (dnf exit $rc). Verify repository access and cached metadata."; return 2 ;;
    esac
}
fix_1_2_2_1() { dnf -y update; }

audit_1_3_1_2() {
    require_cmd grubby || return $?
    if grubby --info=ALL 2>/dev/null | grep -Pq '(selinux|enforcing)=0\b' || \
       grep -Prsq '^\h*([^#\n\r]+\h+)?kernelopts=([^#\n\r]+\h+)?(selinux|enforcing)=0\b' /boot/grub2 /boot/efi 2>/dev/null; then
        CHECK_DETAIL="SELinux disabled in bootloader kernel arguments."
        return 1
    fi
    return 0
}
fix_1_3_1_2() { grubby --update-kernel ALL --remove-args "selinux=0 enforcing=0" 2>/dev/null || true; }
audit_1_3_1_3() {
    grep -Psiq '^\h*SELINUXTYPE\h*=\h*(targeted|mls)\b' /etc/selinux/config 2>/dev/null || { CHECK_DETAIL="SELINUXTYPE not targeted/mls in /etc/selinux/config"; return 1; }
}
fix_1_3_1_3() {
    if grep -Pqi '^\h*SELINUXTYPE\h*=' /etc/selinux/config; then
        sed -ri 's/^\s*SELINUXTYPE\s*=.*/SELINUXTYPE=targeted/' /etc/selinux/config
    else
        printf '\nSELINUXTYPE=targeted\n' >> /etc/selinux/config
    fi
}
audit_1_3_1_4() {
    grep -Piq '^\h*SELINUX=(enforcing|permissive)\b' /etc/selinux/config 2>/dev/null || { CHECK_DETAIL="SELINUX is disabled in /etc/selinux/config"; return 1; }
}
fix_1_3_1_4() {
    sed -ri 's/^\s*SELINUX\s*=.*/SELINUX=enforcing/' /etc/selinux/config
    touch /.autorelabel
}
audit_1_3_1_5() {
    grep -Piq '^\h*SELINUX=enforcing\b' /etc/selinux/config 2>/dev/null && [[ "$(getenforce 2>/dev/null)" == "Enforcing" ]] || { CHECK_DETAIL="SELinux is not in Enforcing mode."; return 1; }
}
fix_1_3_1_5() {
    sed -ri 's/^\s*SELINUX\s*=.*/SELINUX=enforcing/' /etc/selinux/config
    setenforce 1 2>/dev/null || touch /.autorelabel
}
audit_1_3_1_6() {
    local u
    u="$(ps -eZ 2>/dev/null | grep unconfined_service_t || true)"
    [[ -n "$u" ]] && { CHECK_DETAIL="Found unconfined services: $(echo "$u" | wc -l) process(es)"; return 1; }
    return 0
}

audit_1_4_1() {
    require_root || return $?
    local f
    f="$(find /boot -type f -name 'user.cfg' ! -empty 2>/dev/null | head -n1)"
    if [[ -z "$f" ]] || ! grep -Pq '^\h*GRUB2_PASSWORD=\S+' "$f"; then
        CHECK_DETAIL="GRUB2 bootloader password is not set."
        return 1
    fi
    return 0
}
fix_1_4_1() {
    echo "  Running grub2-setpassword (you will be prompted for the GRUB password):"
    grub2-setpassword
}
audit_1_4_2() {
    require_root || return $?
    local bad
    bad="$(find -L /boot/grub2/ -mindepth 1 -maxdepth 1 -type f \( ! -user root -o ! -group root -o -perm /0177 \) 2>/dev/null)"
    [[ -n "$bad" ]] && { CHECK_DETAIL="Insecure permissions/ownership in /boot/grub2/"; return 1; }
    return 0
}
fix_1_4_2() {
    find -L /boot/grub2/ -mindepth 1 -maxdepth 1 -type f -exec chown root:root {} + -exec chmod u-x,go-rwx {} +
}

audit_1_5_8() {
    grep -Prqs '^\h*\*\h+hard\h+core\h+0\b' /etc/security/limits.conf /etc/security/limits.d/*.conf 2>/dev/null || { CHECK_DETAIL="hard core limit 0 not configured"; return 1; }
}
fix_1_5_8() {
    mkdir -p /etc/security/limits.d
    printf '* hard core 0\n' > /etc/security/limits.d/60-cis-core.conf
}
# Print effective settings from systemd-analyze in the requested section.
# cat-config emits files in precedence order and marks each file with its path.
systemd_config_values() {
    local config="$1" section="$2" output
    output="$(systemd-analyze cat-config "systemd/$config" 2>/dev/null)" || return 1
    awk -v section="$section" '
        /^# \// { in_section = 0; next }
        /^[[:space:]]*\[/ {
            in_section = ($0 ~ ("^[[:space:]]*\\[" section "\\][[:space:]]*$"))
            next
        }
        in_section && /^[[:space:]]*[[:alnum:]]+[[:space:]]*=/ {
            idx = index($0, "=")
            key = substr($0, 1, idx - 1)
            value = substr($0, idx + 1)
            gsub(/[[:space:]]/, "", key)
            sub(/^[[:space:]]+/, "", value)
            sub(/[[:space:]]+$/, "", value)
            values[key] = value
        }
        END { for (key in values) print key "=" values[key] }
    ' <<< "$output" | LC_ALL=C sort
}

audit_systemd_setting() {
    local config="$1" section="$2" key="$3" expected="$4" default="$5"
    local values actual
    require_cmd systemd-analyze || return $?
    if ! values="$(systemd_config_values "$config" "$section")"; then
        CHECK_DETAIL="Unable to read systemd configuration for $config."
        return 1
    fi
    actual="$(awk -F= -v key="$key" '$1 == key { print substr($0, length(key) + 2) }' <<< "$values")"
    actual="${actual:-$default}"
    case "$expected:${actual,,}" in
        yes:yes|yes:true|yes:on|yes:1|no:no|no:false|no:off|no:0) return 0 ;;
    esac
    [[ "$actual" == "$expected" ]] || {
        CHECK_DETAIL="$config [$section]: effective $key is '${actual:-unset}' (expected '$expected')."
        return 1
    }
}

audit_1_5_9() { audit_systemd_setting coredump.conf Coredump ProcessSizeMax 0 ""; }
audit_1_5_10() { audit_systemd_setting coredump.conf Coredump Storage none external; }

fix_coredump() {
    local key="$1" value="$2" dir=/etc/systemd/coredump.conf.d
    mkdir -p "$dir" &&
        printf '[Coredump]\n%s=%s\n' "$key" "$value" > "$dir/61-cis-$key.conf"
}
fix_1_5_9() { fix_coredump ProcessSizeMax 0; }
fix_1_5_10() { fix_coredump Storage none; }

audit_1_6_1() {
    require_readable /etc/crypto-policies/config || return $?
    grep -Pqi '^\h*LEGACY\b' /etc/crypto-policies/config 2>/dev/null && { CHECK_DETAIL="Crypto policy is set to LEGACY."; return 1; }
    return 0
}
fix_1_6_1() { update-crypto-policies --set DEFAULT; }

apply_crypto_subpolicy() {
    local cur sub
    cur="$(tr -d '[:space:]' < /etc/crypto-policies/config 2>/dev/null || true)"
    [[ -n "$cur" ]] || cur="DEFAULT"
    for sub in "$@"; do
        [[ "$cur" == *":$sub"* ]] || cur="${cur}:${sub}"
    done
    update-crypto-policies --set "$cur"
}
audit_1_6_2() {
    require_readable /etc/crypto-policies/state/CURRENT.pol || return $?
    if awk -F= '($1~/^\s*(hash|sign)\s*$/ && $2~/SHA1/ && $2!~/^\s*-\s*([^#\n\r]+)?SHA1/){exit 1}' /etc/crypto-policies/state/CURRENT.pol 2>/dev/null && \
       grep -Psiq '^\h*sha1_in_certs\h*=\h*0\b' /etc/crypto-policies/state/CURRENT.pol 2>/dev/null; then
        return 0
    fi
    CHECK_DETAIL="SHA1 not disabled in current crypto policy."; return 1
}
fix_1_6_2() {
    mkdir -p /etc/crypto-policies/policies/modules
    printf '# Disable SHA1\nhash = -SHA1\nsign = -*-SHA1\nsha1_in_certs = 0\n' > /etc/crypto-policies/policies/modules/NO-SHA1.pmod
    apply_crypto_subpolicy "NO-SHA1"
}
audit_1_6_3() {
    require_readable /etc/crypto-policies/state/CURRENT.pol || return $?
    grep -Pqi '^\h*mac\h*=\h*([^#\n\r]+)?-128\b' /etc/crypto-policies/state/CURRENT.pol 2>/dev/null && { CHECK_DETAIL="Weak 128-bit MACs enabled in crypto policy."; return 1; }
    return 0
}
fix_1_6_3() {
    mkdir -p /etc/crypto-policies/policies/modules
    printf '# Disable weak MACs\nmac = -*-128\n' > /etc/crypto-policies/policies/modules/NO-WEAKMAC.pmod
    apply_crypto_subpolicy "NO-WEAKMAC"
}

# CIS 5.1.15 rejects HMAC-SHA1/UMAC-64 for SSH, which the generic NO-WEAKMAC
# subpolicy (128-bit only) does not cover. Apply the SSH-specific subpolicy
# and restart sshd so it re-reads the generated crypto-policy back-end.
fix_5_1_7() {
    mkdir -p /etc/crypto-policies/policies/modules
    printf '%s\n' \
        '# Disable weak SSH MACs' \
        'mac@SSH = -HMAC-MD5* -UMAC-64* -UMAC-128* -HMAC-SHA1*' \
        > /etc/crypto-policies/policies/modules/NO-SSHWEAKMACS.pmod
    apply_crypto_subpolicy "NO-SSHWEAKMACS"
    systemctl reload-or-restart sshd.service >/dev/null 2>&1 || \
        systemctl restart sshd.service >/dev/null 2>&1 || true
}
audit_1_6_4() {
    require_readable /etc/crypto-policies/state/CURRENT.pol || return $?
    local out
    out="$(grep -Pi '^\h*cipher(@(lib|open)ssh(-server|-client)?|@SSH)?\h*=\h*([^#\n\r]+)?-CBC\b' /etc/crypto-policies/state/CURRENT.pol 2>/dev/null || true)"
    if [[ -n "$out" ]]; then
        CHECK_DETAIL="CBC ciphers enabled in crypto policy: $(tr '\n' ' ' <<< "$out")"
        return 1
    fi
    return 0
}
fix_1_6_4() {
    mkdir -p /etc/crypto-policies/policies/modules
    printf '# Disable CBC for SSH\ncipher@SSH = -*-CBC\n' > /etc/crypto-policies/policies/modules/NO-SSHCBC.pmod
    # The CIS audit also checks the unscoped "cipher" line, so CBC must be
    # removed system-wide in addition to the SSH-specific scope.
    printf '# Disable CBC system-wide (CIS 1.6.4 audit)\ncipher = -*-CBC\n' > /etc/crypto-policies/policies/modules/NO-CBC.pmod
    apply_crypto_subpolicy "NO-SSHCBC" "NO-CBC"
}

audit_banner() {
    local f="$1"
    [[ "$f" != /etc/motd || -f "$f" ]] || return 0
    if [[ ! -s "$f" ]]; then
        CHECK_DETAIL="$f is missing or empty. Verify the banner text against site policy."
        return 1
    fi
    require_readable "$f" || return $?
    local pattern='\\[vrms]'
    if [[ "${ID:-}" =~ ^[a-z0-9_-]+$ ]]; then
        pattern+="|\b${ID}\b"
    fi
    if grep -Pqi -- "$pattern" "$f"; then
        CHECK_DETAIL="$f contains OS/system information escape sequences."
        return 1
    fi
    return 0
}
fix_banner() {
    local f="$1" msg=""
    ask_input "Enter authorized warning banner for $f" "Authorized users only. All activity may be monitored and reported." msg
    printf '%s\n' "$msg" > "$f"
}

audit_gdm_setting() {
    local key="$1" expected="$2"
    rpm -q gdm >/dev/null 2>&1 || return 0
    local w
    w="$(gsettings writable org.gnome.login-screen "$key" 2>/dev/null || echo "false")"
    local v
    v="$(gsettings get org.gnome.login-screen "$key" 2>/dev/null || echo "$expected")"
    [[ "$w" == "false" && "$v" == *"$expected"* ]] || { CHECK_DETAIL="GDM $key=$v writable=$w"; return 1; }
}
fix_gdm_banner() {
    local msg=""
    ask_input "Enter GDM login banner text" "Authorized users only. All activity may be monitored and reported." msg
    mkdir -p /etc/dconf/profile /etc/dconf/db/gdm.d/locks
    printf 'user-db:user\nsystem-db:gdm\nfile-db:/usr/share/gdm/greeter-dconf-defaults\n' > /etc/dconf/profile/gdm
    printf "[org/gnome/login-screen]\nbanner-message-enable=true\nbanner-message-text='%s'\n" "$msg" > /etc/dconf/db/gdm.d/01-banner-message
    printf '/org/gnome/login-screen/banner-message-enable\n/org/gnome/login-screen/banner-message-text\n' > /etc/dconf/db/gdm.d/locks/01-banner-message
    dconf update
}
fix_gdm_disable_user_list() {
    mkdir -p /etc/dconf/profile /etc/dconf/db/gdm.d/locks
    printf 'user-db:user\nsystem-db:gdm\nfile-db:/usr/share/gdm/greeter-dconf-defaults\n' > /etc/dconf/profile/gdm
    printf '[org/gnome/login-screen]\ndisable-user-list=true\n' > /etc/dconf/db/gdm.d/00-login-screen
    printf '/org/gnome/login-screen/disable-user-list\n' > /etc/dconf/db/gdm.d/locks/00-login-screen
    dconf update
}
audit_gdm_idle() {
    rpm -q gdm >/dev/null 2>&1 || return 0
    local w
    w="$(gsettings writable org.gnome.desktop.session idle-delay 2>/dev/null || echo "false")"
    [[ "$w" == "false" ]] || { CHECK_DETAIL="GDM idle-delay is writable by users."; return 1; }
}
fix_gdm_idle() {
    mkdir -p /etc/dconf/profile /etc/dconf/db/local.d/locks
    printf 'user-db:user\nsystem-db:local\n' > /etc/dconf/profile/user
    printf '[org/gnome/desktop/session]\nidle-delay=uint32 900\n[org/gnome/desktop/screensaver]\nlock-delay=uint32 5\n' > /etc/dconf/db/local.d/00-screensaver
    printf '/org/gnome/desktop/session/idle-delay\n/org/gnome/desktop/screensaver/lock-delay\n' > /etc/dconf/db/local.d/locks/00-screensaver
    dconf update
}
audit_gdm_media() {
    local key="$1" expected="$2"
    rpm -q gdm >/dev/null 2>&1 || return 0
    local w
    w="$(gsettings writable org.gnome.desktop.media-handling "$key" 2>/dev/null || echo "false")"
    [[ "$w" == "false" ]] || { CHECK_DETAIL="GDM media-handling $key is writable."; return 1; }
}
fix_gdm_automount() {
    mkdir -p /etc/dconf/profile /etc/dconf/db/local.d/locks
    printf 'user-db:user\nsystem-db:local\n' > /etc/dconf/profile/user
    printf '[org/gnome/desktop/media-handling]\nautomount=false\nautomount-open=false\n' > /etc/dconf/db/local.d/00-media-automount
    printf '/org/gnome/desktop/media-handling/automount\n/org/gnome/desktop/media-handling/automount-open\n' > /etc/dconf/db/local.d/locks/00-media-automount
    dconf update
}
fix_gdm_autorun() {
    mkdir -p /etc/dconf/profile /etc/dconf/db/local.d/locks
    printf 'user-db:user\nsystem-db:local\n' > /etc/dconf/profile/user
    printf '[org/gnome/desktop/media-handling]\nautorun-never=true\n' > /etc/dconf/db/local.d/00-media-autorun
    printf '/org/gnome/desktop/media-handling/autorun-never\n' > /etc/dconf/db/local.d/locks/00-media-autorun
    dconf update
}
#===============================================================================
# SECTION 2: Services
#===============================================================================
run_section_2() {
    echo -e "\n${C_BOLD}=== Section 2: Services ===${C_RESET}"

    run_check "2.1.1" "L1S,L2W" "AUTO" "Ensure autofs services are not in use" "audit_svc_disabled autofs autofs.service" "fix_svc_disabled autofs autofs.service" "stopping and disabling/removing autofs"
    run_check "2.1.2" "L1S,L2W" "AUTO" "Ensure avahi daemon services are not in use" "audit_svc_disabled avahi avahi-daemon.socket avahi-daemon.service" "fix_svc_disabled avahi avahi-daemon.socket avahi-daemon.service" "stopping and disabling/removing avahi"
    run_check "2.1.3" "L2S,L2W" "AUTO" "Ensure cockpit web services are not in use" "audit_svc_disabled cockpit-ws cockpit.socket cockpit.service" "fix_svc_disabled cockpit-ws cockpit.socket cockpit.service" "stopping and disabling/removing cockpit-ws"
    run_check "2.1.4" "L1S,L1W" "AUTO" "Ensure dhcp server services are not in use" "audit_svc_disabled kea kea-dhcp-ddns.service kea-dhcp4.service kea-dhcp6.service" "fix_svc_disabled kea kea-dhcp-ddns.service kea-dhcp4.service kea-dhcp6.service" "stopping and disabling/removing kea"
    run_check "2.1.5" "L1S,L1W" "AUTO" "Ensure dns server services are not in use" "audit_svc_disabled bind named.service" "fix_svc_disabled bind named.service" "stopping and disabling/removing bind"
    run_check "2.1.6" "L1S,L1W" "AUTO" "Ensure dnsmasq services are not in use" "audit_svc_disabled dnsmasq dnsmasq.service" "fix_svc_disabled dnsmasq dnsmasq.service" "stopping and disabling/removing dnsmasq"
    run_check "2.1.7" "L1S,L1W" "AUTO" "Ensure samba file server services are not in use" "audit_svc_disabled samba smb.service" "fix_svc_disabled samba smb.service" "stopping and disabling/removing samba"
    run_check "2.1.8" "L1S,L1W" "AUTO" "Ensure ftp server services are not in use" "audit_svc_disabled vsftpd vsftpd.service" "fix_svc_disabled vsftpd vsftpd.service" "stopping and disabling/removing vsftpd"
    run_check "2.1.9" "L1S,L1W" "AUTO" "Ensure message access server services are not in use" "audit_2_1_9" "fix_2_1_9" "stopping and disabling/removing dovecot and cyrus-imapd"
    run_check "2.1.10" "L1S,L1W" "AUTO" "Ensure network file system services are not in use" "audit_svc_disabled nfs-utils nfs-server.service" "fix_svc_disabled nfs-utils nfs-server.service" "stopping and disabling/removing nfs-utils"
    run_check "2.1.11" "L1S" "AUTO" "Ensure print server services are not in use" "audit_svc_disabled cups cups.socket cups.service" "fix_svc_disabled cups cups.socket cups.service" "stopping and disabling/removing cups"
    run_check "2.1.12" "L1S,L1W" "AUTO" "Ensure rpcbind services are not in use" "audit_svc_disabled rpcbind rpcbind.socket rpcbind.service" "fix_svc_disabled rpcbind rpcbind.socket rpcbind.service" "stopping and disabling/removing rpcbind"
    run_check "2.1.13" "L1S,L1W" "AUTO" "Ensure rsync services are not in use" "audit_svc_disabled rsync-daemon rsyncd.socket rsyncd.service" "fix_svc_disabled rsync-daemon rsyncd.socket rsyncd.service" "stopping and disabling/removing rsync-daemon"
    run_check "2.1.14" "L1S,L1W" "AUTO" "Ensure snmp services are not in use" "audit_svc_disabled net-snmp snmpd.service" "fix_svc_disabled net-snmp snmpd.service" "stopping and disabling/removing net-snmp"
    run_check "2.1.15" "L1S,L1W" "AUTO" "Ensure telnet server services are not in use" "audit_svc_disabled telnet-server telnet.socket" "fix_svc_disabled telnet-server telnet.socket" "stopping and disabling/removing telnet-server"
    run_check "2.1.16" "L1S,L1W" "AUTO" "Ensure tftp server services are not in use" "audit_svc_disabled tftp-server tftp.socket tftp.service" "fix_svc_disabled tftp-server tftp.socket tftp.service" "stopping and disabling/removing tftp-server"
    run_check "2.1.17" "L1S,L1W" "AUTO" "Ensure web proxy server services are not in use" "audit_svc_disabled squid squid.service" "fix_svc_disabled squid squid.service" "stopping and disabling/removing squid"
    run_check "2.1.18" "L1S,L1W" "AUTO" "Ensure web server services are not in use" "audit_2_1_18" "fix_2_1_18" "stopping and disabling/removing httpd and nginx"
    run_check "2.1.19" "L1S,L1W" "AUTO" "Ensure mail transfer agents are configured for local-only mode" "audit_2_1_19" "fix_2_1_19" "configuring postfix/MTA for loopback-only listening"
    run_check "2.1.20" "L2S" "AUTO" "Ensure a graphical user interface is not in use" "audit_gui" "manual_only" "Review GUI dependencies and use multi-user.target on headless servers"
    run_check "2.1.21" "L2S" "AUTO" "Ensure X window server services are not in use" "audit_xserver" "manual_only" "Review GUI requirements before removing xorg-x11-server-common"
    run_check "2.1.22" "L2S" "AUTO" "Ensure Xwayland is not in use" "audit_xwayland" "manual_only" "Review Xwayland dependencies and document approved exceptions"
    run_check "2.1.23" "L1S,L1W" "MANUAL" "Ensure only approved services are listening on a network interface" "audit_2_1_23" "manual_only" "Review listening sockets via 'ss -plntu' and stop/disable any unapproved services"
    run_check "2.2.1" "L1S,L1W" "AUTO" "Ensure ftp client is not installed" "audit_pkg_removed ftp" "fix_pkg_removed ftp" "removing ftp client"
    run_check "2.2.2" "L2S,L2W" "AUTO" "Ensure ldap client is not installed" "audit_pkg_removed openldap-clients" "fix_pkg_removed openldap-clients" "removing openldap-clients"
    run_check "2.2.3" "L1S,L1W" "AUTO" "Ensure telnet client is not installed" "audit_pkg_removed telnet" "fix_pkg_removed telnet" "removing telnet client"
    run_check "2.2.4" "L1S,L1W" "AUTO" "Ensure tftp client is not installed" "audit_pkg_removed tftp" "fix_pkg_removed tftp" "removing tftp client"
    run_check "2.3.1" "L1S,L1W" "AUTO" "Ensure time synchronization is in use" "audit_pkg_installed chrony" "fix_pkg_installed chrony" "installing chrony"
    run_check "2.3.2" "L1S,L1W" "AUTO" "Ensure chrony is configured" "audit_2_3_2" "fix_2_3_2" "configuring NTP server/pool in /etc/chrony.conf" 1
    run_check "2.3.3" "L1S,L1W" "AUTO" "Ensure chrony is not run as the root user" "audit_2_3_3" "fix_2_3_3" "removing '-u root' from /etc/sysconfig/chronyd"
    run_check "2.4.1.1" "L1S,L1W" "AUTO" "Ensure cron daemon is enabled and active" "audit_2_4_1_1" "fix_2_4_1_1" "enabling and starting crond.service"
    run_check "2.4.1.2" "L1S,L1W" "AUTO" "Ensure access to /etc/crontab is configured" "audit_file_access /etc/crontab '0?[0246]00' root root" "fix_file_access /etc/crontab 0600 root root" "setting 0600 root:root on /etc/crontab"
    run_check "2.4.1.3" "L1S,L1W" "AUTO" "Ensure access to /etc/cron.hourly is configured" "audit_file_access /etc/cron.hourly '0?[02467]00' root root" "fix_file_access /etc/cron.hourly 0700 root root" "setting 0700 root:root on /etc/cron.hourly"
    run_check "2.4.1.4" "L1S,L1W" "AUTO" "Ensure access to /etc/cron.daily is configured" "audit_file_access /etc/cron.daily '0?[02467]00' root root" "fix_file_access /etc/cron.daily 0700 root root" "setting 0700 root:root on /etc/cron.daily"
    run_check "2.4.1.5" "L1S,L1W" "AUTO" "Ensure access to /etc/cron.weekly is configured" "audit_file_access /etc/cron.weekly '0?[02467]00' root root" "fix_file_access /etc/cron.weekly 0700 root root" "setting 0700 root:root on /etc/cron.weekly"
    run_check "2.4.1.6" "L1S,L1W" "AUTO" "Ensure access to /etc/cron.monthly is configured" "audit_file_access /etc/cron.monthly '0?[02467]00' root root" "fix_file_access /etc/cron.monthly 0700 root root" "setting 0700 root:root on /etc/cron.monthly"
    run_check "2.4.1.7" "L1S,L1W" "AUTO" "Ensure access to /etc/cron.yearly is configured" "audit_file_access /etc/cron.yearly '0?[02467]00' root root 1" "fix_file_access /etc/cron.yearly 0700 root root" "setting 0700 root:root on /etc/cron.yearly"
    run_check "2.4.1.8" "L1S,L1W" "AUTO" "Ensure access to /etc/cron.d is configured" "audit_file_access /etc/cron.d '0?[02467]00' root root" "fix_file_access /etc/cron.d 0700 root root" "setting 0700 root:root on /etc/cron.d"
    run_check "2.4.1.9" "L1S,L1W" "AUTO" "Ensure access to crontab is configured" "audit_2_4_1_9" "fix_2_4_1_9" "configuring /etc/cron.allow and removing /etc/cron.deny"
    run_check "2.4.2.1" "L1S,L1W" "AUTO" "Ensure access to at is configured" "audit_2_4_2_1" "fix_2_4_2_1" "configuring /etc/at.allow and removing /etc/at.deny"
}

audit_2_1_9() {
    audit_svc_disabled dovecot dovecot.socket dovecot.service && \
    audit_svc_disabled cyrus-imapd cyrus-imapd.service
}
fix_2_1_9() {
    fix_svc_disabled dovecot dovecot.socket dovecot.service
    fix_svc_disabled cyrus-imapd cyrus-imapd.service
}
audit_2_1_18() {
    audit_svc_disabled httpd httpd.socket httpd.service && \
    audit_svc_disabled nginx nginx.service
}
fix_2_1_18() {
    fix_svc_disabled httpd httpd.socket httpd.service
    fix_svc_disabled nginx nginx.service
}
audit_2_1_19() {
    if ss -plntu 2>/dev/null | grep -P ':(25|465|587)\b' | grep -Pvq '(127\.0\.0\.1|\[?::1\]?)'; then
        CHECK_DETAIL="MTA is listening on a non-loopback interface."
        return 1
    fi
    return 0
}
fix_2_1_19() {
    if [[ -f /etc/postfix/main.cf ]]; then
        sed -ri '/^\s*inet_interfaces\s*=/d' /etc/postfix/main.cf
        printf 'inet_interfaces = loopback-only\n' >> /etc/postfix/main.cf
        systemctl restart postfix 2>/dev/null || true
    fi
}
audit_2_1_23() {
    local details
    details="$(ss -plntu 2>/dev/null | awk '
        NR > 1 {
            svc = "unknown"
            if (match($0, /users:\(\("[^"]+"/))
                svc = substr($0, RSTART + 9, RLENGTH - 10)
            key = $1 " " $5 " " svc
            if (seen[key]++)
                next
            printf "  %s (%s/%s)\n", $5, svc, $1
        }')"
    if [[ -z "$details" ]]; then
        CHECK_DETAIL="No listening services found."
    else
        CHECK_DETAIL="Listening services (address:port):"$'\n'"$details"
    fi
    return 1
}
audit_2_3_2() {
    grep -Prqs '^\h*(server|pool)\h+\S+' /etc/chrony.conf /etc/chrony.d/*.conf 2>/dev/null || { CHECK_DETAIL="No NTP server or pool configured in chrony."; return 1; }
}
fix_2_3_2() {
    local srv=""
    ask_input "Enter NTP server or pool (e.g. pool.ntp.org)" "2.pool.ntp.org" srv
    printf 'pool %s iburst\n' "$srv" >> /etc/chrony.conf
    systemctl restart chronyd 2>/dev/null || true
}
audit_2_3_3() {
    if grep -Psiq '^\h*OPTIONS="?\h*([^#\n\r]+\h+)?-u\h+root\b' /etc/sysconfig/chronyd 2>/dev/null; then
        CHECK_DETAIL="chronyd configured to run as root in /etc/sysconfig/chronyd"
        return 1
    fi
    return 0
}
fix_2_3_3() {
    [[ -f /etc/sysconfig/chronyd ]] && sed -ri 's/-u\s+root//g' /etc/sysconfig/chronyd
    systemctl restart chronyd 2>/dev/null || true
}
audit_2_4_1_1() {
    systemctl is-enabled crond.service 2>/dev/null | grep -q '^enabled' && systemctl is-active crond.service 2>/dev/null | grep -q '^active' || { CHECK_DETAIL="crond.service is not enabled and active."; return 1; }
}
fix_2_4_1_1() {
    systemctl unmask crond.service 2>/dev/null || true
    systemctl --now enable crond.service
}
audit_2_4_1_9() {
    [[ ! -e /etc/cron.deny ]] || { CHECK_DETAIL="/etc/cron.deny exists."; return 1; }
    audit_file_access /etc/cron.allow "0?[0246][04]0" root "(root|crontab)"
}
fix_2_4_1_9() {
    rm -f /etc/cron.deny
    local grp="root"
    grep -Pq '^\h*crontab:' /etc/group && grp="crontab"
    fix_file_access /etc/cron.allow 0640 root "$grp"
}
audit_2_4_2_1() {
    [[ ! -e /etc/at.deny ]] || { CHECK_DETAIL="/etc/at.deny exists."; return 1; }
    audit_file_access /etc/at.allow "0?[0246][04]0" root "(root|daemon)"
}
fix_2_4_2_1() {
    rm -f /etc/at.deny
    local grp="root"
    grep -Pq '^daemon\b' /etc/group && grp="daemon"
    fix_file_access /etc/at.allow 0640 root "$grp"
}

#===============================================================================
# SECTION 3: Network
#===============================================================================
run_section_3() {
    echo -e "\n${C_BOLD}=== Section 3: Network ===${C_RESET}"

    run_check "3.1.1" "L1S,L1W" "CHOICE" "Ensure IPv6 status is identified" "audit_3_1_1" "fix_3_1_1" "enabling or disabling IPv6 per site policy" 1
    run_check "3.1.2" "L1S" "AUTO" "Ensure wireless interfaces are not available" "audit_3_1_2" "fix_3_1_2" "disabling wireless kernel modules"
    run_check "3.1.3" "L1S,L2W" "AUTO" "Ensure bluetooth services are not in use" "audit_pkg_removed bluez" "fix_3_1_3" "stopping bluetooth.service and removing bluez"
    run_check "3.2.1" "L1S,L1W" "AUTO" "Ensure dccp kernel module is not available" "audit_kmod dccp net" "fix_kmod dccp" "blacklisting and disabling dccp module"
    run_check "3.2.2" "L1S,L1W" "AUTO" "Ensure tipc kernel module is not available" "audit_kmod tipc net" "fix_kmod tipc" "blacklisting and disabling tipc module"
    run_check "3.2.3" "L1S,L1W" "AUTO" "Ensure rds kernel module is not available"  "audit_kmod rds net"  "fix_kmod rds"  "blacklisting and disabling rds module"
    run_check "3.2.4" "L1S,L1W" "AUTO" "Ensure sctp kernel module is not available" "audit_kmod sctp net" "fix_kmod sctp" "blacklisting and disabling sctp module"
    run_check "3.2.5" "L1S,L1W" "AUTO" "Ensure atm kernel module is not available"  "audit_kmod atm net"  "fix_kmod atm"  "blacklisting and disabling atm module"
    run_check "3.2.6" "L1S,L1W" "AUTO" "Ensure can kernel module is not available"  "audit_kmod can net"  "fix_kmod can"  "blacklisting and disabling can module"
    run_check "3.3.1.1" "L1W,L2S" "AUTO" "Ensure net.ipv4.ip_forward is configured"                   "audit_sysctl net.ipv4.ip_forward 0"                   "fix_sysctl net.ipv4.ip_forward 0"                   "setting net.ipv4.ip_forward = 0"
    run_check "3.3.1.2" "L1S,L1W" "AUTO" "Ensure net.ipv4.conf.all.forwarding is configured"          "audit_sysctl net.ipv4.conf.all.forwarding 0"          "fix_sysctl net.ipv4.conf.all.forwarding 0"          "setting net.ipv4.conf.all.forwarding = 0"
    run_check "3.3.1.3" "L1S,L1W" "AUTO" "Ensure net.ipv4.conf.default.forwarding is configured"      "audit_sysctl net.ipv4.conf.default.forwarding 0"      "fix_sysctl net.ipv4.conf.default.forwarding 0"      "setting net.ipv4.conf.default.forwarding = 0"
    run_check "3.3.1.4" "L1S,L1W" "AUTO" "Ensure net.ipv4.conf.all.send_redirects is configured"      "audit_sysctl net.ipv4.conf.all.send_redirects 0"      "fix_sysctl net.ipv4.conf.all.send_redirects 0"      "setting net.ipv4.conf.all.send_redirects = 0"
    run_check "3.3.1.5" "L1S,L1W" "AUTO" "Ensure net.ipv4.conf.default.send_redirects is configured"  "audit_sysctl net.ipv4.conf.default.send_redirects 0"  "fix_sysctl net.ipv4.conf.default.send_redirects 0"  "setting net.ipv4.conf.default.send_redirects = 0"
    run_check "3.3.1.6" "L1S,L1W" "AUTO" "Ensure net.ipv4.icmp_ignore_bogus_error_responses is configured" "audit_sysctl net.ipv4.icmp_ignore_bogus_error_responses 1" "fix_sysctl net.ipv4.icmp_ignore_bogus_error_responses 1" "setting net.ipv4.icmp_ignore_bogus_error_responses = 1"
    run_check "3.3.1.7" "L1S,L1W" "AUTO" "Ensure net.ipv4.icmp_echo_ignore_broadcasts is configured"  "audit_sysctl net.ipv4.icmp_echo_ignore_broadcasts 1"  "fix_sysctl net.ipv4.icmp_echo_ignore_broadcasts 1"  "setting net.ipv4.icmp_echo_ignore_broadcasts = 1"
    run_check "3.3.1.8" "L1S,L1W" "AUTO" "Ensure net.ipv4.conf.all.accept_redirects is configured" "audit_3_3_1_8" "fix_sysctl net.ipv4.conf.all.accept_redirects 0 /etc/sysctl.d/99-cis-ipv4-redirects.conf" "setting net.ipv4.conf.all.accept_redirects = 0"
    run_check "3.3.1.9" "L1S,L1W" "AUTO" "Ensure net.ipv4.conf.default.accept_redirects is configured" "audit_sysctl net.ipv4.conf.default.accept_redirects 0" "fix_sysctl net.ipv4.conf.default.accept_redirects 0" "setting net.ipv4.conf.default.accept_redirects = 0"
    run_check "3.3.1.10" "L1S,L1W" "AUTO" "Ensure net.ipv4.conf.all.secure_redirects is configured"    "audit_sysctl net.ipv4.conf.all.secure_redirects 0"    "fix_sysctl net.ipv4.conf.all.secure_redirects 0"    "setting net.ipv4.conf.all.secure_redirects = 0"
    run_check "3.3.1.11" "L1S,L1W" "AUTO" "Ensure net.ipv4.conf.default.secure_redirects is configured" "audit_sysctl net.ipv4.conf.default.secure_redirects 0" "fix_sysctl net.ipv4.conf.default.secure_redirects 0" "setting net.ipv4.conf.default.secure_redirects = 0"
    run_check "3.3.1.12" "L1S,L1W" "AUTO" "Ensure net.ipv4.conf.all.rp_filter is configured"           "audit_sysctl net.ipv4.conf.all.rp_filter 1"           "fix_sysctl net.ipv4.conf.all.rp_filter 1"           "setting net.ipv4.conf.all.rp_filter = 1"
    run_check "3.3.1.13" "L1S,L1W" "AUTO" "Ensure net.ipv4.conf.default.rp_filter is configured"       "audit_sysctl net.ipv4.conf.default.rp_filter 1"       "fix_sysctl net.ipv4.conf.default.rp_filter 1"       "setting net.ipv4.conf.default.rp_filter = 1"
    run_check "3.3.1.14" "L1S,L1W" "AUTO" "Ensure net.ipv4.conf.all.accept_source_route is configured" "audit_sysctl net.ipv4.conf.all.accept_source_route 0" "fix_sysctl net.ipv4.conf.all.accept_source_route 0" "setting net.ipv4.conf.all.accept_source_route = 0"
    run_check "3.3.1.15" "L1S,L1W" "AUTO" "Ensure net.ipv4.conf.default.accept_source_route is configured" "audit_sysctl net.ipv4.conf.default.accept_source_route 0" "fix_sysctl net.ipv4.conf.default.accept_source_route 0" "setting net.ipv4.conf.default.accept_source_route = 0"
    run_check "3.3.1.16" "L1S,L1W" "AUTO" "Ensure net.ipv4.conf.all.log_martians is configured"        "audit_sysctl net.ipv4.conf.all.log_martians 1"        "fix_sysctl net.ipv4.conf.all.log_martians 1"        "setting net.ipv4.conf.all.log_martians = 1"
    run_check "3.3.1.17" "L1S,L1W" "AUTO" "Ensure net.ipv4.conf.default.log_martians is configured"    "audit_sysctl net.ipv4.conf.default.log_martians 1"    "fix_sysctl net.ipv4.conf.default.log_martians 1"    "setting net.ipv4.conf.default.log_martians = 1"
    run_check "3.3.1.18" "L1S,L1W" "AUTO" "Ensure net.ipv4.tcp_syncookies is configured"               "audit_sysctl net.ipv4.tcp_syncookies 1"               "fix_sysctl net.ipv4.tcp_syncookies 1"               "setting net.ipv4.tcp_syncookies = 1"
    run_check "3.3.1.19" "L1S,L1W" "AUTO" "Ensure net.ipv4.conf.all.route_localnet is configured" "audit_sysctl net.ipv4.conf.all.route_localnet 0" "fix_sysctl net.ipv4.conf.all.route_localnet 0" "setting net.ipv4.conf.all.route_localnet = 0"
    run_check "3.3.1.20" "L1S,L1W" "AUTO" "Ensure net.ipv4.conf.default.route_localnet is configured" "audit_sysctl net.ipv4.conf.default.route_localnet 0" "fix_sysctl net.ipv4.conf.default.route_localnet 0" "setting net.ipv4.conf.default.route_localnet = 0"
    run_check "3.3.2.1" "L1S,L1W" "AUTO" "Ensure net.ipv6.conf.all.forwarding is configured"           "audit_sysctl net.ipv6.conf.all.forwarding 0"          "fix_sysctl net.ipv6.conf.all.forwarding 0"          "setting net.ipv6.conf.all.forwarding = 0"
    run_check "3.3.2.2" "L1S,L1W" "AUTO" "Ensure net.ipv6.conf.default.forwarding is configured"       "audit_sysctl net.ipv6.conf.default.forwarding 0"      "fix_sysctl net.ipv6.conf.default.forwarding 0"      "setting net.ipv6.conf.default.forwarding = 0"
    run_check "3.3.2.3" "L1S,L1W" "AUTO" "Ensure net.ipv6.conf.all.accept_redirects is configured"     "audit_sysctl net.ipv6.conf.all.accept_redirects 0"    "fix_sysctl net.ipv6.conf.all.accept_redirects 0"    "setting net.ipv6.conf.all.accept_redirects = 0"
    run_check "3.3.2.4" "L1S,L1W" "AUTO" "Ensure net.ipv6.conf.default.accept_redirects is configured" "audit_sysctl net.ipv6.conf.default.accept_redirects 0" "fix_sysctl net.ipv6.conf.default.accept_redirects 0" "setting net.ipv6.conf.default.accept_redirects = 0"
    run_check "3.3.2.5" "L1S,L1W" "AUTO" "Ensure net.ipv6.conf.all.accept_source_route is configured"  "audit_sysctl net.ipv6.conf.all.accept_source_route 0" "fix_sysctl net.ipv6.conf.all.accept_source_route 0" "setting net.ipv6.conf.all.accept_source_route = 0"
    run_check "3.3.2.6" "L1S,L1W" "AUTO" "Ensure net.ipv6.conf.default.accept_source_route is configured" "audit_sysctl net.ipv6.conf.default.accept_source_route 0" "fix_sysctl net.ipv6.conf.default.accept_source_route 0" "setting net.ipv6.conf.default.accept_source_route = 0"
    run_check "3.3.2.7" "L1S,L1W" "AUTO" "Ensure net.ipv6.conf.all.accept_ra is configured"            "audit_sysctl net.ipv6.conf.all.accept_ra 0"           "fix_sysctl net.ipv6.conf.all.accept_ra 0"           "setting net.ipv6.conf.all.accept_ra = 0"
    run_check "3.3.2.8" "L1S,L1W" "AUTO" "Ensure net.ipv6.conf.default.accept_ra is configured"        "audit_sysctl net.ipv6.conf.default.accept_ra 0"       "fix_sysctl net.ipv6.conf.default.accept_ra 0"       "setting net.ipv6.conf.default.accept_ra = 0"
}

# --- 3.1.1 — IPv6 status identification ----------------------------------------
audit_3_3_1_8() {
    local key=net.ipv4.conf.all.accept_redirects
    local sysctl_bin=/usr/lib/systemd/systemd-sysctl runtime config effective
    require_cmd sysctl || return $?
    if ! runtime="$(sysctl -n "$key" 2>/dev/null)"; then
        CHECK_DETAIL="Unable to read the running value of $key."
        return 2
    fi
    if [[ "$runtime" != 0 ]]; then
        CHECK_DETAIL="$key is $runtime at runtime (expected 0)."
        return 1
    fi
    if ! config="$("$sysctl_bin" --cat-config 2>/dev/null)"; then
        CHECK_DETAIL="Unable to read the configuration loaded by systemd-sysctl."
        return 2
    fi
    effective="$(awk -F= '
        $1 ~ /^[[:space:]]*-?net[.\/]ipv4[.\/]conf[.\/]all[.\/]accept_redirects[[:space:]]*$/ {
            value = $2
            gsub(/^[[:space:]]+|[[:space:]]+$/, "", value)
        }
        END { print value }
    ' <<< "$config")"
    [[ "$effective" == 0 ]] || {
        CHECK_DETAIL="$key is '${effective:-unset}' in the effective sysctl configuration (expected 0)."
        return 1
    }
}

audit_3_1_1() {
    local ipv6_status="enabled"
    local details=""

    # Check kernel module parameter
    if [[ -f /sys/module/ipv6/parameters/disable ]]; then
        local kparam
        kparam="$(cat /sys/module/ipv6/parameters/disable 2>/dev/null)"
        details="  Kernel parameter /sys/module/ipv6/parameters/disable = ${kparam}"
        [[ "$kparam" != "0" ]] && ipv6_status="disabled (kernel module)"
    else
        details="  IPv6 kernel module is not loaded"
        ipv6_status="disabled (module not loaded)"
    fi

    # Check sysctl settings
    local sysctl_all sysctl_def
    sysctl_all="$(sysctl -n net.ipv6.conf.all.disable_ipv6 2>/dev/null || echo "N/A")"
    sysctl_def="$(sysctl -n net.ipv6.conf.default.disable_ipv6 2>/dev/null || echo "N/A")"
    details="${details}\n  net.ipv6.conf.all.disable_ipv6 = ${sysctl_all}"
    details="${details}\n  net.ipv6.conf.default.disable_ipv6 = ${sysctl_def}"

    if [[ "$sysctl_all" == "1" && "$sysctl_def" == "1" ]]; then
        ipv6_status="disabled (sysctl)"
    fi

    # Check GRUB kernel command line for ipv6.disable
    local grub_ipv6=""
    if command -v grubby &>/dev/null; then
        grub_ipv6="$(grubby --info=DEFAULT 2>/dev/null | grep -Po 'ipv6\.disable=\K[0-9]+' || true)"
        if [[ -n "$grub_ipv6" ]]; then
            details="${details}\n  GRUB kernel cmdline: ipv6.disable=${grub_ipv6}"
            [[ "$grub_ipv6" == "1" ]] && ipv6_status="disabled (GRUB cmdline)"
        fi
    fi

    # Show interfaces with IPv6 addresses
    local ipv6_addrs
    ipv6_addrs="$(ip -6 addr show 2>/dev/null | grep -c 'inet6' || echo 0)"
    details="${details}\n  Active IPv6 addresses on interfaces: ${ipv6_addrs}"

    details="IPv6 status: ${ipv6_status}\n${details}"
    CHECK_DETAIL="$(echo -e "$details")"

    # This is a policy choice — return 3 so the runner shows [CHOICE] (blue)
    # instead of [FAIL], then prompts for the site decision.
    return 3
}

fix_3_1_1() {
    local choice
    echo ""
    echo "  Current IPv6 status:"
    echo -e "  $CHECK_DETAIL" | sed 's/^/  /'
    echo ""
    echo "  What would you like to do?"
    echo "    1) Disable IPv6 (set sysctl + GRUB parameter)"
    echo "    2) Enable IPv6  (ensure sysctl allows it)"
    echo "    3) Leave as-is  (acknowledge current state)"
    ask_input "Enter choice" "3" choice

    case "$choice" in
        1)
            # Disable IPv6 via sysctl
            sysctl -w net.ipv6.conf.all.disable_ipv6=1 2>/dev/null
            sysctl -w net.ipv6.conf.default.disable_ipv6=1 2>/dev/null
            {
                echo "net.ipv6.conf.all.disable_ipv6 = 1"
                echo "net.ipv6.conf.default.disable_ipv6 = 1"
            } > /etc/sysctl.d/60-disable-ipv6.conf
            # Disable via GRUB if available
            if command -v grubby &>/dev/null; then
                grubby --update-kernel=ALL --args="ipv6.disable=1" 2>/dev/null || true
            fi
            echo "  IPv6 has been disabled. A reboot is recommended for full effect."
            ;;
        2)
            # Enable IPv6 via sysctl
            sysctl -w net.ipv6.conf.all.disable_ipv6=0 2>/dev/null
            sysctl -w net.ipv6.conf.default.disable_ipv6=0 2>/dev/null
            rm -f /etc/sysctl.d/60-disable-ipv6.conf
            sysctl --system &>/dev/null || true
            # Remove GRUB disable if present
            if command -v grubby &>/dev/null; then
                grubby --update-kernel=ALL --remove-args="ipv6.disable" 2>/dev/null || true
            fi
            echo "  IPv6 has been enabled."
            ;;
        3|"")
            echo "  Acknowledged — leaving IPv6 as-is."
            ;;
        *)
            echo "  Invalid choice — leaving IPv6 as-is."
            ;;
    esac
}

audit_3_1_2() {
    if find /sys/class/net/*/ -type d -name wireless 2>/dev/null | grep -q .; then
        CHECK_DETAIL="Wireless interface(s) detected in /sys/class/net/*/wireless."
        return 1
    fi
    return 0
}
fix_3_1_2() {
    local d mod
    for d in /sys/class/net/*/wireless; do
        mod="$(basename "$(readlink -f "${d}/../device/driver/module" 2>/dev/null)" 2>/dev/null || true)"
        [[ -n "$mod" ]] && fix_kmod "$mod"
    done
    nmcli radio wifi off 2>/dev/null || true
}
fix_3_1_3() {
    systemctl stop bluetooth.service 2>/dev/null || true
    dnf -y remove bluez
}

#===============================================================================
# SECTION 4: Host Based Firewall
#===============================================================================
run_section_4() {
    echo -e "\n${C_BOLD}=== Section 4: Host Based Firewall ===${C_RESET}"

    run_check "4.1.1" "L1S,L1W" "AUTO" "Ensure firewalld is installed" "audit_pkg_installed firewalld" "fix_pkg_installed firewalld" "installing firewalld"
    run_check "4.1.2" "L1S,L1W" "AUTO" "Ensure firewalld backend is configured" "audit_4_1_2" "fix_4_1_2" "setting FirewallBackend=nftables in /etc/firewalld/firewalld.conf"
    run_check "4.1.3" "L1S,L1W" "AUTO" "Ensure firewalld.service is configured" "audit_4_1_3" "fix_4_1_3" "enabling and starting firewalld.service"
    run_check "4.1.4" "L1S,L1W" "AUTO" "Ensure firewalld active zone target is configured" "audit_4_1_4" "fix_4_1_4" "setting firewalld active zone target (DROP/REJECT/default)" 1
    run_check "4.1.5" "L1S,L1W" "MANUAL" "Ensure firewalld loopback traffic is configured" "audit_4_1_5" "fix_4_1_5" "assigning lo interface to trusted zone in firewalld"
    run_check "4.1.6" "L1S,L1W" "MANUAL" "Ensure firewalld loopback source address traffic is configured" "audit_4_1_6" "fix_4_1_6" "adding loopback drop rich rules to firewalld" 1
    run_check "4.1.7" "L1S,L1W" "MANUAL" "Ensure firewalld services and ports are configured" "audit_4_1_7" "manual_only" "Review the listed services and ports against site policy"
    run_check "4.1.8" "L2S,L2W" "MANUAL" "Ensure firewalld default zone is set to drop" "audit_drop" "manual_only" "Verify remote access before changing the default zone to drop"
    run_check "4.1.9" "L1S,L1W" "AUTO" "Ensure conflicting firewall utilities are not in use with firewalld" "audit_conflicts" "manual_only" "Review nftables.service, iptables-services and ufw before disabling conflicting managers"
    run_check "4.1.10" "L2S,L2W" "AUTO" "Ensure firewalld logs denied packets" "audit_denied" "firewall-cmd --set-log-denied=all" "logging denied packets (reloads firewalld)"
    run_check "4.1.11" "L2S,L2W" "AUTO" "Ensure firewalld blocks ICMP timestamp requests and replies" "audit_timestamp" "manual_only" "Block timestamp-request and timestamp-reply in filtering zones, accounting for inversion"
}

audit_4_1_2() {
    grep -Psiq '^\h*FirewallBackend\h*=\h*nftables\b' /etc/firewalld/firewalld.conf 2>/dev/null || { CHECK_DETAIL="FirewallBackend=nftables not set in /etc/firewalld/firewalld.conf"; return 1; }
}
fix_4_1_2() {
    sed -ri 's/^\s*FirewallBackend\s*=.*/FirewallBackend=nftables/I' /etc/firewalld/firewalld.conf
    systemctl restart firewalld 2>/dev/null || true
}
audit_4_1_3() {
    systemctl is-enabled firewalld.service 2>/dev/null | grep -q '^enabled' && systemctl is-active firewalld.service 2>/dev/null | grep -q '^active' || { CHECK_DETAIL="firewalld.service is not enabled and active."; return 1; }
}
fix_4_1_3() {
    systemctl unmask firewalld.service 2>/dev/null || true
    systemctl --now enable firewalld.service
}
# Print the names of active firewalld zones that are subject to 4.1.4, one per
# line. --get-active-zones marks the default zone as "public (default)"; only
# the first token is the zone name. Zones whose interfaces are only loopback
# or virtual devices (for example "trusted" on lo) are intentionally skipped:
# CIS 4.1.4 applies to real interfaces, while 4.1.5/4.1.6 configure the
# loopback zone separately. A zone active only through sources is kept.
active_firewall_zones() {
    local output line zone="" iface has_iface=0 has_real=0 ifaces
    if ! output="$(LC_ALL=C firewall-cmd --get-active-zones)"; then
        return 1
    fi
    while IFS= read -r line; do
        if [[ "$line" =~ ^[[:space:]] ]]; then
            [[ "$line" =~ ^[[:space:]]*interfaces:[[:space:]]*(.*)$ ]] || continue
            ifaces="${BASH_REMATCH[1]}"
            [[ -n "${ifaces//[[:space:]]/}" ]] || continue
            has_iface=1
            for iface in $ifaces; do
                case "$iface" in
                    lo|virbr*) ;;
                    *) has_real=1 ;;
                esac
            done
        else
            if [[ -n "$zone" ]] && { [[ "$has_iface" -eq 0 ]] || [[ "$has_real" -eq 1 ]]; }; then
                printf '%s\n' "$zone"
            fi
            zone="${line%%[[:space:]]*}"
            has_iface=0
            has_real=0
        fi
    done <<< "$output"
    if [[ -n "$zone" ]] && { [[ "$has_iface" -eq 0 ]] || [[ "$has_real" -eq 1 ]]; }; then
        printf '%s\n' "$zone"
    fi
}

firewall_runtime_target() {
    local zone="$1" output target
    output="$(LC_ALL=C firewall-cmd --zone="$zone" --list-all)" || return 1
    target="$(awk '/^[[:blank:]]*target:/ {
        sub(/^[[:blank:]]*target:[[:space:]]*/, "")
        sub(/[[:space:]]+$/, "")
        print
        exit
    }' <<< "$output")"
    if [[ -n "$target" ]]; then
        printf '%s\n' "$target"
        return 0
    fi
    # Some versions omit the target from the CLI listing. Query the running
    # daemon through the firewalld client in that case.
    run_with_timeout 10 /usr/bin/python3 - "$zone" <<'PYTHON'
import sys
from firewall.client import FirewallClient

zone = FirewallClient().getZoneSettings(sys.argv[1])
target = zone.getTarget()
if not target:
    sys.exit(1)
print(target)
PYTHON
}

audit_firewall_zone_target() {
    local zone="$1" permanent runtime
    if ! permanent="$(LC_ALL=C firewall-cmd --permanent --zone="$zone" --get-target)" || [[ -z "$permanent" ]]; then
        CHECK_DETAIL="Active zone '$zone' has no readable permanent target."
        return 1
    fi
    if ! runtime="$(firewall_runtime_target "$zone")" || [[ -z "$runtime" ]]; then
        CHECK_DETAIL="Active zone '$zone' has no readable runtime target."
        return 1
    fi
    permanent="${permanent,,}"
    runtime="${runtime,,}"
    [[ "$permanent" == '%%reject%%' ]] && permanent=reject
    [[ "$runtime" == '%%reject%%' ]] && runtime=reject
    case "$runtime" in
        drop|reject|default) ;;
        *) CHECK_DETAIL="Active zone '$zone' has target '$runtime' (expected DROP, REJECT, or default)."; return 1 ;;
    esac
    if [[ "$permanent" != "$runtime" ]]; then
        CHECK_DETAIL="Active zone '$zone' has runtime target '$runtime' and permanent target '$permanent'."
        return 1
    fi
}

audit_4_1_4() {
    require_cmd firewall-cmd || return $?
    require_root || return $?
    systemctl is-active firewalld.service >/dev/null 2>&1 || { CHECK_DETAIL="firewalld is not active."; return 2; }
    local zones z
    if ! zones="$(active_firewall_zones)"; then
        CHECK_DETAIL="Unable to query active firewalld zones."
        return 1
    fi
    if [[ -z "$zones" ]]; then
        CHECK_DETAIL="No active firewalld zone is in scope for 4.1.4."
        return 1
    fi
    while IFS= read -r z; do
        audit_firewall_zone_target "$z" || return 1
    done <<< "$zones"
    return 0
}
fix_4_1_4() {
    local zones z tgt i
    local -a zone_list=() changed_zones=() targets=()
    zones="$(active_firewall_zones)" || return 1
    if [[ -z "$zones" ]]; then
        printf '       No active firewalld zone is in scope for 4.1.4.\n' >&2
        return 1
    fi
    mapfile -t zone_list <<< "$zones"
    for z in "${zone_list[@]}"; do
        audit_firewall_zone_target "$z" && continue
        while :; do
            read -r -p "  -> Enter target for firewalld zone '$z' (DROP, REJECT, or default) [DROP]: " tgt || return 1
            case "${tgt,,}" in
                ''|drop) tgt="DROP"; break ;;
                reject)  tgt="REJECT"; break ;;
                default) tgt="default"; break ;;
                trusted) printf "       'trusted' is a zone name. Choose DROP, REJECT, or default.\n" ;;
                *) printf "       Invalid target '%s'. Expected DROP, REJECT, or default.\n" "$tgt" ;;
            esac
        done
        changed_zones+=("$z")
        targets+=("$tgt")
    done
    (( ${#changed_zones[@]} > 0 )) || return 0
    for i in "${!changed_zones[@]}"; do
        firewall-cmd --permanent --zone="${changed_zones[i]}" --set-target="${targets[i]}" || return 1
    done
    firewall-cmd --reload
}
audit_4_1_5() {
    require_cmd firewall-cmd || return $?
    require_root || return $?
    systemctl is-active firewalld.service >/dev/null 2>&1 || { CHECK_DETAIL="firewalld is not active."; return 2; }
    [[ "$(firewall-cmd --get-zone-of-interface=lo 2>/dev/null || true)" == "trusted" ]] || { CHECK_DETAIL="Interface lo is not in trusted zone."; return 1; }
}
fix_4_1_5() {
    firewall-cmd --permanent --zone=trusted --add-interface=lo
    firewall-cmd --reload
}
audit_4_1_6() {
    require_cmd firewall-cmd || return $?
    require_root || return $?
    systemctl is-active firewalld.service >/dev/null 2>&1 || { CHECK_DETAIL="firewalld is not active."; return 2; }
    firewall-cmd --list-rich-rules 2>/dev/null | grep -Pq '(127\.0\.0\.1|::1)' || { CHECK_DETAIL="No loopback source drop rich rules found."; return 1; }
}
fix_4_1_6() {
    local z=""
    ask_input "Enter firewalld zone for loopback source drop rules" "public" z
    firewall-cmd --permanent --zone="$z" --add-rich-rule='rule family=ipv4 source address="127.0.0.1" destination not address="127.0.0.1" drop'
    firewall-cmd --permanent --zone="$z" --add-rich-rule='rule family=ipv6 source address="::1" destination not address="::1" drop'
    firewall-cmd --reload
}

audit_4_1_7() {
    require_cmd firewall-cmd || return $?
    local active_zones zone settings
    if ! active_zones="$(LC_ALL=C firewall-cmd --get-active-zones 2>/dev/null)"; then
        CHECK_DETAIL="Unable to list active firewalld zones. Check whether firewalld is running."
        return 1
    fi
    if [[ -z "$active_zones" ]]; then
        CHECK_DETAIL="No active firewalld zones reported."
        return 1
    fi

    CHECK_DETAIL="Runtime services and explicitly allowed ports by active firewalld zone:"
    while read -r zone; do
        CHECK_DETAIL+=$'\n'"Zone $zone:"
        if settings="$(LC_ALL=C firewall-cmd --zone="$zone" --list-all 2>/dev/null)"; then
            CHECK_DETAIL+=$'\n'"$(awk '
                /^[[:blank:]]*(services|ports):/ {
                    sub(/^[[:blank:]]+/, "")
                    sub(/[[:blank:]]+$/, "")
                    print "  " $0 ($0 ~ /:$/ ? " (none)" : "")
                }
            ' <<< "$settings")"
        else
            CHECK_DETAIL+=$'\n'"  Unable to read zone settings."
        fi
    done < <(awk '/^[^[:space:]]/ {print $1}' <<< "$active_zones")
    return 1
}

#===============================================================================
# SECTION 5: Access Control
#===============================================================================
run_section_5() {
    echo -e "\n${C_BOLD}=== Section 5: Access Control ===${C_RESET}"

    run_check "5.1.1" "L1S,L1W" "AUTO" "Ensure access to /etc/ssh/sshd_config is configured" "audit_5_1_1" "fix_5_1_1" "setting 0600 root:root on /etc/ssh/sshd_config and sshd_config.d/*"
    run_check "5.1.2" "L1S,L1W" "AUTO" "Ensure access to /etc/ssh/sshd_config.d/ directory is configured" "secure_paths /etc/ssh/sshd_config.d 077" "secure_paths /etc/ssh/sshd_config.d 077 fix" "setting root ownership and clearing mode bits 077 on /etc/ssh/sshd_config.d"
    run_check "5.1.3" "L1S,L1W" "AUTO" "Ensure access to SSH private host key files is configured" "audit_5_1_3" "fix_5_1_3" "securing SSH private host key permissions and ownership"
    run_check "5.1.4" "L1S,L1W" "AUTO" "Ensure access to SSH public host key files is configured" "audit_5_1_4" "fix_5_1_4" "setting 0644 root:root on SSH public host key files"
    run_check "5.1.5" "L1S,L1W" "AUTO" "Ensure sshd Ciphers are configured" "audit_sshd_param ciphers '^ciphers\h+([^#\n\r]+,)?((3des|aes(128|192|256))-cbc)\b' 1" "fix_1_6_4" "disabling CBC ciphers in crypto policy for SSH"
    run_check "5.1.6" "L1S,L1W" "AUTO" "Ensure sshd KexAlgorithms is configured" "audit_sshd_param kexalgorithms '^kexalgorithms\h+([^#\n\r]+,)?(diffie-hellman-group1-sha1|diffie-hellman-group14-sha1|diffie-hellman-group-exchange-sha1)\b' 1" "fix_1_6_2" "disabling weak SHA1 KexAlgorithms via crypto policy"
    run_check "5.1.7" "L1S,L1W" "AUTO" "Ensure sshd MACs are configured" "audit_sshd_param macs '^macs\h+([^#\n\r]+,)?(hmac-md5|hmac-md5-96|hmac-sha1-96|umac-64@openssh\.com|hmac-md5-etm@openssh\.com|hmac-md5-96-etm@openssh\.com|hmac-sha1-etm@openssh\.com|hmac-sha1-96-etm@openssh\.com|umac-64-etm@openssh\.com)\b' 1" "fix_5_1_7" "disabling weak SSH MACs via crypto policy and restarting sshd"
    run_check "5.1.8" "L1S,L1W" "AUTO" "Ensure sshd access is configured" "audit_sshd_param '(allow|deny)(users|groups)' '^\h*(allow|deny)(users|groups)\h+\H+'" "fix_5_1_8" "configuring AllowUsers/AllowGroups in sshd_config" 1
    run_check "5.1.9" "L1S,L1W" "AUTO" "Ensure sshd Banner is configured" "audit_sshd_param banner '^banner\h+\/\H+'" "fix_5_1_9" "setting sshd Banner" 1
    run_check "5.1.10" "L1S,L1W" "AUTO" "Ensure sshd ClientAliveInterval and ClientAliveCountMax are configured" "audit_5_1_10" "fix_5_1_10" "setting ClientAliveInterval 15 and ClientAliveCountMax 3"
    run_check "5.1.11" "L1W,L2S" "AUTO" "Ensure sshd DisableForwarding is enabled" "audit_sshd_param disableforwarding '^disableforwarding\h+yes\b'" "fix_5_1_11" "setting DisableForwarding=yes before Include directives in sshd_config"
    run_check "5.1.12" "L1W,L2S" "AUTO" "Ensure sshd GSSAPIAuthentication is disabled" "audit_sshd_param gssapiauthentication '^gssapiauthentication\h+no\b'" "fix_sshd_param GSSAPIAuthentication no" "setting GSSAPIAuthentication no"
    run_check "5.1.13" "L1S,L1W" "AUTO" "Ensure sshd HostbasedAuthentication is disabled" "audit_sshd_param hostbasedauthentication '^hostbasedauthentication\h+no\b'" "fix_sshd_param HostbasedAuthentication no" "setting HostbasedAuthentication no"
    run_check "5.1.14" "L1S,L1W" "AUTO" "Ensure sshd IgnoreRhosts is enabled" "audit_sshd_param ignorerhosts '^ignorerhosts\h+yes\b'" "fix_sshd_param IgnoreRhosts yes" "setting IgnoreRhosts yes"
    run_check "5.1.15" "L1S,L1W" "AUTO" "Ensure sshd LoginGraceTime is configured" "audit_5_1_15" "fix_sshd_param LoginGraceTime 60" "setting LoginGraceTime 60"
    run_check "5.1.16" "L1S,L1W" "AUTO" "Ensure sshd LogLevel is configured" "audit_sshd_param loglevel '^loglevel\h+(VERBOSE|INFO)\b'" "fix_sshd_param LogLevel VERBOSE" "setting LogLevel VERBOSE"
    run_check "5.1.17" "L1S,L1W" "AUTO" "Ensure sshd MaxAuthTries is configured" "audit_5_1_17" "fix_sshd_param MaxAuthTries 4" "setting MaxAuthTries 4"
    run_check "5.1.18" "L1S,L1W" "AUTO" "Ensure sshd MaxStartups is configured" "audit_5_1_18" "fix_sshd_param MaxStartups 10:30:60" "setting MaxStartups 10:30:60"
    run_check "5.1.19" "L1S,L1W" "AUTO" "Ensure sshd MaxSessions is configured" "audit_5_1_19" "fix_sshd_param MaxSessions 10" "setting MaxSessions 10"
    run_check "5.1.20" "L1S,L1W" "AUTO" "Ensure sshd PermitEmptyPasswords is disabled" "audit_sshd_param permitemptypasswords '^permitemptypasswords\h+no\b'" "fix_sshd_param PermitEmptyPasswords no" "setting PermitEmptyPasswords no"
    run_check "5.1.21" "L1S,L1W" "AUTO" "Ensure sshd PermitRootLogin is disabled" "audit_sshd_param permitrootlogin '^permitrootlogin\h+no\b'" "fix_sshd_param PermitRootLogin no" "setting PermitRootLogin no"
    run_check "5.1.22" "L1S,L1W" "AUTO" "Ensure sshd PermitUserEnvironment is disabled" "audit_sshd_param permituserenvironment '^permituserenvironment\h+no\b'" "fix_sshd_param PermitUserEnvironment no" "setting PermitUserEnvironment no"
    run_check "5.1.23" "L1S,L1W" "AUTO" "Ensure sshd UsePAM is enabled" "audit_sshd_param usepam '^usepam\h+yes\b'" "fix_sshd_param UsePAM yes" "setting UsePAM yes"
    run_check "5.2.1" "L1S,L1W" "AUTO" "Ensure sudo is installed" "audit_pkg_installed sudo" "fix_pkg_installed sudo" "installing sudo"
    run_check "5.2.2" "L1S" "AUTO" "Ensure access on sudoers configuration files is configured" "secure_paths sudoers 337" "secure_paths sudoers 337 fix" "setting root ownership and clearing mode bits 337 on sudoers"
    run_check "5.2.3" "L1S" "AUTO" "Ensure access on the /etc/sudoers.d directory is configured" "secure_paths /etc/sudoers.d 027" "secure_paths /etc/sudoers.d 027 fix" "setting root ownership and clearing mode bits 027 on /etc/sudoers.d"
    run_check "5.2.4" "L1S,L1W" "AUTO" "Ensure sudo commands use pty" "audit_5_2_4" "fix_5_2_4" "adding 'Defaults use_pty' to /etc/sudoers.d/60-cis"
    run_check "5.2.5" "L1S,L1W" "AUTO" "Ensure sudo log file exists" "audit_5_2_5" "fix_5_2_5" "configuring 'Defaults logfile' in /etc/sudoers.d/60-cis" 1
    run_check "5.2.6" "L2S,L2W" "AUTO" "Ensure users must provide password for escalation" "audit_5_2_6" "fix_5_2_6" "commenting out NOPASSWD entries in /etc/sudoers*"
    run_check "5.2.7" "L1S,L1W" "AUTO" "Ensure re-authentication for privilege escalation is not disabled globally" "audit_5_2_7" "fix_5_2_7" "commenting out !authenticate entries in /etc/sudoers*"
    run_check "5.2.8" "L1S" "AUTO" "Ensure sudo pwfeedback is configured" "audit_sudo_option pwfeedback" "manual_only" "Review pwfeedback with visudo and restore the secure default"
    run_check "5.2.9" "L1S" "AUTO" "Ensure sudo visiblepw is configured" "audit_sudo_option visiblepw" "manual_only" "Review visiblepw with visudo and restore the secure default"
    run_check "5.2.10" "L1S,L1W" "AUTO" "Ensure sudo timestamp_timeout is configured" "audit_5_2_10" "fix_5_2_10" "setting Defaults timestamp_timeout in /etc/sudoers.d/60-cis" 1
    run_check "5.2.11" "L1S" "AUTO" "Ensure sudo timestamp_type is configured" "audit_sudo_option timestamp_type" "manual_only" "Review timestamp_type with visudo and restore the secure default"
    run_check "5.2.12" "L1S,L1W" "AUTO" "Ensure access to the su command is restricted" "audit_5_2_12" "fix_5_2_12" "restricting su via pam_wheel.so use_uid in /etc/pam.d/su"
    run_check "5.3.1.1" "L1S,L1W" "AUTO" "Ensure latest version of pam is installed" "audit_minimum pam 1.5.1-14" "dnf -y upgrade pam" "upgrading pam"
    run_check "5.3.1.2" "L1S,L1W" "AUTO" "Ensure latest version of authselect is installed" "audit_minimum authselect 1.2.6-1" "dnf -y upgrade authselect" "upgrading authselect"
    run_check "5.3.1.3" "L1S,L1W" "AUTO" "Ensure latest version of libpwquality is installed" "audit_minimum libpwquality 1.4.4-8" "dnf -y upgrade libpwquality" "upgrading libpwquality"
    run_check "5.3.2.1" "L1S,L1W" "AUTO" "Ensure PAM is managed by an active authselect profile" "audit_profile" "manual_only" "Review authselect current and authselect check before repairing PAM"
    run_check "5.3.2.2" "L1S,L1W" "AUTO" "Ensure pam_faillock module is enabled" "audit_5_3_2_mod pam_faillock" "fix_5_3_1_feat with-faillock" "enabling with-faillock in authselect"
    run_check "5.3.2.3" "L1S,L1W" "AUTO" "Ensure pam_pwquality module is enabled" "audit_5_3_2_mod pam_pwquality" "fix_authselect_custom_profile" "enabling pam_pwquality in authselect profile"
    run_check "5.3.2.4" "L1S,L1W" "AUTO" "Ensure pam_pwhistory module is enabled" "audit_5_3_2_mod pam_pwhistory" "fix_5_3_1_feat with-pwhistory" "enabling with-pwhistory in authselect"
    run_check "5.3.2.5" "L1S,L1W" "AUTO" "Ensure pam_unix module is enabled" "audit_5_3_2_mod pam_unix" "fix_authselect_custom_profile" "enabling pam_unix in authselect profile"
    run_check "5.3.3.1.1" "L1S,L1W" "AUTO" "Ensure password failed attempts lockout is configured" "audit_kv_file /etc/security/faillock.conf /etc/security/faillock.conf.d deny le 5" "fix_kv_confd /etc/security/faillock.conf.d 60-cis.conf deny 5" "setting deny = 5 in faillock.conf.d"
    run_check "5.3.3.1.2" "L1S,L1W" "AUTO" "Ensure password unlock time is configured" "audit_5_3_3_1_2" "fix_kv_confd /etc/security/faillock.conf.d 60-cis.conf unlock_time 900" "setting unlock_time = 900 in faillock.conf.d"
    run_check "5.3.3.1.3" "L2S,L2W" "AUTO" "Ensure password failed attempts lockout includes root account" "audit_flag_file /etc/security/faillock.conf /etc/security/faillock.conf.d even_deny_root" "fix_flag_confd /etc/security/faillock.conf.d 60-cis.conf even_deny_root" "adding even_deny_root to faillock.conf.d"
    run_check "5.3.3.2.1" "L1S,L1W" "AUTO" "Ensure password number of changed characters is configured" "audit_kv_file /etc/security/pwquality.conf /etc/security/pwquality.conf.d difok ge 2" "fix_kv_confd /etc/security/pwquality.conf.d 60-cis.conf difok 2" "setting difok = 2 in pwquality.conf.d"
    run_check "5.3.3.2.2" "L1S,L1W" "AUTO" "Ensure password length is configured" "audit_kv_file /etc/security/pwquality.conf /etc/security/pwquality.conf.d minlen ge 14" "fix_kv_confd /etc/security/pwquality.conf.d 60-cis.conf minlen 14" "setting minlen = 14 in pwquality.conf.d"
    run_check "5.3.3.2.3" "L1S,L1W" "MANUAL" "Ensure password complexity is configured" "audit_kv_file /etc/security/pwquality.conf /etc/security/pwquality.conf.d minclass ge 4" "fix_5_3_3_2_3" "setting minclass in pwquality.conf.d" 1
    run_check "5.3.3.2.4" "L1S,L1W" "AUTO" "Ensure password same consecutive characters is configured" "audit_kv_file /etc/security/pwquality.conf /etc/security/pwquality.conf.d maxrepeat le 3" "fix_kv_confd /etc/security/pwquality.conf.d 60-cis.conf maxrepeat 3" "setting maxrepeat = 3 in pwquality.conf.d"
    run_check "5.3.3.2.5" "L1S,L1W" "AUTO" "Ensure password maximum sequential characters is configured" "audit_kv_file /etc/security/pwquality.conf /etc/security/pwquality.conf.d maxsequence le 3" "fix_kv_confd /etc/security/pwquality.conf.d 60-cis.conf maxsequence 3" "setting maxsequence = 3 in pwquality.conf.d"
    run_check "5.3.3.2.6" "L1S,L1W" "AUTO" "Ensure password dictionary check is enabled" "audit_kv_file /etc/security/pwquality.conf /etc/security/pwquality.conf.d dictcheck eq 1" "fix_kv_confd /etc/security/pwquality.conf.d 60-cis.conf dictcheck 1" "setting dictcheck = 1 in pwquality.conf.d"
    run_check "5.3.3.2.7" "L1S,L1W" "AUTO" "Ensure password quality is enforced for the root user" "audit_flag_file /etc/security/pwquality.conf /etc/security/pwquality.conf.d enforce_for_root" "fix_flag_confd /etc/security/pwquality.conf.d 60-cis.conf enforce_for_root" "adding enforce_for_root to pwquality.conf.d"
    run_check "5.3.3.3.1" "L1S,L1W" "AUTO" "Ensure password history remember is configured" "audit_kv_file /etc/security/pwhistory.conf /etc/security/pwhistory.conf.d remember ge 24" "fix_kv_confd /etc/security/pwhistory.conf.d 60-cis.conf remember 24" "setting remember = 24 in pwhistory.conf.d"
    run_check "5.3.3.3.2" "L1S,L1W" "AUTO" "Ensure password history is enforced for the root user" "audit_flag_file /etc/security/pwhistory.conf /etc/security/pwhistory.conf.d enforce_for_root" "fix_flag_confd /etc/security/pwhistory.conf.d 60-cis.conf enforce_for_root" "adding enforce_for_root to pwhistory.conf.d"
    run_check "5.3.3.3.3" "L1S,L1W" "AUTO" "Ensure pam_pwhistory includes use_authtok" "audit_pam_opt pam_pwhistory use_authtok 1" "fix_pam_opt pam_pwhistory use_authtok add" "adding use_authtok to pam_pwhistory in authselect"
    run_check "5.3.3.4.1" "L1S,L1W" "AUTO" "Ensure pam_unix does not include nullok" "audit_pam_opt pam_unix nullok 0" "fix_pam_opt pam_unix nullok remove" "removing nullok from pam_unix"
    run_check "5.3.3.4.2" "L1S,L1W" "AUTO" "Ensure pam_unix does not include remember" "audit_pam_opt pam_unix 'remember=\d+' 0" "fix_pam_opt pam_unix 'remember=[0-9]+' remove" "removing remember from pam_unix"
    run_check "5.3.3.4.3" "L1S,L1W" "AUTO" "Ensure pam_unix includes a strong password hashing algorithm" "audit_pam_opt pam_unix '(sha512|yescrypt)' 1" "fix_pam_opt pam_unix yescrypt add" "adding yescrypt to pam_unix"
    run_check "5.3.3.4.4" "L1S,L1W" "AUTO" "Ensure pam_unix includes use_authtok" "audit_pam_opt pam_unix use_authtok 1" "fix_pam_opt pam_unix use_authtok add" "adding use_authtok to pam_unix"
    run_check "5.4.1.1" "L1S,L1W" "AUTO" "Ensure password expiration is configured" "audit_5_4_1_1" "fix_5_4_1_1" "setting PASS_MAX_DAYS 365 in /etc/login.defs"
    run_check "5.4.1.2" "L2S,L2W" "MANUAL" "Ensure minimum password days is configured" "audit_5_4_1_2" "fix_5_4_1_2" "setting PASS_MIN_DAYS in /etc/login.defs" 1
    run_check "5.4.1.3" "L1S,L1W" "AUTO" "Ensure password expiration warning days is configured" "audit_5_4_1_3" "fix_5_4_1_3" "setting PASS_WARN_AGE 7 in /etc/login.defs"
    run_check "5.4.1.4" "L1S,L1W" "AUTO" "Ensure strong password hashing algorithm is configured" "audit_5_4_1_4" "fix_5_4_1_4" "setting ENCRYPT_METHOD in /etc/login.defs" 1
    run_check "5.4.1.5" "L1S,L1W" "AUTO" "Ensure inactive password lock is configured" "audit_5_4_1_5" "fix_5_4_1_5" "setting default INACTIVE days via useradd -D -f" 1
    run_check "5.4.1.6" "L1S,L1W" "AUTO" "Ensure all users last password change date is in the past" "audit_5_4_1_6" "manual_only" "Investigate and reset passwords for users with future last-change dates"
    run_check "5.4.2.1" "L1S,L1W" "AUTO" "Ensure root is the only UID 0 account" "audit_5_4_2_1" "manual_only" "Reassign or remove non-root UID 0 accounts in /etc/passwd"
    run_check "5.4.2.2" "L1S,L1W" "AUTO" "Ensure root is the only GID 0 account" "audit_5_4_2_2" "manual_only" "Reassign GID 0 on non-root accounts in /etc/passwd"
    run_check "5.4.2.3" "L1S,L1W" "AUTO" "Ensure group root is the only GID 0 group" "audit_5_4_2_3" "manual_only" "Reassign GID 0 on non-root groups in /etc/group"
    run_check "5.4.2.4" "L1S,L1W" "AUTO" "Ensure root account access is controlled" "audit_5_4_2_4" "fix_5_4_2_4" "setting or locking root password" 1
    run_check "5.4.2.5" "L1S,L1W" "AUTO" "Ensure root path integrity" "audit_5_4_2_5" "manual_only" "Fix root PATH entries (remove empty/., non-root-owned, or group/world-writable dirs)"
    run_check "5.4.2.6" "L1S,L1W" "AUTO" "Ensure root user umask is configured" "audit_5_4_2_6" "fix_5_4_2_6" "setting umask 027 in /root/.bash_profile and /root/.bashrc"
    run_check "5.4.2.7" "L1S,L1W" "AUTO" "Ensure system accounts do not have a valid login shell" "audit_5_4_2_7" "fix_5_4_2_7" "setting nologin shell on system accounts"
    run_check "5.4.2.8" "L1S,L1W" "AUTO" "Ensure accounts without a valid login shell are locked" "audit_5_4_2_8" "fix_5_4_2_8" "locking accounts without valid login shells"
    run_check "5.4.3.1" "L2S,L2W" "AUTO" "Ensure nologin is not listed in /etc/shells" "audit_5_4_3_1" "fix_5_4_3_1" "removing nologin from /etc/shells"
    run_check "5.4.3.2" "L1S,L1W" "AUTO" "Ensure default user shell timeout is configured" "audit_5_4_3_2" "fix_5_4_3_2" "setting readonly TMOUT=900 in /etc/profile.d/50-tmout.sh"
    run_check "5.4.3.3" "L1S,L1W" "AUTO" "Ensure default user umask is configured in /etc/login.defs" "audit_login_mask" "manual_only" "Set UMASK to 027 or stricter in /etc/login.defs"
    run_check "5.4.3.4" "L1S,L1W" "AUTO" "Ensure default user umask is configured" "audit_5_4_3_4" "fix_5_4_3_4" "setting umask 027 in /etc/profile.d/50-cis-umask.sh and /etc/bashrc"
}

# --- Section 5 Implementations ------------------------------------------------
audit_5_1_1() {
    audit_file_access /etc/ssh/sshd_config "0?[0246]00" root root || return 1
    local f
    for f in /etc/ssh/sshd_config.d/*.conf; do
        audit_file_access "$f" "0?[0246]00" root root || return 1
    done
    return 0
}
fix_5_1_1() {
    chmod u-x,og-rwx /etc/ssh/sshd_config && chown root:root /etc/ssh/sshd_config
    find /etc/ssh/sshd_config.d -type f -name '*.conf' -exec chown root:root {} + -exec chmod u-x,og-rwx {} + 2>/dev/null || true
}
audit_5_1_3() {
    local f
    for f in /etc/ssh/ssh_host_*_key; do
        [[ -f "$f" ]] || continue
        audit_file_access "$f" "0?[0246][04]0" root "(root|ssh_keys)" || return 1
    done
    return 0
}
fix_5_1_3() {
    local f grp="root"
    grep -Pq '^ssh_keys:' /etc/group && grp="ssh_keys"
    for f in /etc/ssh/ssh_host_*_key; do
        [[ -f "$f" ]] || continue
        chown "root:${grp}" "$f"
        [[ "$grp" == "ssh_keys" ]] && chmod 0640 "$f" || chmod 0600 "$f"
    done
}
audit_5_1_4() {
    local f
    for f in /etc/ssh/ssh_host_*_key.pub; do
        [[ -f "$f" ]] || continue
        audit_file_access "$f" "0?[0246][04][04]" root root || return 1
    done
    return 0
}
fix_5_1_4() {
    find /etc/ssh -name 'ssh_host_*_key.pub' -type f -exec chown root:root {} + -exec chmod 0644 {} + 2>/dev/null || true
}
fix_5_1_8() {
    local mode="" list=""
    ask_input "Restrict SSH using AllowUsers or AllowGroups?" "AllowGroups" mode
    ask_input "Enter space-separated list for $mode (e.g. wheel or admin)" "wheel" list
    fix_sshd_param "$mode" "$list"
}
fix_5_1_9() {
    local bpath=""
    ask_input "Enter sshd Banner file path" "/etc/issue.net" bpath
    fix_sshd_param "Banner" "$bpath"
}
fix_5_1_11() (
    local config tmp
    config="$(realpath -e /etc/ssh/sshd_config)" || return 1
    tmp="$(mktemp -- "${config}.XXXXXX")" || return 1
    trap 'rm -f -- "$tmp"' EXIT
    # Set the global value before any Include. Preserve Match blocks for site review.
    { printf 'DisableForwarding yes\n'; cat -- "$config"; } > "$tmp" || return 1
    cp --attributes-only --preserve=all -- "$config" "$tmp" || return 1
    sshd -t -f "$tmp" && mv -fT -- "$tmp" "$config" &&
        systemctl try-reload-or-restart sshd.service
)
audit_5_1_10() {
    local iv cm
    iv="$(sshd -T 2>/dev/null | awk '$1=="clientaliveinterval"{print $2}')"
    cm="$(sshd -T 2>/dev/null | awk '$1=="clientalivecountmax"{print $2}')"
    [[ -n "$iv" && "$iv" -gt 0 && "$iv" -le 300 && -n "$cm" && "$cm" -gt 0 && "$cm" -le 3 ]] || { CHECK_DETAIL="ClientAliveInterval=$iv, ClientAliveCountMax=$cm"; return 1; }
}
fix_5_1_10() {
    fix_sshd_param "ClientAliveInterval" "15"
    fix_sshd_param "ClientAliveCountMax" "3"
}
audit_5_1_15() {
    local v
    v="$(sshd -T 2>/dev/null | awk '$1=="logingracetime"{print $2}')"
    [[ -n "$v" && "$v" -ge 1 && "$v" -le 60 ]] || { CHECK_DETAIL="LoginGraceTime=$v (expected 1..60)"; return 1; }
}
audit_5_1_17() {
    local v
    v="$(sshd -T 2>/dev/null | awk '$1=="maxauthtries"{print $2}')"
    [[ -n "$v" && "$v" -ge 1 && "$v" -le 4 ]] || { CHECK_DETAIL="MaxAuthTries=$v (expected 1..4)"; return 1; }
}
audit_5_1_18() {
    local ms a b c
    ms="$(sshd -T 2>/dev/null | awk '$1=="maxstartups"{print $2}')"
    IFS=':' read -r a b c <<< "$ms"
    [[ -n "$a" && "$a" -le 10 && "$b" -le 30 && "$c" -le 60 ]] || { CHECK_DETAIL="MaxStartups=$ms (expected <= 10:30:60)"; return 1; }
}
audit_5_1_19() {
    local v
    v="$(sshd -T 2>/dev/null | awk '$1=="maxsessions"{print $2}')"
    [[ -n "$v" && "$v" -ge 1 && "$v" -le 10 ]] || { CHECK_DETAIL="MaxSessions=$v (expected 1..10)"; return 1; }
}

audit_5_2_4() {
    require_readable /etc/sudoers || return $?
    grep -rPiq '^\h*Defaults\h+([^#\n\r]+,\h*)?use_pty\b' /etc/sudoers /etc/sudoers.d/ 2>/dev/null || { CHECK_DETAIL="Defaults use_pty not set in sudoers"; return 1; }
}
fix_5_2_4() {
    printf 'Defaults use_pty\n' >> /etc/sudoers.d/60-cis
    chmod 0440 /etc/sudoers.d/60-cis
}
audit_5_2_5() {
    require_readable /etc/sudoers || return $?
    grep -rPsiq '^\h*Defaults\h+([^#\n\r]+,\h*)?logfile\h*=\h*"?\S+"?' /etc/sudoers /etc/sudoers.d/ 2>/dev/null || { CHECK_DETAIL="Defaults logfile not set in sudoers"; return 1; }
}
fix_5_2_5() {
    local lf=""
    ask_input "Enter sudo log file path" "/var/log/sudo.log" lf
    printf 'Defaults logfile="%s"\n' "$lf" >> /etc/sudoers.d/60-cis
    chmod 0440 /etc/sudoers.d/60-cis
}
audit_5_2_6() {
    require_readable /etc/sudoers || return $?
    if grep -rPq '^[^#].*\bNOPASSWD\b' /etc/sudoers /etc/sudoers.d/ 2>/dev/null; then
        CHECK_DETAIL="NOPASSWD found in sudoers files."; return 1
    fi
    return 0
}
fix_5_2_6() {
    grep -rl '^[^#].*NOPASSWD' /etc/sudoers /etc/sudoers.d/ 2>/dev/null | xargs -r sed -ri 's/^([^#].*NOPASSWD.*)$/# \1/'
}
audit_5_2_7() {
    require_readable /etc/sudoers || return $?
    if grep -rPq '^[^#].*!authenticate\b' /etc/sudoers /etc/sudoers.d/ 2>/dev/null; then
        CHECK_DETAIL="!authenticate found in sudoers files."; return 1
    fi
    return 0
}
fix_5_2_7() {
    grep -rl '^[^#].*!authenticate' /etc/sudoers /etc/sudoers.d/ 2>/dev/null | xargs -r sed -ri 's/^([^#].*!authenticate.*)$/# \1/'
}
audit_5_2_10() {
    require_readable /etc/sudoers || return $?
    local v
    v="$(grep -rPho '^\h*Defaults\h+([^#\n\r]+,\h*)?timestamp_timeout\h*=\h*\K-?\d+' /etc/sudoers /etc/sudoers.d/ 2>/dev/null | tail -n1 || true)"
    [[ -n "$v" && "$v" -ge 0 && "$v" -le 15 ]] || { CHECK_DETAIL="sudo timestamp_timeout=$v (expected 0..15)"; return 1; }
}
fix_5_2_10() {
    local t=""
    ask_input "Enter sudo timestamp_timeout in minutes (0-15)" "15" t
    printf 'Defaults timestamp_timeout=%s\n' "$t" >> /etc/sudoers.d/60-cis
    chmod 0440 /etc/sudoers.d/60-cis
}
audit_5_2_12() {
    grep -Pq '^\h*auth\h+(required|requisite)\h+pam_wheel\.so\h+([^#\n\r]+\h+)?use_uid\b' /etc/pam.d/su 2>/dev/null || { CHECK_DETAIL="pam_wheel.so use_uid not enforced in /etc/pam.d/su"; return 1; }
}
fix_5_2_12() {
    if grep -Pq 'pam_wheel\.so' /etc/pam.d/su; then
        sed -ri 's/^#?\s*(auth\s+required\s+pam_wheel\.so.*use_uid.*)$/\1/' /etc/pam.d/su
    else
        printf 'auth required pam_wheel.so use_uid\n' >> /etc/pam.d/su
    fi
}

audit_authselect_custom_profile() {
    local prof
    prof="$(head -n1 /etc/authselect/authselect.conf 2>/dev/null || true)"
    [[ "$prof" == custom/* ]] || { CHECK_DETAIL="Active authselect profile is '$prof' (expected custom/*)"; return 1; }
}
fix_authselect_custom_profile() {
    local base
    base="$(head -n1 /etc/authselect/authselect.conf 2>/dev/null || echo sssd)"
    [[ "$base" == custom/* ]] || {
        authselect create-profile cis-custom -b "${base%% *}" --symlink-meta 2>/dev/null || true
        authselect select custom/cis-custom --force
    }
}
audit_5_3_2_mod() {
    local mod="$1"
    grep -Pq "\b${mod}\.so\b" /etc/pam.d/password-auth /etc/pam.d/system-auth 2>/dev/null || { CHECK_DETAIL="$mod.so not active in PAM"; return 1; }
}
fix_5_3_1_feat() {
    fix_authselect_custom_profile
    authselect enable-feature "$1"
    authselect apply-changes
}
audit_5_3_3_1_2() {
    local val
    val="$(grep -Phi '^\h*unlock_time\h*=' /etc/security/faillock.conf /etc/security/faillock.conf.d/*.conf 2>/dev/null | tail -n1 | awk -F= '{gsub(/[[:space:]]/,"",$2); print $2}')"
    [[ -n "$val" && ( "$val" -eq 0 || "$val" -ge 900 ) ]] 2>/dev/null || { CHECK_DETAIL="unlock_time=$val (expected 0 or >= 900)"; return 1; }
}
audit_flag_file() {
    local f="$1" dir="$2" flag="$3"
    grep -Pqi "^\h*${flag}\b" "$f" "$dir"/*.conf 2>/dev/null || { CHECK_DETAIL="'$flag' not set in $f or $dir/"; return 1; }
}
fix_flag_confd() {
    local dir="$1" file="$2" flag="$3"
    mkdir -p "$dir"
    grep -Pqi "^\h*${flag}\b" "${dir}/${file}" 2>/dev/null || printf '%s\n' "$flag" >> "${dir}/${file}"
}
fix_5_3_3_2_3() {
    local mc=""
    ask_input "Enter minimum password character classes (minclass, 1-4)" "4" mc
    fix_kv_confd /etc/security/pwquality.conf.d 60-cis.conf minclass "$mc"
}
audit_pam_opt() {
    local mod="$1" opt="$2" want="$3"
    if [[ "$want" -eq 1 ]]; then
        grep -Pq "^\h*(auth|account|password|session)\h+\S+\h+${mod}\.so\b" /etc/pam.d/system-auth /etc/pam.d/password-auth 2>/dev/null || return 0
        if grep -P "^\h*(auth|account|password|session)\h+\S+\h+${mod}\.so\b" /etc/pam.d/system-auth /etc/pam.d/password-auth 2>/dev/null | grep -Pvq "\b${opt}\b"; then
            CHECK_DETAIL="$mod.so missing '$opt' in PAM"; return 1
        fi
    else
        if grep -P "^\h*(auth|account|password|session)\h+\S+\h+${mod}\.so\b" /etc/pam.d/system-auth /etc/pam.d/password-auth 2>/dev/null | grep -Pq "\b${opt}\b"; then
            CHECK_DETAIL="$mod.so has disallowed '$opt' in PAM"; return 1
        fi
    fi
    return 0
}
fix_pam_opt() {
    local mod="$1" opt="$2" action="$3"
    fix_authselect_custom_profile
    local prof_dir="/etc/authselect/$(head -n1 /etc/authselect/authselect.conf)"
    local f
    for f in "${prof_dir}/system-auth" "${prof_dir}/password-auth"; do
        [[ -f "$f" ]] || continue
        if [[ "$action" == "remove" ]]; then
            sed -ri "/${mod}\.so/ s/\s*\b${opt}\b//g" "$f"
        else
            sed -ri "/${mod}\.so/ { /\b${opt}\b/! s/$/ ${opt}/ }" "$f"
        fi
    done
    authselect apply-changes
}

audit_5_4_1_1() {
    local v
    v="$(grep -Pi '^\h*PASS_MAX_DAYS\h+\d+\b' /etc/login.defs 2>/dev/null | awk '{print $2}')"
    [[ -n "$v" && "$v" -gt 0 && "$v" -le 365 ]] || { CHECK_DETAIL="PASS_MAX_DAYS=$v (expected 1..365)"; return 1; }
}
fix_5_4_1_1() {
    sed -ri 's/^\s*PASS_MAX_DAYS\s+.*/PASS_MAX_DAYS 365/' /etc/login.defs
    awk -F: '($3>=1000 && $1!="nobody"){print $1}' /etc/passwd | xargs -r -I{} chage --maxdays 365 {}
}
audit_5_4_1_2() {
    local v
    v="$(grep -Pi '^\h*PASS_MIN_DAYS\h+\d+\b' /etc/login.defs 2>/dev/null | awk '{print $2}')"
    [[ -n "$v" && "$v" -ge 1 ]] || { CHECK_DETAIL="PASS_MIN_DAYS=$v (expected >= 1)"; return 1; }
}
fix_5_4_1_2() {
    local d=""
    ask_input "Enter PASS_MIN_DAYS" "1" d
    sed -ri "s/^\s*PASS_MIN_DAYS\s+.*/PASS_MIN_DAYS $d/" /etc/login.defs
}
audit_5_4_1_3() {
    local v
    v="$(grep -Pi '^\h*PASS_WARN_AGE\h+\d+\b' /etc/login.defs 2>/dev/null | awk '{print $2}')"
    [[ -n "$v" && "$v" -ge 7 ]] || { CHECK_DETAIL="PASS_WARN_AGE=$v (expected >= 7)"; return 1; }
}
fix_5_4_1_3() {
    sed -ri 's/^\s*PASS_WARN_AGE\s+.*/PASS_WARN_AGE 7/' /etc/login.defs
}
audit_5_4_1_4() {
    grep -Piq '^\h*ENCRYPT_METHOD\h+(SHA512|YESCRYPT)\b' /etc/login.defs 2>/dev/null || { CHECK_DETAIL="ENCRYPT_METHOD not SHA512/YESCRYPT in /etc/login.defs"; return 1; }
}
fix_5_4_1_4() {
    local alg=""
    ask_input "Enter ENCRYPT_METHOD (YESCRYPT or SHA512)" "YESCRYPT" alg
    sed -ri "s/^\s*ENCRYPT_METHOD\s+.*/ENCRYPT_METHOD $alg/" /etc/login.defs
}
audit_5_4_1_5() {
    local v
    v="$(useradd -D 2>/dev/null | awk -F= '/^INACTIVE=/{print $2}')"
    [[ -n "$v" && "$v" -ge 0 && "$v" -le 45 ]] || { CHECK_DETAIL="Default INACTIVE=$v (expected 0..45)"; return 1; }
}
fix_5_4_1_5() {
    local d=""
    ask_input "Enter inactive password lock days (0-45)" "45" d
    useradd -D -f "$d"
}
audit_5_4_1_6() {
    require_readable /etc/shadow || return $?
    local u d now
    now="$(date +%s)"
    while IFS= read -r u; do
        d="$(chage --list "$u" 2>/dev/null | awk -F: '/^Last password change/{print $2}')"
        if [[ -n "$d" && "$d" != *"never"* ]]; then
            local ts
            ts="$(date -d "$d" +%s 2>/dev/null || echo 0)"
            if [[ "$ts" -gt "$now" ]]; then
                CHECK_DETAIL="User '$u' has future password change date: $d"; return 1
            fi
        fi
    done < <(awk -F: '($2~/^\$.+\$/){print $1}' /etc/shadow 2>/dev/null)
    return 0
}
audit_5_4_2_1() {
    local bad
    bad="$(awk -F: '($3 == 0 && $1 != "root"){print $1}' /etc/passwd)"
    [[ -z "$bad" ]] || { CHECK_DETAIL="Non-root UID 0 accounts: $bad"; return 1; }
}
audit_5_4_2_2() {
    local bad
    bad="$(awk -F: '($1 !~ /^(root|sync|shutdown|halt|operator)$/ && $4 == 0){print $1}' /etc/passwd)"
    [[ -z "$bad" ]] || { CHECK_DETAIL="Non-root GID 0 accounts: $bad"; return 1; }
}
audit_5_4_2_3() {
    local bad
    bad="$(awk -F: '($3 == 0 && $1 != "root"){print $1}' /etc/group)"
    [[ -z "$bad" ]] || { CHECK_DETAIL="Non-root GID 0 groups: $bad"; return 1; }
}
audit_5_4_2_4() {
    require_readable /etc/shadow || return $?
    passwd -S root 2>/dev/null | awk '$2 ~ /^(P|L)/ {exit 0} {exit 1}' || { CHECK_DETAIL="root account has no password or is unlocked without password"; return 1; }
}
fix_5_4_2_4() {
    local act=""
    ask_input "Lock root account (L) or set root password (P)?" "P" act
    if [[ "${act^^}" == "L" ]]; then
        usermod -L root
    else
        passwd root
    fi
}
audit_5_4_2_5() {
    local root_path="" p mode owner pmask="0022"
    local -a entries=() reasons=()
    # Use root's login environment, not the PATH inherited by this script.
    if [[ "$EUID" -eq 0 ]] && command -v sudo >/dev/null 2>&1; then
        root_path="$(sudo -n -Hiu root env 2>/dev/null | awk -F= '/^PATH=/{sub(/^PATH=/,"");print;exit}')"
    fi
    if [[ -z "$root_path" ]]; then
        # Fall back to the standard secure PATH when sudo is unavailable.
        root_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    fi
    if [[ -z "$root_path" ]]; then
        CHECK_DETAIL="Unable to determine root's PATH."
        return 2
    fi

    grep -q '::' <<< "$root_path" && reasons+=("root's PATH contains an empty directory (::)")
    [[ "$root_path" == *: ]] && reasons+=("root's PATH contains a trailing (:)")
    grep -Pq '(^|:)\.(:|$)' <<< "$root_path" && reasons+=("root's PATH contains the current working directory (.)")

    IFS=':' read -r -a entries <<< "$root_path"
    for p in "${entries[@]}"; do
        [[ -z "$p" ]] && continue
        if [[ ! -d "$p" ]]; then
            reasons+=("\"$p\" is not a directory")
            continue
        fi
        read -r mode owner <<< "$(stat -Lc '%#a %U' "$p" 2>/dev/null || true)"
        if [[ -z "$owner" ]]; then
            reasons+=("Unable to stat \"$p\"")
            continue
        fi
        [[ "$owner" == "root" ]] || reasons+=("Directory \"$p\" is owned by \"$owner\" (should be root)")
        if [[ -n "$mode" ]] && (( (8#$mode & 8#$pmask) != 0 )); then
            reasons+=("Directory \"$p\" is mode \"$mode\" (should be 0755 or more restrictive)")
        fi
    done

    if [[ ${#reasons[@]} -gt 0 ]]; then
        local IFS='; '
        CHECK_DETAIL="${reasons[*]}"
        return 1
    fi
    return 0
}
audit_5_4_2_6() {
    require_readable /root/.bashrc || return $?
    grep -Psiq '^\h*umask\h+0?[027][27]7\b' /root/.bash_profile /root/.bashrc 2>/dev/null || { CHECK_DETAIL="Root umask 027/077 not set in /root/.bash_profile or /root/.bashrc"; return 1; }
}
fix_5_4_2_6() { printf '\numask 027\n' >> /root/.bashrc; }

audit_5_4_2_7() {
    local uid_min bad
    uid_min="$(awk '/^\s*UID_MIN/{print $2}' /etc/login.defs)"
    bad="$(awk -F: -v umin="$uid_min" '($1 !~ /^(root|sync|shutdown|halt|nfsnobody)$/ && $3 < umin && $7 !~ /(nologin|false)$/){print $1}' /etc/passwd)"
    [[ -z "$bad" ]] || { CHECK_DETAIL="System accounts with valid shell: $bad"; return 1; }
}
fix_5_4_2_7() {
    local uid_min u nolog
    uid_min="$(awk '/^\s*UID_MIN/{print $2}' /etc/login.defs)"
    nolog="$(command -v nologin || echo /sbin/nologin)"
    for u in $(awk -F: -v umin="$uid_min" '($1 !~ /^(root|sync|shutdown|halt|nfsnobody)$/ && $3 < umin && $7 !~ /(nologin|false)$/){print $1}' /etc/passwd); do
        usermod -s "$nolog" "$u"
    done
}
audit_5_4_2_8() {
    require_readable /etc/shadow || return $?
    local bad="" u
    while IFS= read -r u; do
        if passwd -S "$u" 2>/dev/null | awk '$2 !~ /^L/' | grep -q .; then
            bad+="$u "
        fi
    done < <(awk -F: '($1!="root" && $7 ~ /(nologin|false)$/){print $1}' /etc/passwd)
    [[ -z "$bad" ]] || { CHECK_DETAIL="Unlocked non-login accounts: $bad"; return 1; }
}
fix_5_4_2_8() {
    local u
    while IFS= read -r u; do
        usermod -L "$u" 2>/dev/null || true
    done < <(awk -F: '($1!="root" && $7 ~ /(nologin|false)$/){print $1}' /etc/passwd)
}
audit_5_4_3_1() {
    if grep -Pqs '^\h*([^#\n\r]+)?/nologin\b' /etc/shells 2>/dev/null; then
        CHECK_DETAIL="nologin is listed in /etc/shells"; return 1
    fi
    return 0
}
fix_5_4_3_1() { sed -ri '/\/nologin\b/d' /etc/shells; }
audit_5_4_3_2() {
    grep -Prqs '^\h*(typeset\s+-xr\s+|readonly\s+|export\s+)?TMOUT=(900|[1-8][0-9]{1,2}|[1-9][0-9]?)\b' /etc/profile /etc/profile.d/*.sh /etc/bashrc 2>/dev/null || { CHECK_DETAIL="TMOUT <= 900 not configured in profile/bashrc"; return 1; }
}
fix_5_4_3_2() {
    printf '# CIS TMOUT\ntypeset -xr TMOUT=900\n' > /etc/profile.d/50-tmout.sh
    chmod 0644 /etc/profile.d/50-tmout.sh
}
audit_5_4_3_4() {
    grep -Prqs '^\h*umask\h+0?[027][27]7\b' /etc/profile /etc/profile.d/*.sh /etc/bashrc 2>/dev/null || { CHECK_DETAIL="Default umask 027/077 not configured"; return 1; }
}
fix_5_4_3_4() {
    printf '# CIS umask\numask 027\n' > /etc/profile.d/50-cis-umask.sh
    chmod 0644 /etc/profile.d/50-cis-umask.sh
}

#===============================================================================
# SECTION 6: Logging and Auditing
#===============================================================================
run_section_6() {
    echo -e "\n${C_BOLD}=== Section 6: Logging and Auditing ===${C_RESET}"

    run_check "6.1.1.1" "L1S,L1W" "AUTO" "Ensure journald service is active" "audit_svc_active systemd-journald.service" "fix_svc_enable systemd-journald.service" "enabling and starting systemd-journald.service"
    run_check "6.1.1.2" "L1S,L1W" "AUTO" "Ensure systemd-journal-remote is not in use" "audit_svc_disabled systemd-journal-remote systemd-journal-remote.socket systemd-journal-remote.service" "fix_6_1_1_2" "stopping and masking systemd-journal-remote"
    run_check "6.1.1.3" "L1S,L1W" "AUTO" "Ensure journald is configured to send logs to rsyslog" "audit_journald ForwardToSyslog yes" "fix_journald ForwardToSyslog yes" "setting ForwardToSyslog=yes in journald.conf.d"
    run_check "6.1.1.4" "L1S,L1W" "MANUAL" "Ensure journald log file rotation is configured" "audit_6_1_1_4" "fix_6_1_1_4" "setting journald rotation limits in journald.conf.d" 1
    run_check "6.1.1.5" "L1S,L1W" "MANUAL" "Ensure journald log file access is configured" "manual_only" "manual_only" "Review journald tmpfiles.d permissions (/usr/lib/tmpfiles.d/systemd.conf)"
    run_check "6.1.2.1" "L1S,L1W" "AUTO" "Ensure rsyslog is installed" "audit_pkg_installed rsyslog" "fix_pkg_installed rsyslog" "installing rsyslog"
    run_check "6.1.2.2" "L1S,L1W" "AUTO" "Ensure rsyslog service is enabled and active" "audit_svc_enabled_active rsyslog.service" "fix_svc_enable rsyslog.service" "enabling rsyslog.service"
    run_check "6.1.2.3" "L1S,L1W" "AUTO" "Ensure rsyslog log file creation mode is configured" "audit_6_1_2_3" "fix_6_1_2_3" "setting \$FileCreateMode 0640 in /etc/rsyslog.d/60-cis.conf"
    run_check "6.1.2.4" "L1S,L1W" "AUTO" "Ensure access to rsyslog configuration files is configured" "secure_paths rsyslog 137" "secure_paths rsyslog 137 fix" "setting root ownership and clearing mode bits 137 on rsyslog"
    run_check "6.1.2.5" "L1S,L1W" "AUTO" "Ensure access to the /etc/rsyslog.d directory is configured" "secure_paths /etc/rsyslog.d 022" "secure_paths /etc/rsyslog.d 022 fix" "setting root ownership and clearing mode bits 022 on /etc/rsyslog.d"
    run_check "6.1.2.6" "L1S,L1W" "AUTO" "Ensure access to the rsyslog work directory is configured" "secure_paths workdir 077" "manual_only" "Review the effective rsyslog work directory and restrict it to root:root 0700 or stricter"
    run_check "6.1.2.7" "L1S,L1W" "AUTO" "Ensure rsyslog is not configured as a log server" "audit_rsyslog receiver" "manual_only" "Review all rsyslog network inputs before disabling remote reception"
    run_check "6.1.2.8" "L1S,L1W" "MANUAL" "Ensure rsyslog logging rules are configured" "manual_only" "manual_only" "Review /etc/rsyslog.conf and /etc/rsyslog.d/*.conf against site logging policy"
    run_check "6.1.2.9" "L1S,L1W" "MANUAL" "Ensure rsyslog is configured to send logs to a remote log host" "manual_only" "manual_only" "Verify forwarding to an approved remote log host over TLS"
    run_check "6.1.2.10" "L2S,L2W" "AUTO" "Ensure a rsyslog TLS network stream driver is installed" "audit_tls_package" "fix_pkg_installed rsyslog-gnutls" "installing the rsyslog GnuTLS driver"
    run_check "6.1.2.11" "L2S,L2W" "AUTO" "Ensure rsyslog network forwarding uses TLS" "audit_rsyslog tls" "manual_only" "Configure each omfwd action for authenticated TLS on port 6514"
    run_check "6.1.2.12" "L2S,L2W" "MANUAL" "Ensure rsyslog TLS CA certificate is configured" "manual_only" "manual_only" "Validate the CA chain and rsyslog DefaultNetstreamDriverCAFile or StreamDriver.CAFile"
    run_check "6.1.2.13" "L2S,L2W" "MANUAL" "Ensure rsyslog TLS client certificate is configured" "manual_only" "manual_only" "Check client certificate, matching private key and file access for mutual TLS"
    run_check "6.1.2.14" "L1S,L1W" "MANUAL" "Ensure logrotate is configured" "manual_only" "manual_only" "Review rotation frequency, retention, compression and creation modes in logrotate.conf and logrotate.d"
    run_check "6.1.3.1" "L1S,L1W" "AUTO" "Ensure access to all logfiles has been configured" "audit_6_1_3_1" "fix_6_1_3_1" "correcting log modes and their creation settings in tmpfiles, logrotate, and rsyslog"
    run_check "6.2.1.1" "L2S,L2W" "AUTO" "Ensure auditd packages are installed" "audit_6_2_1_1" "fix_6_2_1_1" "installing audit and audit-libs"
    run_check "6.2.1.2" "L2S,L2W" "AUTO" "Ensure auditing for processes that start prior to auditd is enabled" "audit_6_2_1_2" "fix_6_2_1_2" "adding audit=1 to GRUB kernel parameters"
    run_check "6.2.1.3" "L2S,L2W" "AUTO" "Ensure audit_backlog_limit is configured" "audit_6_2_1_3" "fix_6_2_1_3" "adding audit_backlog_limit to GRUB kernel parameters" 1
    run_check "6.2.1.4" "L2S,L2W" "AUTO" "Ensure auditd service is enabled and active" "audit_svc_enabled_active auditd.service" "fix_svc_enable auditd.service" "enabling and starting auditd.service"
    run_check "6.2.2.1" "L2S,L2W" "AUTO" "Ensure audit log storage size is configured" "audit_auditd_conf max_log_file '[1-9][0-9]*'" "fix_6_2_2_1" "setting max_log_file in /etc/audit/auditd.conf" 1
    run_check "6.2.2.2" "L2S,L2W" "AUTO" "Ensure audit logs are not automatically deleted" "audit_auditd_conf max_log_file_action 'keep_logs'" "fix_auditd_conf max_log_file_action keep_logs" "setting max_log_file_action = keep_logs"
    run_check "6.2.2.3" "L2S,L2W" "AUTO" "Ensure system is disabled when audit logs are full" "audit_6_2_2_3" "fix_6_2_2_3" "setting disk_full_action and disk_error_action in auditd.conf" 1
    run_check "6.2.2.4" "L2S,L2W" "AUTO" "Ensure system warns when audit logs are low on space" "audit_6_2_2_4" "fix_auditd_conf space_left_action email" "setting space_left_action = email and admin_space_left_action = halt"
    run_check "6.2.3.1" "L2S,L2W" "AUTO" "Ensure modification of the /etc/sudoers file is collected" "audit_auditd_rule 'path=/etc/sudoers.*key=scope'" "fix_auditd_rule /etc/audit/rules.d/50-scope.rules '-a always,exit -F arch=b64 -S all -F path=/etc/sudoers -F perm=wa -F key=scope' '-a always,exit -F arch=b64 -S all -F dir=/etc/sudoers.d -F perm=wa -F key=scope'" "adding sudoers scope audit rules"
    run_check "6.2.3.2" "L2S,L2W" "AUTO" "Ensure actions as another user are always logged" "audit_auditd_rule '\b(euid!=uid|uid!=euid)\b.*execve.*user_emulation|execve.*\b(euid!=uid|uid!=euid)\b.*user_emulation'" "fix_auditd_rule /etc/audit/rules.d/50-user_emulation.rules '-a always,exit -F arch=b64 -C euid!=uid -F auid!=unset -S execve -k user_emulation'" "adding user_emulation audit rule"
    run_check "6.2.3.3" "L2S,L2W" "AUTO" "Ensure events that modify the sudo log file are collected" "audit_auditd_rule 'key=sudo_log_file'" "fix_6_2_3_3" "adding sudo log file audit rule"
    run_check "6.2.3.4" "L2S,L2W" "AUTO" "Ensure events that modify date and time information are collected" "audit_auditd_rule 'time-change'" "fix_auditd_rule /etc/audit/rules.d/50-time-change.rules '-a always,exit -F arch=b64 -S adjtimex,settimeofday -k time-change' '-a always,exit -F arch=b64 -S clock_settime -F a0=0x0 -k time-change' '-a always,exit -F arch=b64 -S all -F path=/etc/localtime -F perm=wa -F key=time-change'" "adding time-change audit rules"
    run_check "6.2.3.5" "L2S,L2W" "AUTO" "Ensure events that modify sethostname and setdomainname are collected" "audit_auditd_rule 'sethostname,setdomainname.*system-locale'" "fix_auditd_rule /etc/audit/rules.d/50-system_locale.rules '-a always,exit -F arch=b64 -S sethostname,setdomainname -k system-locale'" "adding sethostname/setdomainname audit rule"
    run_check "6.2.3.6" "L2S,L2W" "AUTO" "Ensure events that modify /etc/issue and /etc/issue.net are collected" "audit_auditd_rule 'path=/etc/issue.*system-locale'" "fix_auditd_rule /etc/audit/rules.d/50-etc_issue_system_locale.rules '-a always,exit -F arch=b64 -S all -F path=/etc/issue -F perm=wa -F key=system-locale' '-a always,exit -F arch=b64 -S all -F path=/etc/issue.net -F perm=wa -F key=system-locale'" "adding /etc/issue* audit rules"
    run_check "6.2.3.7" "L2S,L2W" "AUTO" "Ensure events that modify /etc/hosts and /etc/hostname are collected" "audit_auditd_rule 'path=/etc/hosts.*system-locale'" "fix_auditd_rule /etc/audit/rules.d/50-etc_host_system_locale.rules '-a always,exit -F arch=b64 -S all -F path=/etc/hosts -F perm=wa -F key=system-locale' '-a always,exit -F arch=b64 -S all -F path=/etc/hostname -F perm=wa -F key=system-locale'" "adding /etc/host* audit rules"
    run_check "6.2.3.8" "L2S,L2W" "AUTO" "Ensure events that modify /etc/sysconfig/network and /etc/NetworkManager/system-connections/ are collected" "audit_6_2_3_8" "fix_auditd_rule /etc/audit/rules.d/50-network_system_locale.rules '-a always,exit -F arch=b64 -S all -F path=/etc/sysconfig/network -F perm=wa -F key=system-locale' '-a always,exit -F arch=b64 -S all -F dir=/etc/NetworkManager/system-connections -F perm=wa -F key=system-locale'" "adding both network configuration audit rules"
    run_check "6.2.3.9" "L2S,L2W" "AUTO" "Ensure events that modify /etc/NetworkManager directory are collected" "audit_auditd_rule 'dir=/etc/NetworkManager/.*system-locale'" "fix_auditd_rule /etc/audit/rules.d/50-nm_system_locale.rules '-a always,exit -F arch=b64 -S all -F dir=/etc/NetworkManager/ -F perm=wa -F key=system-locale'" "adding NetworkManager dir audit rule"
    run_check "6.2.3.10" "L2S,L2W" "AUTO" "Ensure use of privileged commands are collected" "audit_auditd_rule 'key=privileged|-k privileged'" "fix_6_2_3_10" "generating privileged command rules in /etc/audit/rules.d/50-privileged.rules"
    run_check "6.2.3.11" "L2S,L2W" "AUTO" "Ensure unsuccessful file access attempts are collected" "audit_auditd_rule 'exit=-EACCES.*key=access'" "fix_auditd_rule /etc/audit/rules.d/50-access.rules '-a always,exit -F arch=b64 -S creat,open,openat,truncate,ftruncate -F exit=-EACCES -F auid>=1000 -F auid!=unset -F key=access' '-a always,exit -F arch=b64 -S creat,open,openat,truncate,ftruncate -F exit=-EPERM -F auid>=1000 -F auid!=unset -F key=access'" "adding unsuccessful file access audit rules"
    run_check "6.2.3.12" "L2S,L2W" "AUTO" "Ensure events that modify /etc/group information are collected" "audit_auditd_rule 'path=/etc/group.*identity'" "fix_auditd_rule /etc/audit/rules.d/50-identity.rules '-a always,exit -F arch=b64 -S all -F path=/etc/group -F perm=wa -F key=identity'" "adding /etc/group audit rule"
    run_check "6.2.3.13" "L2S,L2W" "AUTO" "Ensure events that modify /etc/passwd information are collected" "audit_auditd_rule 'path=/etc/passwd.*identity'" "fix_auditd_rule /etc/audit/rules.d/50-identity.rules '-a always,exit -F arch=b64 -S all -F path=/etc/passwd -F perm=wa -F key=identity'" "adding /etc/passwd audit rule"
    run_check "6.2.3.14" "L2S,L2W" "AUTO" "Ensure events that modify /etc/shadow and /etc/gshadow are collected" "audit_auditd_rule 'path=/etc/shadow.*identity'" "fix_auditd_rule /etc/audit/rules.d/50-identity.rules '-a always,exit -F arch=b64 -S all -F path=/etc/gshadow -F perm=wa -F key=identity' '-a always,exit -F arch=b64 -S all -F path=/etc/shadow -F perm=wa -F key=identity'" "adding /etc/shadow and /etc/gshadow audit rules"
    run_check "6.2.3.15" "L2S,L2W" "AUTO" "Ensure events that modify /etc/security/opasswd are collected" "audit_auditd_rule 'path=/etc/security/opasswd.*identity'" "fix_auditd_rule /etc/audit/rules.d/50-identity.rules '-a always,exit -F arch=b64 -S all -F path=/etc/security/opasswd -F perm=wa -F key=identity'" "adding /etc/security/opasswd audit rule"
    run_check "6.2.3.16" "L2S,L2W" "AUTO" "Ensure events that modify /etc/nsswitch.conf file are collected" "audit_auditd_rule 'path=/etc/nsswitch\.conf.*identity'" "fix_auditd_rule /etc/audit/rules.d/50-identity.rules '-a always,exit -F arch=b64 -S all -F path=/etc/nsswitch.conf -F perm=wa -F key=identity'" "adding /etc/nsswitch.conf audit rule"
    run_check "6.2.3.17" "L2S,L2W" "AUTO" "Ensure events that modify /etc/pam.conf and /etc/pam.d/ information are collected" "audit_auditd_rule 'dir=/etc/pam\.d.*identity'" "fix_auditd_rule /etc/audit/rules.d/50-identity.rules '-a always,exit -F arch=b64 -S all -F path=/etc/pam.conf -F perm=wa -F key=identity' '-a always,exit -F arch=b64 -S all -F dir=/etc/pam.d -F perm=wa -F key=identity'" "adding PAM audit rules"
    run_check "6.2.3.18" "L2S,L2W" "AUTO" "Ensure discretionary access control permission modification events chmod,fchmod,fchmodat are collected" "audit_user_syscalls perm_mod chmod,fchmod,fchmodat" "fix_user_syscalls 50-perm_mod.rules perm_mod chmod,fchmod,fchmodat" "adding perm_mod audit coverage for chmod,fchmod,fchmodat"
    run_check "6.2.3.19" "L2S,L2W" "AUTO" "Ensure discretionary access control permission modification events chown,fchown,lchown,fchownat are collected" "audit_user_syscalls perm_mod chown,fchown,lchown,fchownat" "fix_user_syscalls 50-perm_mod.rules perm_mod chown,fchown,lchown,fchownat" "adding perm_mod audit coverage for chown,fchown,lchown,fchownat"
    run_check "6.2.3.20" "L2S,L2W" "AUTO" "Ensure discretionary access control permission modification events setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr collected" "audit_user_syscalls perm_mod setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr" "fix_user_syscalls 50-perm_mod.rules perm_mod setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr" "adding perm_mod audit coverage for setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr"
    run_check "6.2.3.21" "L2S,L2W" "AUTO" "Ensure successful file system mounts are collected" "audit_auditd_rule '-S mount.*mounts'" "fix_auditd_rule /etc/audit/rules.d/50-mounts.rules '-a always,exit -F arch=b64 -S mount -F auid>=1000 -F auid!=unset -k mounts'" "adding mount audit rule"
    run_check "6.2.3.22" "L2S,L2W" "AUTO" "Ensure session initiation information is collected" "audit_auditd_rule 'path=/var/run/utmp.*session'" "fix_auditd_rule /etc/audit/rules.d/50-session.rules '-a always,exit -F arch=b64 -S all -F path=/var/run/utmp -F perm=wa -F key=session' '-a always,exit -F arch=b64 -S all -F path=/var/log/wtmp -F perm=wa -F key=session' '-a always,exit -F arch=b64 -S all -F path=/var/log/btmp -F perm=wa -F key=session'" "adding session utmp/wtmp/btmp audit rules"
    run_check "6.2.3.23" "L2S,L2W" "AUTO" "Ensure login and logout events are collected" "audit_auditd_rule 'path=/var/log/lastlog.*logins'" "fix_auditd_rule /etc/audit/rules.d/50-logins.rules '-a always,exit -F arch=b64 -S all -F path=/var/log/lastlog -F perm=wa -F key=logins' '-a always,exit -F arch=b64 -S all -F path=/var/run/faillock -F perm=wa -F key=logins'" "adding login/logout audit rules"
    run_check "6.2.3.24" "L2S,L2W" "AUTO" "Ensure unlink file deletion events by users are collected" "audit_auditd_rule 'unlink,unlinkat.*delete'" "fix_auditd_rule /etc/audit/rules.d/50-delete.rules '-a always,exit -F arch=b64 -S unlink,unlinkat -F auid>=1000 -F auid!=unset -F key=delete'" "adding unlink file deletion audit rule"
    run_check "6.2.3.25" "L2S,L2W" "AUTO" "Ensure rename file deletion events by users are collected" "audit_auditd_rule 'rename,renameat,renameat2.*delete'" "fix_auditd_rule /etc/audit/rules.d/50-delete.rules '-a always,exit -F arch=b64 -S rename,renameat,renameat2 -F auid>=1000 -F auid!=unset -F key=delete'" "adding rename file deletion audit rule"
    run_check "6.2.3.26" "L2S,L2W" "AUTO" "Ensure events that modify the system's Mandatory Access Controls are collected" "audit_auditd_rule 'path=/etc/selinux.*MAC-policy'" "fix_auditd_rule /etc/audit/rules.d/50-MAC-policy.rules '-a always,exit -F arch=b64 -S all -F path=/etc/selinux -F perm=wa -F key=MAC-policy' '-a always,exit -F arch=b64 -S all -F path=/usr/share/selinux -F perm=wa -F key=MAC-policy'" "adding SELinux MAC-policy audit rules"
    run_check "6.2.3.27" "L2S,L2W" "AUTO" "Ensure successful and unsuccessful attempts to use the chcon command are collected" "audit_auditd_rule 'path=/usr/bin/chcon.*perm_chng'" "fix_auditd_rule /etc/audit/rules.d/50-perm_chng.rules '-a always,exit -F arch=b64 -S all -F path=/usr/bin/chcon -F perm=x -F auid>=1000 -F auid!=unset -k perm_chng'" "adding chcon audit rule"
    run_check "6.2.3.28" "L2S,L2W" "AUTO" "Ensure successful and unsuccessful attempts to use the setfacl command are collected" "audit_auditd_rule 'path=/usr/bin/setfacl.*perm_chng'" "fix_auditd_rule /etc/audit/rules.d/50-perm_chng.rules '-a always,exit -F arch=b64 -S all -F path=/usr/bin/setfacl -F perm=x -F auid>=1000 -F auid!=unset -k perm_chng'" "adding setfacl audit rule"
    run_check "6.2.3.29" "L2S,L2W" "AUTO" "Ensure successful and unsuccessful attempts to use the chacl command are collected" "audit_auditd_rule 'path=/usr/bin/chacl.*perm_chng'" "fix_auditd_rule /etc/audit/rules.d/50-perm_chng.rules '-a always,exit -F arch=b64 -S all -F path=/usr/bin/chacl -F perm=x -F auid>=1000 -F auid!=unset -k perm_chng'" "adding chacl audit rule"
    run_check "6.2.3.30" "L2S,L2W" "AUTO" "Ensure successful and unsuccessful attempts to use the usermod command are collected" "audit_auditd_rule 'path=/usr/sbin/usermod.*usermod'" "fix_auditd_rule /etc/audit/rules.d/50-usermod.rules '-a always,exit -F arch=b64 -S all -F path=/usr/sbin/usermod -F perm=x -F auid>=1000 -F auid!=unset -k usermod'" "adding usermod audit rule"
    run_check "6.2.3.31" "L2S,L2W" "AUTO" "Ensure kernel module loading unloading and modification is collected" "audit_auditd_rule 'path=/usr/bin/kmod.*kernel_modules'" "fix_auditd_rule /etc/audit/rules.d/50-kernel_modules.rules '-a always,exit -F arch=b64 -S all -F path=/usr/bin/kmod -F perm=x -F auid>=1000 -F auid!=unset -k kernel_modules'" "adding kmod audit rule"
    run_check "6.2.3.32" "L2S,L2W" "AUTO" "Ensure kernel \"init_module\" and \"finit_module\" loading unloading and modification is collected" "audit_user_syscalls kernel_modules init_module,finit_module" "fix_user_syscalls 50-kernel_modules.rules kernel_modules init_module,finit_module" "adding kernel_modules audit coverage for init_module,finit_module"
    run_check "6.2.3.33" "L2S,L2W" "AUTO" "Ensure kernel \"delete_module\" loading unloading and modification is collected" "audit_user_syscalls kernel_modules delete_module" "fix_user_syscalls 50-kernel_modules.rules kernel_modules delete_module" "adding kernel_modules audit coverage for delete_module"
    run_check "6.2.3.34" "L2S,L2W" "AUTO" "Ensure the audit configuration is loaded regardless of errors" "audit_auditd_flag '^\h*-c\b'" "fix_auditd_rule /etc/audit/rules.d/01-initialize.rules '-c'" "adding -c to /etc/audit/rules.d/01-initialize.rules"
    run_check "6.2.3.35" "L2S,L2W" "AUTO" "Ensure the audit configuration is immutable" "audit_auditd_flag '^\h*-e\h+2\b'" "fix_auditd_rule /etc/audit/rules.d/99-finalize.rules '-e 2'" "adding -e 2 to /etc/audit/rules.d/99-finalize.rules"
    run_check "6.2.3.36" "L2S,L2W" "AUTO" "Ensure the running and on disk configuration is the same" "audit_6_2_3_36" "fix_6_2_3_36" "running augenrules --load"
    run_check "6.2.4.1" "L2S,L2W" "AUTO" "Ensure the audit log file directory mode is configured" "audit_6_3_4_dir" "fix_6_3_4_dir" "setting mode <= 0750 on audit log directory"
    run_check "6.2.4.2" "L2S,L2W" "AUTO" "Ensure audit log files mode is configured" "audit_6_3_4_logs mode" "fix_6_3_4_logs mode" "setting mode <= 0600 on audit log files"
    run_check "6.2.4.3" "L2S,L2W" "AUTO" "Ensure audit log files owner is configured" "audit_6_3_4_logs owner" "fix_6_3_4_logs owner" "setting owner root on audit log files"
    run_check "6.2.4.4" "L2S,L2W" "AUTO" "Ensure audit log files group owner is configured" "audit_6_3_4_logs group" "fix_6_3_4_logs group" "setting group root on audit log files"
    run_check "6.2.4.5" "L2S,L2W" "AUTO" "Ensure audit configuration files mode is configured" "audit_6_3_4_conf mode" "fix_6_3_4_conf mode" "setting mode <= 0640 on /etc/audit/*.conf and *.rules"
    run_check "6.2.4.6" "L2S,L2W" "AUTO" "Ensure audit configuration files owner is configured" "audit_6_3_4_conf owner" "fix_6_3_4_conf owner" "setting owner root on /etc/audit/*.conf and *.rules"
    run_check "6.2.4.7" "L2S,L2W" "AUTO" "Ensure audit configuration files group owner is configured" "audit_6_3_4_conf group" "fix_6_3_4_conf group" "setting group root on /etc/audit/*.conf and *.rules"
    run_check "6.2.4.8" "L2S,L2W" "AUTO" "Ensure audit tools mode is configured" "audit_6_3_4_tools mode" "fix_6_3_4_tools mode" "setting mode 0755 on audit tools"
    run_check "6.2.4.9" "L2S,L2W" "AUTO" "Ensure audit tools owner is configured" "audit_6_3_4_tools owner" "fix_6_3_4_tools owner" "setting owner root on audit tools"
    run_check "6.2.4.10" "L2S,L2W" "AUTO" "Ensure audit tools group owner is configured" "audit_6_3_4_tools group" "fix_6_3_4_tools group" "setting group root on audit tools"
    run_check "6.3.1" "L1S,L1W" "AUTO" "Ensure AIDE is installed" "audit_pkg_installed aide" "fix_6_3_1" "installing aide and initializing AIDE database"
    run_check "6.3.2" "L1S,L1W" "AUTO" "Ensure filesystem integrity is regularly checked" "audit_6_3_2" "fix_6_3_2" "creating daily aidecheck.timer / cron job"
    run_check "6.3.3" "L1S,L1W" "AUTO" "Ensure cryptographic mechanisms are used to protect the integrity of audit tools" "audit_6_3_3" "fix_6_3_3" "adding audit tools to /etc/aide.conf"
    run_check "6.3.4" "L1S,L1W" "AUTO" "Ensure report_url is configured" "audit_report" "manual_only" "Configure report_url=syslog:LOG_LOCAL0 in the effective AIDE configuration"
}

# --- Section 6 Implementations ------------------------------------------------
fix_6_3_1() {
    dnf -y install aide
    echo "  Initializing AIDE database (this may take a few minutes)..."
    aide --init && mv -f /var/lib/aide/aide.db.new.gz /var/lib/aide/aide.db.gz
}
audit_6_3_2() {
    if systemctl is-enabled aidecheck.timer 2>/dev/null | grep -q '^enabled' || \
       grep -Prqs 'aide.*--(check|update)' /etc/cron* /var/spool/cron/ 2>/dev/null; then
        return 0
    fi
    CHECK_DETAIL="No scheduled AIDE check timer or cron job found."
    return 1
}
fix_6_3_2() {
    cat > /etc/systemd/system/aidecheck.service <<'EOF'
[Unit]
Description=Aide Check
[Service]
Type=simple
ExecStart=/usr/sbin/aide --check
EOF
    cat > /etc/systemd/system/aidecheck.timer <<'EOF'
[Unit]
Description=Aide check every day at 5AM
[Timer]
OnCalendar=*-*-* 05:00:00
Unit=aidecheck.service
[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl --now enable aidecheck.timer
}
audit_6_3_3() {
    [[ -f /etc/aide.conf ]] || { CHECK_DETAIL="/etc/aide.conf missing"; return 1; }
    local t
    for t in auditctl auditd ausearch aureport autrace augenrules; do
        if ! grep -Pqs "/s?bin/${t}\b" /etc/aide.conf; then
            CHECK_DETAIL="Audit tool $t not monitored in /etc/aide.conf"; return 1
        fi
    done
    return 0
}
fix_6_3_3() {
    cat >> /etc/aide.conf <<'EOF'
# CIS Audit Tools Integrity
/sbin/auditctl p+i+n+u+g+s+b+acl+xattrs+sha512
/sbin/auditd p+i+n+u+g+s+b+acl+xattrs+sha512
/sbin/ausearch p+i+n+u+g+s+b+acl+xattrs+sha512
/sbin/aureport p+i+n+u+g+s+b+acl+xattrs+sha512
/sbin/autrace p+i+n+u+g+s+b+acl+xattrs+sha512
/sbin/augenrules p+i+n+u+g+s+b+acl+xattrs+sha512
EOF
}

audit_svc_active() {
    systemctl is-active "$1" 2>/dev/null | grep -q '^active' || { CHECK_DETAIL="$1 is not active"; return 1; }
}
audit_svc_enabled_active() {
    systemctl is-enabled "$1" 2>/dev/null | grep -q '^enabled' && systemctl is-active "$1" 2>/dev/null | grep -q '^active' || { CHECK_DETAIL="$1 is not enabled and active"; return 1; }
}
fix_svc_enable() {
    systemctl unmask "$1" 2>/dev/null || true
    systemctl --now enable "$1"
}

audit_6_1_1_4() {
    require_cmd systemd-analyze || return $?
    local values rotation
    if ! values="$(systemd_config_values journald.conf Journal)"; then
        CHECK_DETAIL="Unable to read the effective journald rotation settings."
        return 1
    fi
    rotation="$(grep -E '^(SystemMaxUse|SystemKeepFree|RuntimeMaxUse|RuntimeKeepFree|MaxFileSec)=.+' <<< "$values")"
    CHECK_DETAIL="Compare the effective journald rotation limits with site policy:"$'\n'"${rotation:-No explicit rotation limits found.}"
    [[ "$(printf '%s\n' "$rotation" | grep -c .)" -eq 5 ]]
}
fix_6_1_1_4() {
    local system_max_use system_keep_free runtime_max_use runtime_keep_free max_file_sec
    ask_input "Enter journald SystemMaxUse" "1G" system_max_use
    ask_input "Enter journald SystemKeepFree" "500M" system_keep_free
    ask_input "Enter journald RuntimeMaxUse" "200M" runtime_max_use
    ask_input "Enter journald RuntimeKeepFree" "50M" runtime_keep_free
    ask_input "Enter journald MaxFileSec" "1month" max_file_sec
    mkdir -p /etc/systemd/journald.conf.d &&
        printf '[Journal]\nSystemMaxUse=%s\nSystemKeepFree=%s\nRuntimeMaxUse=%s\nRuntimeKeepFree=%s\nMaxFileSec=%s\n' \
            "$system_max_use" "$system_keep_free" "$runtime_max_use" "$runtime_keep_free" "$max_file_sec" \
            > /etc/systemd/journald.conf.d/61-cis-rotation.conf &&
        systemctl restart systemd-journald.service
}

# journald stays active as a system service when rsyslog handles log management.
fix_6_1_1_2() {
    systemctl stop systemd-journal-remote.socket systemd-journal-remote.service 2>/dev/null || true
    systemctl mask systemd-journal-remote.socket systemd-journal-remote.service 2>/dev/null || true
}
audit_journald() {
    local key="$1" value="$2" default=""
    case "$key" in
        Compress) default=yes ;;
        ForwardToSyslog) default=no ;;
        Storage) default=auto ;;
    esac
    audit_systemd_setting journald.conf Journal "$key" "$value" "$default"
}
fix_journald() {
    local key="$1" value="$2" dir=/etc/systemd/journald.conf.d
    mkdir -p "$dir" &&
        printf '[Journal]\n%s=%s\n' "$key" "$value" > "$dir/61-cis-$key.conf" &&
        systemctl restart systemd-journald.service
}
audit_6_1_2_3() {
    grep -Prqs '^\h*\$FileCreateMode\h+0[0246][024]0\b' /etc/rsyslog.conf /etc/rsyslog.d/*.conf 2>/dev/null || { CHECK_DETAIL="rsyslog \$FileCreateMode 0640 not set"; return 1; }
}
fix_6_1_2_3() {
    mkdir -p /etc/rsyslog.d
    printf '$FileCreateMode 0640\n' > /etc/rsyslog.d/60-cis.conf
    systemctl restart rsyslog 2>/dev/null || true
}
# Apply the CIS masks to numeric modes while retaining any stricter bits.
log_creation_config() {
    local kind="$1" file="$2"
    awk -v kind="$kind" '
        function mask(path, base) {
            base = path
            sub(/^.*\//, "", base)
            if (base ~ /^(lastlog|[bw]tmp)([.*-].*)?$/ || base == "README") return "0113"
            if (base ~ /^(cloud-init\.log|localmessages|waagent\.log)/ || path ~ /^\/var\/log\/apt\//) return "0133"
            if (base ~ /^(sssd|SSSD|gdm|gdm3)$/) return "0117"
            return "0137"
        }
        function restrict(mode, deny, result, i, value, bit, blocked) {
            while (length(mode) < 4) mode = "0" mode
            result = ""
            for (i = 1; i <= 4; i++) {
                value = substr(mode, i, 1) + 0
                blocked = substr(deny, i, 1) + 0
                for (bit = 1; bit <= 4; bit *= 2)
                    if (int(value / bit) % 2 && int(blocked / bit) % 2) value -= bit
                result = result value
            }
            return result
        }
        function replace_mode(index_in_line, old_mode, deny, new_mode) {
            new_mode = restrict(old_mode, deny)
            if (old_mode + 0 != new_mode + 0)
                $0 = substr($0, 1, index_in_line - 1) new_mode substr($0, index_in_line + length(old_mode))
        }
        /^[[:space:]]*(#|$)/ { print; next }
        kind == "tmpfiles" {
            path = $2
            if (path ~ /^\/var\/log\// && $1 ~ /^[fF][!+~^=:-]*$/ && ($3 == "-" || NF == 2)) {
                if (restrict("0644", mask(path)) != "0644") {
                    if (NF == 2) $0 = $0 " 0640"
                    else sub(/[[:space:]]+-([[:space:]]|$)/, " 0640 ", $0)
                }
            }
            if (path ~ /^\/var\/log\// && $3 ~ /^~?[0-7][0-7][0-7][0-7]?$/ &&
                ($1 ~ /^[fFw][!+~^=:-]*$/ ||
                 ($1 ~ /^z[!+~^=:-]*$/ && path ~ /(\.log([.*~-].*)?|\.(journal|journal~)|\/([bw]tmp|lastlog|secure|messages|maillog|cron|spooler|boot|syslog))$/))) {
                match($0, /^[[:space:]]*[^[:space:]]+[[:space:]]+[^[:space:]]+[[:space:]]+~?/)
                mode = $3
                sub(/^~/, "", mode)
                replace_mode(RLENGTH + 1, mode, mask(path))
            }
        }
        kind == "logrotate" {
            if (!script && !block && $1 ~ /^"?\/var\/log\//) {
                header = 1
                deny = mask($1)
                for (i = 2; i <= NF && $i != "{" && $i !~ /^#/; i++) {
                    if ($i !~ /^"?\/var\/log\//) header = 0
                    if (mask($i) != deny) deny = "0137"
                }
            }
            if (!script && /\{[[:space:]]*(#.*)?$/) {
                block = 1
                managed = header
            }
            if ($1 ~ /^(prerotate|postrotate|firstaction|lastaction|preremove)$/) script = 1
            if ($1 == "endscript") script = 0
            if (!script && $1 == "}") { block = managed = header = 0 }
            if (!script && (!block || managed) && $1 == "create" && $2 ~ /^[0-7][0-7][0-7][0-7]?$/) {
                match($0, /^[[:space:]]*create[[:space:]]+/)
                replace_mode(RLENGTH + 1, $2, block ? deny : "0137")
            }
        }
        kind == "rsyslog" {
            if (match($0, /^[[:space:]]*\$FileCreateMode[[:space:]]+[0-7]+/)) {
                mode = $2
                replace_mode(RLENGTH - length(mode) + 1, mode, "0137")
            }
            if (match(tolower($0), /(^|[[:space:](])filecreatemode[[:space:]]*=[[:space:]]*"?[0-7]+/)) {
                mode = substr($0, RSTART, RLENGTH)
                sub(/^.*[^0-7]/, "", mode)
                replace_mode(RSTART + RLENGTH - length(mode), mode, "0137")
            }
        }
        { print }
    ' "$file"
}

# Use the effective tmpfiles config order. Override a vendor file by basename
# only when it contains a log rule whose mode needs changing.
log_config_sources() {
    local file listing
    if command -v systemd-tmpfiles >/dev/null; then
        listing="$(systemd-tmpfiles --cat-config)" || return 1
        while IFS= read -r file; do
            [[ -f "$file" ]] && printf 'tmpfiles\t%s\n' "$file"
        done < <(sed -nE 's@^# (/[^ ]+/tmpfiles\.d/[^ ]+\.conf)$@\1@p' <<< "$listing")
    fi
    for file in /etc/logrotate.conf /etc/logrotate.d/*; do
        [[ -f "$file" ]] && printf 'logrotate\t%s\n' "$file"
    done
    for file in /etc/rsyslog.conf /etc/rsyslog.d/*.conf; do
        [[ -f "$file" ]] && printf 'rsyslog\t%s\n' "$file"
    done
    return 0
}

check_log_creation_modes() {
    local action="$1" sources kind file target rendered rc=0
    sources="$(log_config_sources)" || return 2
    rendered="$(mktemp)" || return 2
    while IFS=$'\t' read -r kind file; do
        [[ -n "$file" ]] || continue
        if ! log_creation_config "$kind" "$file" > "$rendered"; then
            rc=2
            continue
        fi
        cmp -s -- "$file" "$rendered" && continue
        if [[ "$action" == audit ]]; then
            printf '%s\n' "$file"
            [[ "$rc" -eq 0 ]] && rc=1
            continue
        fi
        target="$file"
        if [[ "$kind" == tmpfiles && "$file" != /etc/tmpfiles.d/* ]]; then
            mkdir -p /etc/tmpfiles.d || { rc=2; continue; }
            target="/etc/tmpfiles.d/${file##*/}"
        fi
        rewrite_config "$file" "$target" log_creation_config "$kind" || rc=2
    done <<< "$sources"
    rm -f -- "$rendered"
    return "$rc"
}

rsyslog_main_mode() {
    # Install a restrictive default before any legacy actions or includes.
    printf '$FileCreateMode 0640\n'
    cat -- "$1"
}

log_access_files() {
    local action="$1"
    local -a sessions=( -name 'lastlog*' -o -name 'wtmp*' -o -name 'btmp*' -o -name README )
    local -a platform=( -name 'cloud-init.log*' -o -name 'localmessages*' -o -name 'waagent.log*' -o -path '/var/log/apt/*' )
    local -a services=( -name sssd -o -name SSSD -o -name gdm -o -name gdm3 )
    local -a session_action=(-print) platform_action=(-print) service_action=(-print) default_action=(-print)
    if [[ "$action" == fix ]]; then
        session_action=(-exec chmod u-sx,g-sx,o-twx -- '{}' +)
        platform_action=(-exec chmod u-sx,g-swx,o-twx -- '{}' +)
        service_action=(-exec chmod u-sx,g-sx,o-trwx -- '{}' +)
        default_action=(-exec chmod u-sx,g-swx,o-trwx -- '{}' +)
    fi
    find /var/log -type f \
        \( \( "${sessions[@]}" \) -perm /7113 "${session_action[@]}" \
        -o \( "${platform[@]}" \) -perm /7133 "${platform_action[@]}" \
        -o \( "${services[@]}" \) -perm /7117 "${service_action[@]}" \
        -o ! \( "${sessions[@]}" -o "${platform[@]}" -o "${services[@]}" \) -perm /7137 "${default_action[@]}" \)
}

rsyslog_has_early_log_mode() {
    awk '
        /^[[:space:]]*(#|$)/ { next }
        { valid = ($0 ~ /^[[:space:]]*\$FileCreateMode[[:space:]]+0?[0246][04]0([[:space:]]|$)/); exit }
        END { exit !valid }
    ' /etc/rsyslog.conf
}

audit_6_1_3_1() {
    require_root || return $?
    local drift files rc=0
    drift="$(check_log_creation_modes audit)" || rc=$?
    if [[ "$rc" -eq 2 ]]; then
        CHECK_DETAIL="Unable to inspect all log creation configuration files."
        return 2
    fi
    if [[ -f /etc/rsyslog.conf ]] &&
       ! rsyslog_has_early_log_mode; then
        drift+=$'\n'"/etc/rsyslog.conf (missing an explicit restrictive default)"
    fi
    files="$(log_access_files audit)" || return 2
    if [[ -n "$drift" ]]; then
        CHECK_DETAIL="Log creation settings need correction:"$'\n'"$drift"
    fi
    if [[ -n "$files" ]]; then
        CHECK_DETAIL+="${CHECK_DETAIL:+$'\n'}Log files with overly permissive mode:"$'\n'"$files"
    fi
    [[ -z "$CHECK_DETAIL" ]]
}
fix_6_1_3_1() {
    check_log_creation_modes fix || return 1
    if [[ -f /etc/rsyslog.conf ]]; then
        if ! rsyslog_has_early_log_mode; then
            rewrite_config /etc/rsyslog.conf /etc/rsyslog.conf rsyslog_main_mode || return 1
        fi
        if command -v rsyslogd >/dev/null; then
            rsyslogd -N1 || return 1
            systemctl try-restart rsyslog.service || return 1
        fi
    fi
    log_access_files fix
}

audit_6_2_1_1() { audit_pkg_installed audit && audit_pkg_installed audit-libs; }
fix_6_2_1_1() { dnf -y install audit audit-libs; }
audit_6_2_1_2() { require_cmd grubby || return $?; grubby --info=ALL 2>/dev/null | grep -Pq '\baudit=1\b' || { CHECK_DETAIL="audit=1 not set in GRUB"; return 1; }; }
fix_6_2_1_2() { grubby --update-kernel ALL --args 'audit=1'; }
audit_6_2_1_3() { require_cmd grubby || return $?; grubby --info=ALL 2>/dev/null | grep -Pq '\baudit_backlog_limit=\d+\b' || { CHECK_DETAIL="audit_backlog_limit not set in GRUB"; return 1; }; }
fix_6_2_1_3() {
    local bl=""
    ask_input "Enter audit_backlog_limit" "8192" bl
    grubby --update-kernel ALL --args "audit_backlog_limit=${bl}"
}
fix_6_2_2_1() {
    local mb=""
    ask_input "Enter audit max_log_file size in MB" "32" mb
    fix_auditd_conf max_log_file "$mb"
}
audit_6_2_2_3() {
    audit_auditd_conf disk_full_action '(halt|single)' && audit_auditd_conf disk_error_action '(syslog|single|halt)'
}
fix_6_2_2_3() {
    local df="" de=""
    ask_input "Enter disk_full_action (halt or single)" "halt" df
    ask_input "Enter disk_error_action (syslog, single, or halt)" "halt" de
    fix_auditd_conf disk_full_action "$df"
    fix_auditd_conf disk_error_action "$de"
}
audit_6_2_2_4() {
    audit_auditd_conf space_left_action '(email|exec|single|halt)' && audit_auditd_conf admin_space_left_action '(single|halt)'
}
fix_6_2_3_3() {
    local lf
    lf="$(grep -rPho '^\h*Defaults\h+([^#\n\r]+,\h*)?logfile\h*=\h*"?\K[^"\s]+' /etc/sudoers /etc/sudoers.d/ 2>/dev/null | head -n1 || echo /var/log/sudo.log)"
    fix_auditd_rule /etc/audit/rules.d/50-sudo.rules "-a always,exit -F arch=b64 -S all -F path=${lf} -F perm=wa -F key=sudo_log_file"
}
fix_6_2_3_10() {
    local uid_min part mounts rules
    uid_min="$(awk '$1 == "UID_MIN" {print $2; exit}' /etc/login.defs)" || return 1
    [[ "$uid_min" =~ ^[0-9]+$ ]] || { printf 'Unable to read UID_MIN from /etc/login.defs.\n' >&2; return 1; }
    mounts="$(findmnt -n -l -k -it "$(awk '/nodev/{print $2}' /proc/filesystems | paste -sd,)")" || return 1
    rules="$(
        set -o pipefail
        while IFS= read -r part; do
            [[ -n "$part" ]] || continue
            find "$part" -xdev -perm /6000 -type f -print || exit 1
        done < <(awk '!/noexec|nosuid/ {print $1}' <<< "$mounts") |
            LC_ALL=C sort -u |
            awk -v u="$uid_min" '{print "-a always,exit -F arch=b64 -S all -F path="$0" -F perm=x -F auid>="u" -F auid!=unset -k privileged"}'
    )" || return 1
    printf '%s\n' "$rules" | write_audit_rule_file /etc/audit/rules.d/50-privileged.rules replace
}
audit_6_2_3_36() {
    require_cmd augenrules || return $?
    require_root || return $?
    if run_with_timeout 15 augenrules --check 2>&1 | grep -q "No change"; then
        return 0
    fi
    CHECK_DETAIL="Running auditd rules differ from on-disk /etc/audit/rules.d/."
    return 1
}
fix_6_2_3_36() { reload_audit_rules; }

audit_6_3_4_dir() {
    local d
    d="$(dirname "$(awk -F= '/^\s*log_file\s*=/{print $2}' /etc/audit/auditd.conf 2>/dev/null | xargs)" 2>/dev/null || echo /var/log/audit)"
    [[ -d "$d" ]] && find "$d" -maxdepth 0 -perm /0027 | grep -q . && { CHECK_DETAIL="Audit log dir $d has mode > 0750"; return 1; }
    return 0
}
fix_6_3_4_dir() {
    local d
    d="$(dirname "$(awk -F= '/^\s*log_file\s*=/{print $2}' /etc/audit/auditd.conf 2>/dev/null | xargs)" 2>/dev/null || echo /var/log/audit)"
    chmod g-w,o-rwx "$d"
}
audit_6_3_4_logs() {
    local what="$1" d bad
    d="$(dirname "$(awk -F= '/^\s*log_file\s*=/{print $2}' /etc/audit/auditd.conf 2>/dev/null | xargs)" 2>/dev/null || echo /var/log/audit)"
    [[ -d "$d" ]] || return 0
    case "$what" in
        # CIS 6.2.4.2 allows 0640 or more restrictive (perm mask 0137).
        mode)  find "$d" -maxdepth 1 -type f -perm /0137 | grep -q . && { CHECK_DETAIL="Audit log files with mode > 0640"; return 1; } ;;
        owner) find "$d" -type f ! -user root | grep -q . && { CHECK_DETAIL="Audit log files not owned by root"; return 1; } ;;
        group)
            bad="$(find "$d" -type f ! -group root)"
            if [[ -n "$bad" ]]; then
                CHECK_DETAIL="Audit log files not group-owned by root:"$'\n'"$bad"
                return 1
            fi
            ;;
    esac
    return 0
}
fix_6_3_4_logs() {
    local what="$1" d
    d="$(dirname "$(awk -F= '/^\s*log_file\s*=/{print $2}' /etc/audit/auditd.conf 2>/dev/null | xargs)" 2>/dev/null || echo /var/log/audit)"
    case "$what" in
        mode)  find "$d" -type f -exec chmod u-x,g-wx,o-rwx {} + ;;
        owner) find "$d" -type f -exec chown root {} + ;;
        group) find "$d" -type f -exec chgrp root {} + ;;
    esac
}
audit_6_3_4_conf() {
    local what="$1"
    case "$what" in
        mode)  find /etc/audit/ -type f \( -name '*.conf' -o -name '*.rules' \) -perm /0137 2>/dev/null | grep -q . && { CHECK_DETAIL="/etc/audit config files with mode > 0640"; return 1; } ;;
        owner) find /etc/audit/ -type f \( -name '*.conf' -o -name '*.rules' \) ! -user root 2>/dev/null | grep -q . && { CHECK_DETAIL="/etc/audit config files not owned by root"; return 1; } ;;
        group) find /etc/audit/ -type f \( -name '*.conf' -o -name '*.rules' \) ! -group root 2>/dev/null | grep -q . && { CHECK_DETAIL="/etc/audit config files not group-owned by root"; return 1; } ;;
    esac
    return 0
}
fix_6_3_4_conf() {
    local what="$1"
    case "$what" in
        mode)  find /etc/audit/ -type f \( -name '*.conf' -o -name '*.rules' \) -exec chmod u-x,g-wx,o-rwx {} + ;;
        owner) find /etc/audit/ -type f \( -name '*.conf' -o -name '*.rules' \) -exec chown root {} + ;;
        group) find /etc/audit/ -type f \( -name '*.conf' -o -name '*.rules' \) -exec chgrp root {} + ;;
    esac
}
audit_6_3_4_tools() {
    local what="$1" t
    for t in /sbin/auditctl /sbin/aureport /sbin/ausearch /sbin/autrace /sbin/auditd /sbin/augenrules; do
        [[ -e "$t" ]] || continue
        case "$what" in
            mode)  [[ -n "$(find -L "$t" -perm /0022 2>/dev/null)" ]] && { CHECK_DETAIL="$t writable by group/other"; return 1; } ;;
            owner) [[ "$(stat -Lc '%U' "$t")" != "root" ]] && { CHECK_DETAIL="$t not owned by root"; return 1; } ;;
            group) [[ "$(stat -Lc '%G' "$t")" != "root" ]] && { CHECK_DETAIL="$t not group root"; return 1; } ;;
        esac
    done
    return 0
}
fix_6_3_4_tools() {
    local what="$1"
    for t in /sbin/auditctl /sbin/aureport /sbin/ausearch /sbin/autrace /sbin/auditd /sbin/augenrules; do
        [[ -e "$t" ]] || continue
        case "$what" in
            mode)  chmod go-w "$t" ;;
            owner) chown root "$t" ;;
            group) chgrp root "$t" ;;
        esac
    done
}

#===============================================================================
# SECTION 7: System Maintenance
#===============================================================================
run_section_7() {
    echo -e "\n${C_BOLD}=== Section 7: System Maintenance ===${C_RESET}"

    run_check "7.1.1" "L1S,L1W" "AUTO" "Ensure access to /etc/passwd is configured"  "audit_file_access /etc/passwd '0?[0246][04][04]' root root"   "fix_file_access /etc/passwd 0644 root root"   "setting 0644 root:root on /etc/passwd"
    run_check "7.1.2" "L1S,L1W" "AUTO" "Ensure access to /etc/passwd- is configured" "audit_file_access /etc/passwd- '0?[0246][04][04]' root root 1" "fix_file_access /etc/passwd- 0644 root root" "setting 0644 root:root on /etc/passwd-"
    run_check "7.1.3" "L1S,L1W" "AUTO" "Ensure access to /etc/group is configured"   "audit_file_access /etc/group '0?[0246][04][04]' root root"    "fix_file_access /etc/group 0644 root root"    "setting 0644 root:root on /etc/group"
    run_check "7.1.4" "L1S,L1W" "AUTO" "Ensure access to /etc/group- is configured"  "audit_file_access /etc/group- '0?[0246][04][04]' root root 1" "fix_file_access /etc/group- 0644 root root"  "setting 0644 root:root on /etc/group-"
    run_check "7.1.5" "L1S,L1W" "AUTO" "Ensure access to /etc/shadow is configured"  "audit_file_access /etc/shadow '0?000' root '(root|shadow)'"    "fix_file_access /etc/shadow 0000 root root"   "setting 0000 root:root on /etc/shadow"
    run_check "7.1.6" "L1S,L1W" "AUTO" "Ensure access to /etc/shadow- is configured" "audit_file_access /etc/shadow- '0?000' root '(root|shadow)' 1" "fix_file_access /etc/shadow- 0000 root root" "setting 0000 root:root on /etc/shadow-"
    run_check "7.1.7" "L1S,L1W" "AUTO" "Ensure access to /etc/gshadow is configured" "audit_file_access /etc/gshadow '0?000' root '(root|shadow)'"   "fix_file_access /etc/gshadow 0000 root root"  "setting 0000 root:root on /etc/gshadow"
    run_check "7.1.8" "L1S,L1W" "AUTO" "Ensure access to /etc/gshadow- is configured" "audit_file_access /etc/gshadow- '0?000' root '(root|shadow)' 1" "fix_file_access /etc/gshadow- 0000 root root" "setting 0000 root:root on /etc/gshadow-"
    run_check "7.1.9" "L1S,L1W" "AUTO" "Ensure access to /etc/shells is configured"  "audit_file_access /etc/shells '0?[0246][04][04]' root root"   "fix_file_access /etc/shells 0644 root root"   "setting 0644 root:root on /etc/shells"
    run_check "7.1.10" "L1S,L1W" "AUTO" "Ensure access to /etc/security/opasswd is configured" "audit_file_access /etc/security/opasswd '0?[0246]00' root root 1" "fix_file_access /etc/security/opasswd 0600 root root" "setting 0600 root:root on /etc/security/opasswd"
    run_check "7.1.11" "L1S,L1W" "AUTO" "Ensure world writable files and directories are secured" "audit_7_1_11" "fix_7_1_11" "removing world-write on files and setting sticky bit on world-writable dirs"
    run_check "7.1.12" "L1S,L1W" "AUTO" "Ensure no files or directories without an owner and a group exist" "audit_7_1_12" "fix_7_1_12" "assigning owner/group to unowned files" 1
    run_check "7.1.13" "L1S,L1W" "MANUAL" "Ensure SUID and SGID files are reviewed" "audit_7_1_13" "manual_only" "Confirm each SUID/SGID file is expected and authorized by site policy"
    run_check "7.2.1" "L1S,L1W" "AUTO" "Ensure accounts in /etc/passwd use shadowed passwords" "audit_7_2_1" "fix_7_2_1" "running pwconv"
    run_check "7.2.2" "L1S,L1W" "AUTO" "Ensure /etc/shadow password fields are not empty" "audit_7_2_2" "fix_7_2_2" "locking accounts with empty shadow passwords"
    run_check "7.2.3" "L1S,L1W" "AUTO" "Ensure all groups in /etc/passwd exist in /etc/group" "audit_7_2_3" "manual_only" "Investigate and add missing GIDs to /etc/group or update /etc/passwd"
    run_check "7.2.4" "L1S,L1W" "AUTO" "Ensure no duplicate UIDs exist" "audit_dup /etc/passwd 3 UID" "manual_only" "Resolve duplicate UIDs in /etc/passwd"
    run_check "7.2.5" "L1S,L1W" "AUTO" "Ensure no duplicate GIDs exist" "audit_dup /etc/group 3 GID" "manual_only" "Resolve duplicate GIDs in /etc/group"
    run_check "7.2.6" "L1S,L1W" "AUTO" "Ensure no duplicate user names exist" "audit_dup /etc/passwd 1 username" "manual_only" "Resolve duplicate usernames in /etc/passwd"
    run_check "7.2.7" "L1S,L1W" "AUTO" "Ensure no duplicate group names exist" "audit_dup /etc/group 1 groupname" "manual_only" "Resolve duplicate group names in /etc/group"
    run_check "7.2.8" "L1S,L1W" "AUTO" "Ensure local interactive user home directories are configured" "audit_7_2_8" "fix_7_2_8" "creating/securing local interactive user home directories"
    run_check "7.2.9" "L1S,L1W" "AUTO" "Ensure local interactive user dot files access is configured" "audit_7_2_9" "fix_7_2_9" "removing group/other write permissions on user dot files"
}

# --- Section 7 Implementations ------------------------------------------------
# Enumerate disk-backed local mounts. Raw findmnt output hex-escapes spaces
# and newlines so each target can be decoded after reading its row.
local_filesystem_mounts() {
    local listing fstype target options
    listing="$(findmnt -Dkrno FSTYPE,TARGET,OPTIONS)" || return 1
    while read -r fstype target options; do
        case "$fstype" in
            nfs*|proc|cifs*|smb*|vfat|iso9660|efivarfs|selinuxfs|ncpfs) continue ;;
        esac
        case "$target" in
            /run|/run/*|/tmp|/tmp/*|/var/tmp|/var/tmp/*|/boot/efi|/boot/efi/*|*/containers/storage/*|*/containerd/*|*/kubelet/*) continue ;;
        esac
        if [[ "${1:-}" == executable && ",$options," =~ ,(noexec|nosuid), ]]; then
            continue
        fi
        [[ -n "$target" ]] && printf '%b\0' "$target"
    done <<< "$listing"
}

scan_local_permissions() {
    local mount rc=0 mount_list
    # Preserve NUL-delimited paths while retaining findmnt's status.
    mount_list="$(mktemp)" || return 1
    if local_filesystem_mounts > "$mount_list"; then
        while IFS= read -r -d '' mount; do
            find "$mount" -xdev \( -path '*/containers/storage/*' -o -path '*/containerd/*' \
                -o -path '*/kubelet/*' -o -path '/sys/*' -o -path '/snap/*' -o -path '/boot/efi/*' \
                -o -path '/run/*' -o -path '/tmp/*' -o -path '/var/tmp/*' \) -prune -o "$@" || rc=1
        done < "$mount_list"
    else
        rc=1
    fi
    rm -f -- "$mount_list"
    return "$rc"
}

audit_7_1_11() {
    require_root && require_cmd findmnt || return $?
    local examples
    if ! examples="$(set -o pipefail; scan_local_permissions \
        \( -type f -perm -0002 -o -type d -perm -0002 ! -perm -1000 \) -print \
        | awk 'NR <= 5')"; then
        CHECK_DETAIL="Unable to scan every applicable local filesystem."
        return 2
    fi
    [[ -z "$examples" ]] || {
        CHECK_DETAIL="Examples of world-writable files or directories without the sticky bit:"$'\n'"$examples"
        return 1
    }
}
fix_7_1_11() {
    scan_local_permissions \( -type f -perm -0002 -exec chmod o-w -- {} + \
        -o -type d -perm -0002 ! -perm -1000 -exec chmod a+t -- {} + \)
}
audit_7_1_12() {
    require_root && require_cmd findmnt || return $?
    local examples
    if ! examples="$(set -o pipefail; scan_local_permissions \
        \( -type f -o -type d \) \( -nouser -o -nogroup \) -print | awk 'NR <= 5')"; then
        CHECK_DETAIL="Unable to scan every applicable local filesystem."
        return 2
    fi
    [[ -z "$examples" ]] || {
        CHECK_DETAIL="Examples of unowned or ungrouped files and directories:"$'\n'"$examples"
        return 1
    }
}
fix_7_1_12() {
    local owner=""
    ask_input "Enter owner:group to assign to unowned files" "root:root" owner
    scan_local_permissions \( -type f -o -type d \) \( -nouser -o -nogroup \) -exec chown -h -- "$owner" {} +
}

# List SUID and SGID files for site review with RPM ownership and verification
# evidence. Reuse verification results when more than one file belongs to an RPM.
# Output: file, status, package (tab-separated).
suid_sgid_review() (
    local mount l_file l_mode pkg flags line path found mount_list
    local -A seen=() pkg_cache=() verify_cache=()
    mount_list="$(mktemp)" || return 1
    trap 'rm -f -- "$mount_list"' EXIT
    local_filesystem_mounts executable > "$mount_list" || return 1

    while IFS= read -r -d '' mount; do
        while IFS= read -r -d '' l_file; do
            [[ -e "$l_file" ]] || continue
            l_mode="$(stat -Lc '%a' "$l_file" 2>/dev/null)" || continue
            [[ $(( 8#$l_mode & 06000 )) -ne 0 ]] || continue
            [[ -z "${seen["$l_file"]:-}" ]] || continue
            seen["$l_file"]=1

            if [[ -z "${pkg_cache["$l_file"]+set}" ]]; then
                pkg_cache["$l_file"]="$(rpm -qf --qf '%{NVRA}\n' "$l_file" 2>/dev/null)" || pkg_cache["$l_file"]=""
            fi
            pkg="${pkg_cache["$l_file"]}"
            pkg="${pkg%%$'\n'*}"
            if [[ -z "$pkg" ]]; then
                printf '%s\t%s\t%s\n' "$l_file" "not owned by an RPM package (possible rogue binary)" "-"
                continue
            fi

            # rpm -V output is generated once per package and reused for all
            # SUID/SGID files belonging to it.
            if [[ -z "${verify_cache["$pkg"]+set}" ]]; then
                verify_cache["$pkg"]="$(rpm -V --noscripts "$pkg" 2>/dev/null)"
            fi

            flags=""
            found=0
            while IFS= read -r line; do
                [[ -n "$line" ]] || continue
                if [[ "$line" == missing[[:space:]]* ]]; then
                    flags="missing"
                    path="${line#missing}"
                else
                    flags="${line%%[[:space:]]*}"
                    path="${line#"$flags"}"
                    # Only size, mode and digest changes are integrity issues;
                    # a timestamp-only change is normal and ignored.
                    [[ "$flags" == *[SM5]* ]] || continue
                fi
                path="${path#"${path%%[![:space:]]*}"}"
                if [[ "$path" =~ ^[cgld][[:space:]]+(.*)$ ]]; then
                    path="${BASH_REMATCH[1]}"
                fi
                [[ "$path" == "$l_file" ]] || continue
                found=1
                break
            done <<< "${verify_cache["$pkg"]}"

            if [[ "$found" -eq 1 ]]; then
                printf '%s\t%s\t%s\n' "$l_file" "differs from package metadata (rpm -V flags: $flags)" "$pkg"
            else
                printf '%s\t%s\t%s\n' "$l_file" "ok" "$pkg"
            fi
        done < <(find "$mount" -xdev -type f \( -perm -2000 -o -perm -4000 \) -print0 2>/dev/null)
    done < "$mount_list"
)

audit_7_1_13() {
    require_root && require_cmd rpm findmnt stat || return $?
    local review file status pkg inventory=""
    if ! review="$(suid_sgid_review)"; then
        CHECK_DETAIL="Unable to list applicable local filesystems for SUID/SGID review."
        return 2
    fi
    while IFS=$'\t' read -r file status pkg; do
        [[ -n "$file" ]] || continue
        inventory+=$'\n'"  $file: $status ($pkg)"
    done <<< "$review"

    if [[ -n "$inventory" ]]; then
        CHECK_DETAIL="SUID/SGID files for review:$inventory"
    else
        CHECK_DETAIL="No SUID/SGID files found on the applicable local filesystems."
    fi
    return 1
}

audit_7_2_1() {
    local bad
    bad="$(awk -F: '($2 != "x"){print $1}' /etc/passwd)"
    [[ -z "$bad" ]] || { CHECK_DETAIL="Non-shadowed accounts: $bad"; return 1; }
}
fix_7_2_1() { pwconv; }
audit_7_2_2() {
    require_readable /etc/shadow || return $?
    local bad
    bad="$(awk -F: '($2 == ""){print $1}' /etc/shadow 2>/dev/null)"
    [[ -z "$bad" ]] || { CHECK_DETAIL="Empty password fields in /etc/shadow for: $bad"; return 1; }
}
fix_7_2_2() {
    local u
    for u in $(awk -F: '($2 == ""){print $1}' /etc/shadow 2>/dev/null); do
        passwd -l "$u"
    done
}
audit_7_2_3() {
    local gid
    for gid in $(cut -d: -f4 /etc/passwd | sort -u); do
        if ! grep -q "^[^:]*:[^:]*:${gid}:" /etc/group; then
            CHECK_DETAIL="GID $gid in /etc/passwd does not exist in /etc/group"; return 1
        fi
    done
    return 0
}
audit_dup() {
    local file="$1" col="$2" label="$3" bad
    bad="$(cut -d: -f"$col" "$file" | sort | uniq -d)"
    [[ -z "$bad" ]] || { CHECK_DETAIL="Duplicate $label in $file: $bad"; return 1; }
}
audit_7_2_8() {
    local u h
    while IFS=: read -r u _ uid _ _ h sh; do
        [[ "$uid" -ge 1000 && "$u" != "nobody" && "$sh" != *"nologin" && "$sh" != *"false" ]] || continue
        if [[ ! -d "$h" ]]; then
            CHECK_DETAIL="Home directory '$h' for user '$u' does not exist"; return 1
        fi
        if find "$h" -maxdepth 0 \( ! -user "$u" -o -perm /0027 \) 2>/dev/null | grep -q .; then
            CHECK_DETAIL="Home directory '$h' has wrong owner or mode > 0750"; return 1
        fi
    done < /etc/passwd
    return 0
}
fix_7_2_8() {
    local u g h
    while IFS=: read -r u _ uid gid _ h sh; do
        [[ "$uid" -ge 1000 && "$u" != "nobody" && "$sh" != *"nologin" && "$sh" != *"false" ]] || continue
        [[ -d "$h" ]] || { mkdir -p "$h"; cp -rn /etc/skel/. "$h"/ 2>/dev/null || true; }
        chown "${u}:${gid}" "$h"
        chmod 0750 "$h"
    done < /etc/passwd
}
audit_7_2_9() {
    local u h
    while IFS=: read -r u _ uid _ _ h sh; do
        [[ "$uid" -ge 1000 && "$u" != "nobody" && "$sh" != *"nologin" && "$sh" != *"false" && -d "$h" ]] || continue
        if find "$h" -maxdepth 1 -name '.*' -type f -perm /0022 2>/dev/null | grep -q .; then
            CHECK_DETAIL="User '$u' has group/world-writable dot files in $h"; return 1
        fi
    done < /etc/passwd
    return 0
}
fix_7_2_9() {
    local u h
    while IFS=: read -r u _ uid _ _ h sh; do
        [[ "$uid" -ge 1000 && "$u" != "nobody" && "$sh" != *"nologin" && "$sh" != *"false" && -d "$h" ]] || continue
        find "$h" -maxdepth 1 -name '.*' -type f -perm /0022 -exec chmod go-w {} + 2>/dev/null || true
    done < /etc/passwd
}

#===============================================================================
# Main Entry Point
#===============================================================================
main() {
    echo "==============================================================================="
    echo " CIS Red Hat Enterprise Linux 9 Benchmark v3.0.1 - Audit & Interactive Remediation"
    echo "==============================================================================="
    local ID="" VERSION_ID="" PRETTY_NAME=""
    local os_release=/etc/os-release
    [[ -r "$os_release" ]] || os_release=/usr/lib/os-release
    if [[ -r "$os_release" ]]; then
        . "$os_release"
    fi
    echo " Hostname : $(hostname)"
    echo " OS       : ${PRETTY_NAME:-Unknown}"
    if [[ "$ID" != rhel || "${VERSION_ID%%.*}" != 9 ]]; then
        if [[ "$AUDIT_ONLY" -eq 0 ]]; then
            printf '[ERROR] Remediation requires Red Hat Enterprise Linux 9. Use --audit-only to inspect this host.\n' >&2
            return 1
        fi
        printf '[WARN] Audit results may differ on %s. The benchmark targets Red Hat Enterprise Linux 9.\n' "${PRETTY_NAME:-an unknown OS}" >&2
    fi
    if [[ "$EUID" -ne 0 && "$AUDIT_ONLY" -eq 0 ]]; then
        printf '[ERROR] Remediation requires root. Use sudo or run with --audit-only.\n' >&2
        return 1
    elif [[ "$EUID" -ne 0 ]]; then
        printf '[WARN] Some checks require root privileges.\n' >&2
    fi
    if ! (umask 077; : >> "$LOG_FILE"); then
        printf '[ERROR] Cannot write to log file %s.\n' "$LOG_FILE" >&2
        return 1
    fi
    echo " Log File : $LOG_FILE"

    log_msg "=== Starting CIS RHEL9 Benchmark Run (level=$FILTER_LEVEL section=$FILTER_SECTION id=$FILTER_ID) ==="
    if [[ "$VERBOSE" -eq 1 ]]; then
        log_msg "[VERBOSE] Verbose mode enabled: remediation output/errors and exit codes will be logged."
    fi

    run_section_1
    run_section_2
    run_section_3
    run_section_4
    run_section_5
    run_section_6
    run_section_7

    print_summary
}

# RHEL 9 boot, crypto and graphical session checks
audit_sulogin() {
    local cmd
    cmd=$(systemctl show -p ExecStart --value "$1.service") || return 1
    [[ "$cmd" =~ /(systemd-sulogin-shell|sulogin)([[:space:]]|$) ]] || {
        CHECK_DETAIL="$1.service does not invoke sulogin"
        return 1
    }
}

audit_spawn() {
    local entries
    require_cmd grubby || return $?
    entries=$(grubby --info=ALL) || return 1
    grep -Eq '^\s*args=' <<< "$entries" || return 1
    if grep -Eq '^\s*args=.*systemd\.confirm_spawn\b' <<< "$entries"; then
        CHECK_DETAIL="Interactive boot confirmation found in kernel arguments"
        return 1
    fi
    return 0
}

audit_pq() {
    [[ -f /usr/share/crypto-policies/policies/modules/PQ.pmod ]] || return 2
    update-crypto-policies --show | grep -Eq '(^|:)PQ(:|$)'
}

gdm_setting() {
    local file
    require_cmd rpm || return $?
    rpm -q gdm >/dev/null || return 2
    for file in /etc/{gdm,gdm3}/custom.conf; do
        [[ -f "$file" ]] || continue
        if [[ "$1" == wayland ]]; then
            if [[ ${2:-} == fix ]]; then
                sed -ri '/^\s*WaylandEnable\s*=\s*false\b/Id' "$file" || return 1
            elif grep -Eiq '^\s*WaylandEnable\s*=\s*false\b' "$file"; then
                CHECK_DETAIL="Wayland disabled in $file"
                return 1
            fi
        elif [[ ${2:-} == fix ]]; then
            sed -ri '/^\s*\[xdmcp\]/I,/^\s*\[/{ /^\s*Enable\s*=\s*true\b/Id; }' "$file" || return 1
        elif awk '/^[[:space:]]*\[/ {x=(tolower($0) ~ /^[[:space:]]*\[xdmcp\]/)}
            x && tolower($0) ~ /^[[:space:]]*enable[[:space:]]*=[[:space:]]*true/ {bad=1}
            END {exit !bad}' "$file"; then
            CHECK_DETAIL="XDMCP enabled in $file"
            return 1
        fi
    done
    return 0
}

audit_gui() {
    local groups target
    require_cmd dnf || return $?
    target=$(systemctl get-default) || return 1
    [[ "$target" != graphical.target ]] && return 0
    groups=$(LC_ALL=C dnf -q group list --installed) || return 1
    [[ "$groups" != *"Server with GUI"* ]]
}

audit_xserver() {
    systemctl is-active --quiet display-manager.service && return 2
    audit_pkg_removed xorg-x11-server-common
}

audit_xwayland() {
    local deps
    require_cmd rpm dnf || return $?
    rpm -q xorg-x11-server-Xwayland >/dev/null || return 0
    deps=$(dnf -q repoquery --installed --whatrequires xorg-x11-server-Xwayland) || return 1
    CHECK_DETAIL="Xwayland installed. Required by: ${deps:-no packages found}"
    return 1
}

audit_drop() {
    require_cmd firewall-cmd || return $?
    [[ $(firewall-cmd --get-default-zone) == drop ]] || {
        CHECK_DETAIL="Default zone is not drop"
        return 1
    }
}

audit_conflicts() {
    require_cmd rpm systemctl || return $?
    local state
    state=$(systemctl show nftables.service -p UnitFileState -p ActiveState) || return 1
    if grep -Eq '^(ActiveState=active|UnitFileState=enabled(-runtime)?)$' <<< "$state"; then
        CHECK_DETAIL="nftables.service enabled or active"
        return 1
    fi
    audit_pkg_removed iptables-services && audit_pkg_removed ufw
}

audit_denied() {
    require_cmd firewall-cmd || return $?
    case "$(firewall-cmd --get-log-denied)" in
        all|unicast|broadcast|multicast) return 0 ;;
        *) CHECK_DETAIL="Denied packet logging unavailable or disabled"; return 1 ;;
    esac
}

audit_timestamp() {
    require_cmd firewall-cmd || return $?
    local zones zone target inverted blocks type
    local -a cmd
    zones=$(firewall-cmd --get-active-zones) || return 1
    [[ -n "$zones" ]] || return 2
    while read -r zone; do
        cmd=(firewall-cmd --permanent --zone="$zone")
        target=$("${cmd[@]}" --get-target) || return 1
        case "$target" in
            ACCEPT|DROP|%%REJECT%%|REJECT) continue ;;
            default) ;;
            *) return 1 ;;
        esac
        inverted=$("${cmd[@]}" --query-icmp-block-inversion)
        [[ "$inverted" == yes || "$inverted" == no ]] || return 1
        blocks=$("${cmd[@]}" --list-icmp-blocks) || return 1
        for type in timestamp-request timestamp-reply; do
            if [[ "$inverted" == yes && " $blocks " == *" $type "* ||
                  "$inverted" == no && " $blocks " != *" $type "* ]]; then
                CHECK_DETAIL="$zone permits $type"
                return 1
            fi
        done
    done < <(awk '/^[^[:space:]]/ {print $1}' <<< "$zones")
    return 0
}

# Clear only forbidden mode bits. Never follow symlinks during repairs.
secure_paths() {
    local path mode owner work mask=$((8#$2))
    local -a paths
    case "$1" in
        sudoers) paths=(/etc/sudoers /etc/sudoers.d/* /etc/sudoers.d/.[!.]*) ;;
        rsyslog) paths=(/etc/rsyslog.conf /etc/rsyslog.d/*.conf) ;;
        workdir)
            require_readable /etc/rsyslog.conf || return $?
            work=$(grep -hPoi '^\h*(?:\$WorkDirectory\h+|global\h*\(.*?workDirectory\h*=\h*)"?\K/[^"\s)]+' /etc/rsyslog.conf /etc/rsyslog.d/*.conf | tail -1)
            paths=("${work:-/var/lib/rsyslog}") ;;
        *) paths=("$1") ;;
    esac
    for path in "${paths[@]}"; do
        [[ ! -L "$path" ]] || { CHECK_DETAIL="Review symlink $path"; return 1; }
        case "$1" in
            sudoers|rsyslog) [[ -f "$path" ]] || { CHECK_DETAIL="Missing or invalid file $path"; return 1; } ;;
            *) [[ -d "$path" ]] || { CHECK_DETAIL="Missing directory $path"; return 1; } ;;
        esac
        read -r owner mode < <(stat -c '%u:%g %a' -- "$path") || return 1
        if [[ "$owner" != 0:0 ]] || (( 8#$mode & mask )); then
            CHECK_DETAIL="$path has owner $owner and mode $mode"
            [[ ${3:-} == fix ]] || return 1
            chown root:root -- "$path" && chmod "$(printf '%04o' "$((8#$mode & ~mask))")" -- "$path" || return 1
        fi
    done
    return 0
}

audit_sudo_option() {
    require_readable /etc/sudoers || return $?
    local pattern="$1\b" rc
    [[ "$1" == timestamp_type ]] && pattern='timestamp_type\h*=\h*"?global\b'
    grep -rPi -- "^\h*Defaults\b[^#]*?(?:\h|,)$pattern" /etc/sudoers /etc/sudoers.d >/dev/null
    rc=$?
    [[ $rc == 1 ]] || { CHECK_DETAIL="Unsafe $1 setting or unreadable sudoers configuration"; return 1; }
}

audit_minimum() {
    require_cmd rpm || return $?
    rpm -q --whatprovides "$1 >= $2" >/dev/null || {
        CHECK_DETAIL="$1 version $2 or later required"
        return 1
    }
}

audit_profile() {
    require_cmd authselect || return $?
    authselect current >/dev/null && authselect check >/dev/null
}

audit_login_mask() {
    local value
    value=$(awk '$1=="UMASK" {v=$2} END {print v}' /etc/login.defs)
    [[ "$value" =~ ^0?[0-7]{3}$ ]] && (( (8#$value & 027) == 027 )) || {
        CHECK_DETAIL="UMASK=${value:-unset}, expected 027 or stricter"
        return 1
    }
}

audit_tls_package() {
    require_cmd rpm || return $?
    rpm -q rsyslog-gnutls >/dev/null || rpm -q rsyslog-openssl >/dev/null
}

audit_report() {
    require_readable /etc/aide.conf || return $?
    grep -Pqi '^\h*report_url\h*=\h*syslog:' /etc/aide.conf /etc/aide.conf.d/*.conf
}

# Inspect includes without executing configuration directives.
audit_rsyslog() {
    require_cmd python3 || return $?
    CHECK_DETAIL=$(python3 - "$1" <<'PY'
import glob
import re
import sys
from pathlib import Path

seen = set()
def read(path):
    path = Path(path).resolve()
    if path in seen:
        return ""
    seen.add(path)
    text = re.sub(r"(?m)#.*$", "", path.read_text())
    def include(match):
        return "\n".join(read(p) for p in sorted(glob.glob(match[1])))
    return re.sub(r'(?i)(?:\$includeconfig\s+|include\s*\(\s*file\s*=\s*)"?([^"\s)]+)', include, text)

def fail(message):
    print(message)
    sys.exit(1)

try:
    config = "\n".join(read(p) for p in ["/etc/rsyslog.conf"] +
                       sorted(glob.glob("/etc/rsyslog.d/*.conf"))).lower()
except (OSError, UnicodeError, RuntimeError) as error:
    fail(str(error))

if sys.argv[1] == "receiver":
    if re.search(r'(?:\b(?:load|type)\s*=\s*"?|\$modload\s+)(?:imtcp|imudp|imptcp|imrelp|imgssapi)\b|\$(?:udp|inputtcp|inputrelp)serverrun', config):
        fail("Network input module or listener found in rsyslog configuration")
    sys.exit(0)

def check(driver, mode, auth, port):
    if (driver not in ("gtls", "ossl") or mode != "1" or port != "6514" or
            auth not in ("x509/name", "x509/certvalid", "x509/fingerprint", "anon")):
        fail("Forwarding action lacks the required TLS driver, mode, authentication or port")

found = False
for action in re.findall(r'\baction\s*\(([^)]*)\)', config):
    fields = dict(re.findall(r'([\w.]+)\s*=\s*"?([^"\s]+)', action))
    if fields.get("type") == "omfwd":
        found = True
        check(fields.get("streamdriver", fields.get("streamdriver.name")),
              fields.get("streamdrivermode"), fields.get("streamdriverauthmode"),
              fields.get("port"))

legacy = {}
for line in config.splitlines():
    directive = re.match(r'\s*\$actionsendstreamdriver(\w*)\s+"?([^"\s]+)', line)
    if directive:
        legacy[directive[1]] = directive[2]
    dest = re.search(r'\s(@@?)[^\s;]+', line)
    if dest:
        found = True
        check(legacy.get(""), legacy.get("mode"), legacy.get("authmode"),
              "6514" if dest[1] == "@@" and dest[0].endswith(":6514") else "")
        legacy.clear()
if not found:
    fail("No TLS forwarding action found")
PY
    )
}

main

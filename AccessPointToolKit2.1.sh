#!/usr/bin/env bash
#==============================================================================
# AccessPointToolKit.sh — "APTK"
# A tput full-screen Bash TUI for a Kismet wardriving rig.
#
# Hardware profile:
#   WiFi : Alfa AWUS1900  — Realtek RTL8814AU, USB ID 0bda:8813.
#          Ubuntu 26.04 (kernel 7.x) ships the in-kernel mac80211 driver
#          rtw88_8814au; the out-of-tree morrownr/8814au driver (kernel range
#          5.4–6.18.x) is only the fallback when the in-kernel one is absent.
#   GPS  : VFAN UG-353    — u-blox 7, USB ID 1546:01a7, native cdc_acm,
#          shows up as /dev/ttyACM0, feeds gpsd on localhost:2947.
#   BT   : Techkey BT863 — BT 5.3 + BLE, Realtek chip, in-kernel btusb;
#          BLE survey via bettercap "ble.recon" (Ubuntu universe package).
#   BLE2 : EBYTE E104-BT5040U — Nordic nRF52840, BLE-only, USB CDC serial
#          (NOT an hciX controller). Used as a Kismet BLE sniffer source via
#          kismet-capture-nrf-52840 (needs Nordic Sniffer firmware; the U
#          variant ships nRF Connect firmware, the UA variant ships the
#          sniffer firmware preloaded).
#
# Scope & ethics: PASSIVE RECEPTION ONLY. This script never connects to,
# authenticates with, injects into, or decrypts any third-party network.
# Beacon frames are unencrypted broadcasts — keep the lab inside that scope
# and get written sign-off from your instructor for any off-campus runs.
#
# v1.1 changelog:
#   - Session summary report (sqlite3 queries against kismetdb)
#   - Kismet IDS alert viewer (alerts table: DOS/EXPLOIT/PROBE/SPOOF/SYSTEM)
#   - Structured BLE logging via bettercap events.stream.output (v2 API;
#     the old -O/--log flag was bettercap v1 and does not exist in v2)
#   - Privacy exports: wiglecsv exclusion zone + sanitized kismetdb copy
#   - Per-session collection manifest written next to the logs
#   - EBYTE E104-BT5040U (nRF52840) support: auto-detect by USB VID 1915,
#     Kismet nrf52840 BLE sniffer source, firmware-flash guidance
#
# v1.2 changelog:
#   - Renamed WARDRIVER -> APTK "AccessPointToolKit" (save as
#     AccessPointToolKit.sh); terminal window title set to APTK
#   - Paths renamed: /etc/aptk.conf, /run/aptk, 99-aptk.conf,
#     /var/log/aptk (old wardrive-console paths still cleaned by
#     the companion uninstaller script)
#
# v2.0.1 changelog (hcxdumptool 7.0.0 flag-probe fix):
#   - ROOT CAUSE of the v2.0 "lacks flag --associationmax" aborts: the
#     probe grepped "hcxdumptool --help" — but 7.x prints the option list
#     under -h, while --help only shows "example and trouble shooting".
#     All flags (including -i!) therefore appeared missing on a perfectly
#     healthy install. New method: ACCEPTANCE probe — "hcxdumptool <flag>
#     -L" parses the flag, prints the interface list and exits cleanly
#     via the byebye path before arming anything (verified against the
#     7.0.0 source); unknown flags exit 1 with "unrecognized option"
#   - 4th transmit vector pinned off: hcxdumptool transmits PROBERESPONSE
#     frames from its ESSID ring buffer by default. Added --prtxmax=0
#     (7.0.0 spelling — its own help text says --proberesponsetx, which
#     getopt REJECTS there; master renamed it for real). Renamed flags
#     are probed as alternatives "a|b", first accepted spelling wins
#   - GPS: hcxdumptool 7.x has no --gpsd/--nmea_pcapng flags anymore.
#     Sessions now run the same-package companion hcxnmealog in parallel
#     (-d gpsd -n <session>.nmea) and the exports merge it via
#     hcxpcapngtool --nmea-in — so WiGLE rows still get coordinates
#   - Scanlist: 7.x -c wants channel+band tokens (1a, 36b); plain numbers
#     entered in menu 7 now get the band suffix auto-added, and no
#     scanlist means -F (hop every frequency the adapter supports)
#     instead of the 2.4-GHz-only tool default
#
# v2.0 changelog (ENGINE CHANGE: Kismet -> hcx):
#   - CAPTURE ENGINE REPLACED. Kismet (huge C++ build, 26 build-deps, froze
#     low-RAM laptops, no apt package on Ubuntu 26.04) is replaced by the
#     hcx stack: hcxdumptool + hcxtools, both shipped in Ubuntu 26.04
#     universe as apt packages (~0.7 MB installed, zero compilation,
#     designed by upstream to run on a Raspberry Pi Zero)
#   - PASSIVE ENFORCEMENT, by design: hcxdumptool attacks by default
#     (association/PMKID requests, deauth, client challenges). APTK now
#     REFUSES to start a session unless every attack vector can be pinned
#     off: --associationmax=0 --disable_disassociation --m2max=0
#   - Session capture: pcapng with GPS embedded per frame (hcxdumptool
#     --gpsd --nmea_pcapng when supported by the installed version)
#   - WiGLE export: hcxpcapngtool --csv -> WigleWifi-1.4 rows. Column
#     mapping verified against writecsv() in hcxpcapngtool.c (21 fields;
#     hemisphere flags at fields 12/14 — the popular hcx-to-wigle awk
#     targets a pre-6.x CSV layout and yields garbage on hcxtools 7.x)
#   - BLE (Techkey BT863, bettercap ble.recon): unchanged, but surveys now
#     record a parallel GPS track (gpspipe TPV) and stamp events with full
#     dates (events.stream.time.format) so BLE sightings can be exported
#     as WiGLE BLE rows, time-matched to the nearest GPS fix
#   - EBYTE nRF52840 sniffer path PARKED: its only consumer was Kismet's
#     kismet_cap_nrf_52840 helper; Sniffle is the candidate replacement
#   - Dropped (Kismet-only, no data source without it): web UI, kismetdb
#     sqlite reports, Kismet IDS alerts, kismetdb privacy sanitizer
#   - New exports: WiGLE WiFi CSV, WiGLE BLE CSV, KML from any wigle csv,
#     privacy scrub (radius exclusion) on any wigle csv
#
# v1.4 changelog:
#   - The source build now DISABLES the MQTT datasource by design
#     (./configure --disable-mosquitto): wardriving here uses WiFi, GPS and
#     the nRF52840 sniffer, never MQTT — so libmosquitto is no longer a
#     dependency and cannot break the build (it did on fresh 26.04)
#   - Easier download: shallow clone (--depth 1, ~1/10 the data) from
#     kismetwireless.net, with the GitHub mirror as automatic fallback
#   - Build sanity checks: free-disk check before compiling, and compile
#     parallelism capped at 2 jobs on low-RAM machines (C++ is memory hungry)
#   - Configure/make/install now run as separate logged steps, so a failure
#     names the exact stage instead of one generic message
#
# v1.3.1 changelog:
#   - FIXED the v1.3 source build on fresh systems: libmosquitto-dev was
#     missing from the build dependencies. Kismet's MQTT datasource
#     (added upstream 2023) is enabled by default and hard-requires
#     libmosquitto at ./configure time, so the build aborted with
#     "Package 'libmosquitto' not found" before make ever ran.
#     The stale upstream quickstart dependency list predates MQTT.
#   - The configure-failure hint now also mentions --disable-mosquitto
#     (the documented escape hatch if you must build without MQTT)
#
# v1.3 changelog:
#   - FIXED menu 2 on releases without packaged Kismet (Ubuntu 26.04
#     "resolute"): base tools (curl, gnupg, ...) are installed FIRST in
#     their own apt transaction, so a missing Kismet package can no longer
#     abort the entire install (that is what broke the bettercap fallback
#     with "curl: command not found")
#   - Kismet install is now staged: if the release codename has an official
#     Kismet apt suite (kali, buster, bullseye, bionic, focal, jammy), the
#     repo is added with the modern signed-by keyring method; otherwise the
#     script offers a source build from kismetwireless.net git (which
#     includes every capture helper, e.g. kismet_cap_nrf_52840)
#   - nrf_kismet_check() now looks for the real helper BINARY
#     (kismet_cap_nrf_52840, underscores) or the installed apt package;
#     the old check ran "command -v kismet-capture-nrf-52840", which is a
#     package name, not a command
#   - write_manifest(): fixed the cut delimiter for PRETTY_NAME
#     (was backslash-quote, produced garbled OS name in the manifest)
#   - GPS detection now keys on the u-blox USB vendor ID (1546) and
#     prefers the stable /dev/serial/by-id path, instead of trusting
#     bare ttyACM ordering (which can swap with the EBYTE dongle)
#
# References:
#   Driver      : https://github.com/morrownr/8814au
#   In-kernel   : https://lwn.net/Articles/1012242/
#   GPS/Kismet  : https://www.kismetwireless.net/docs/readme/gps/gps_intro/
#   WigleCSV    : https://www.kismetwireless.net/docs/readme/logging/wiglecsv/
#   bettercap   : https://www.bettercap.org
#==============================================================================
set -u
shopt -s nullglob

VERSION="2.0.1"

#------------------------------------------------------------------------------
# Paths & hardware IDs
#------------------------------------------------------------------------------
CONF_FILE="/etc/aptk.conf"
GPSD_DEFAULT="/etc/default/gpsd"
NM_UNMANAGED="/etc/NetworkManager/conf.d/99-aptk.conf"
PID_DIR="/run/aptk"
WIFI_USB_ID="0bda:8813"     # Alfa AWUS1900 (RTL8814AU)
GPS_USB_ID="1546:01a7"      # VFAN UG-353 (u-blox 7)

#------------------------------------------------------------------------------
# Persisted settings (saved to CONF_FILE)
#------------------------------------------------------------------------------
LOG_BASE="/var/log/aptk"
WIFI_IF=""
GPS_DEV="/dev/ttyACM0"
BT_HCI=""
HCX_SCANLIST=""              # empty = hcxdumptool default (hops all channels)

# Runtime State
SESSION_TITLE=""
SESSION_PCAPNG=""
HCX_PID=""
DRIVER_MODE="unknown"

# hcxdumptool runs ACTIVE attacks by default. APTK is a passive rig, so the
# session launcher refuses to start unless every transmit vector can be
# pinned off on the installed hcxdumptool. Entries "a|b" are alternative
# spellings of the SAME vector across hcxdumptool releases (7.0.0 accepts
# --prtxmax=, master renamed it to --proberesponsetx=) — the first
# spelling the installed binary accepts wins. Resolved into
# HCX_PASSIVE_FLAGS at verify time.
HCX_PASSIVE_SPECS=(
  "--associationmax=0"                    # no association with an AP (PMKID)
  "--disable_disassociation"              # no DISASSOCIATION frames
  "--m2max=0"                             # no CLIENT challenges (M1M2ROGUE)
  "--prtxmax=0|--proberesponsetx=0"       # no PROBERESPONSE frames
)
HCX_PASSIVE_FLAGS=()   # runtime: filled by hcx_verify_passive()

#==============================================================================
# UI helpers (pure bash + tput)
#==============================================================================
init_colors() {
  if command -v tput >/dev/null 2>&1 && [[ -t 1 ]]; then
    C_RESET=$(tput sgr0);  C_BOLD=$(tput bold)
    C_RED=$(tput setaf 1); C_GRN=$(tput setaf 2); C_YLW=$(tput setaf 3)
    C_CYN=$(tput setaf 6); C_WHT=$(tput setaf 7)
  else
    C_RESET=""; C_BOLD=""; C_RED=""; C_GRN=""; C_YLW=""; C_CYN=""; C_WHT=""
  fi
}

#------------------------------------------------------------------------------
# APTK banner art (36 cols; letters cyan, beacon waves green)
#------------------------------------------------------------------------------
LOGO_WIDTH=36
LOGO_WAVES=(
"  ) ) )   ) ) )   ) ) )   ) ) )"
"( ( (   ( ( (   ( ( (   ( ( ("
)
LOGO_LINES=(
'  ###     #####     #######   #    #'
' #   #    #    #      ###     #   # '
'#     #   #    #      ###     #  #  '
'#######   #####       ###     ###   '
'#     #   #           ###     #  #  '
'#     #   #           ###     #    #'
)

hr() {
  local w="${COLUMNS:-78}"
  printf '%s' "${C_CYN}"
  printf '=%.0s' $(seq 1 "$w")
  printf '%s\n' "${C_RESET}"
}

msg()  { printf '%s\n' "$*"; }
ok()   { printf '%s\n' "${C_GRN}[+]${C_RESET} $*"; }
warn() { printf '%s\n' "${C_YLW}[!]${C_RESET} $*"; }
err()  { printf '%s\n' "${C_RED}[x]${C_RESET} $*"; }

pause_ui() { printf '\n'; read -rp "Press Enter to return to the menu..."; }
confirm()  { read -rp "$1 [y/N]: " _ans; [[ "${_ans:-}" =~ ^[Yy] ]]; }

print_logo() {
  # Full art needs >= 78 columns and >= 36 rows; smaller terminals get a
  # compact one-line title so the menu never wraps or scrolls away.
  local cols rows pad i line
  cols="${COLUMNS:-80}"
  rows=$(tput lines 2>/dev/null || echo 0)
  if (( cols < 78 )) || { (( rows > 0 )) && (( rows < 36 )); }; then
    printf '%s\n' "${C_GRN}~ ) ) ) ~${C_RESET} ${C_BOLD}APTK${C_RESET} ${C_GRN}~ ( ( ( ~${C_RESET}"
    return 0
  fi
  pad=$(( (cols - LOGO_WIDTH) / 2 ))
  (( pad < 1 )) && pad=1
  for i in "${!LOGO_WAVES[@]}"; do
    line="${LOGO_WAVES[$i]}"
    printf '%*s' "$(( pad + (LOGO_WIDTH - ${#line}) / 2 ))" ""
    printf '%s\n' "${C_GRN}${line}${C_RESET}"
  done
  for i in "${!LOGO_LINES[@]}"; do
    line="${LOGO_LINES[$i]}"
    printf '%*s' "$(( pad + (LOGO_WIDTH - ${#line}) / 2 ))" ""
    printf '%s\n' "${C_CYN}${line}${C_RESET}"
  done
  line="AccessPointToolKit v${VERSION} — passive hcx mapping rig"
  printf '%*s' "$(( pad + (LOGO_WIDTH - ${#line}) / 2 ))" ""
  printf '%s\n' "${C_GRN}${line}${C_RESET}"
}

banner() {
  clear
  # Set the terminal window title while the TUI is running.
  printf '\033]0;APTK — AccessPointToolKit\007'
  hr
  print_logo
  hr
  printf '%s\n' " WiFi: AWUS1900 | GPS: UG-353 | BT: BT863 | BLE sniffer: EBYTE BT5040U"
  printf '%s\n' "${C_YLW} PASSIVE CAPTURE ONLY — no connect / inject / decrypt${C_RESET}"
  hr
}

status_line() {
  local sess
  sess="${C_RED}stopped${C_RESET}"
  if hcx_running; then sess="${C_GRN}running${C_RESET}"; fi
  printf ' iface:%s | gps:%s | logs:%s | session:%s\n' \
    "${WIFI_IF:-?}" "${GPS_DEV:-?}" "$LOG_BASE" "$sess"
  hr
}

draw_menu() {
  banner
  status_line
  cat <<EOF
 ${C_BOLD}1${C_RESET})  Pre-flight system check
 ${C_BOLD}2${C_RESET})  Install dependencies (apt + driver + bettercap)
 ${C_BOLD}3${C_RESET})  Configure log path
 ${C_BOLD}4${C_RESET})  GPS: check, configure, start
 ${C_BOLD}5${C_RESET})  Bluetooth: BT863 BLE survey (+GPS track)
 ${C_BOLD}6${C_RESET})  WiFi adapter: monitor mode, channels, NetworkManager
 ${C_BOLD}7${C_RESET})  Capture options (passive hcx engine)
 ${C_BOLD}8${C_RESET})  START wardrive session
 ${C_BOLD}9${C_RESET})  Stop session
 ${C_BOLD}10${C_RESET}) Session status
 ${C_BOLD}11${C_RESET}) Analyze & export (report, WiGLE, KML, privacy)
 ${C_BOLD}12${C_RESET}) Cleanup & restore
 ${C_BOLD}q${C_RESET})  Quit
EOF
  printf '%s' "Select> "
}

#==============================================================================
# Config persistence
#==============================================================================
save_conf() {
  cat > "$CONF_FILE" <<EOF
# AccessPointToolKit settings
LOG_BASE="$LOG_BASE"
WIFI_IF="$WIFI_IF"
GPS_DEV="$GPS_DEV"
BT_HCI="$BT_HCI"
HCX_SCANLIST="$HCX_SCANLIST"
EOF
}

load_conf() {
  [[ -s "$CONF_FILE" ]] || return 0
  local f
  f=$(mktemp)
  grep -E '^(LOG_BASE|WIFI_IF|GPS_DEV|BT_HCI|HCX_SCANLIST)=' \
    "$CONF_FILE" > "$f" 2>/dev/null || true
  # shellcheck disable=SC1090
  source "$f"
  rm -f "$f"
}

#==============================================================================
# Hardware detection
#==============================================================================
usb_present() { lsusb 2>/dev/null | grep -qi "$1"; }

detect_driver_state() {
  local inkernel=0 oot=0
  modinfo rtw88_8814au >/dev/null 2>&1 && inkernel=1
  modinfo 8814au       >/dev/null 2>&1 && oot=1
  if (( inkernel && oot )); then
    DRIVER_MODE="MIXED (rtw88_8814au + 8814au) — blacklist conflict"
  elif (( inkernel )); then
    DRIVER_MODE="rtw88_8814au (in-kernel)"
  elif (( oot )); then
    DRIVER_MODE="8814au (out-of-tree)"
  else
    DRIVER_MODE="none"
  fi
}

detect_wifi_if() {
  local ifc drv
  WIFI_IF=""
  for ifc in /sys/class/net/*; do
    [[ -e "$ifc/device/driver" ]] || continue
    drv=$(basename "$(readlink -f "$ifc/device/driver")")
    case "$drv" in
      8814au|rtw88_8814au) WIFI_IF="${ifc##*/}"; return 0 ;;
    esac
  done
  return 1
}

detect_gps_dev() {
  # The u-blox 7 GPS also enumerates as USB CDC-ACM and shares /dev/ttyACM*
  # with the EBYTE dongle, so trust the USB vendor ID (1546 = u-blox), not
  # tty ordering. Prefer the stable /dev/serial/by-id path when available,
  # mirroring detect_nrf_dev() below.
  local t vid byid
  for t in /sys/class/tty/ttyACM[0-9]*; do
    [[ -f "$t/device/idVendor" ]] || continue
    vid=$(cat "$t/device/idVendor" 2>/dev/null)
    if [[ "$vid" == "1546" ]]; then
      for byid in /dev/serial/by-id/*; do
        [[ "$(readlink -f "$byid")" == "/dev/${t##*/}" ]] && { GPS_DEV="$byid"; return 0; }
      done
      GPS_DEV="/dev/${t##*/}"
      return 0
    fi
  done
  # Legacy fallback: first ttyACM present (pre-v1.3 behavior)
  local d
  for d in /dev/ttyACM[0-9]*; do
    [[ -e "$d" ]] && { GPS_DEV="$d"; return 0; }
  done
  return 1
}

# The EBYTE E104-BT5040U sniffer path is PARKED as of v2.0: its only
# consumer was Kismet's kismet_cap_nrf_52840 helper. Candidate replacement:
# Sniffle (BLE sniffer for nRF52840). The BT863 BLE survey (bettercap
# ble.recon) is unaffected.

list_hci() {
  local h dev prod count=0
  for h in /sys/class/bluetooth/hci*; do
    count=$((count+1))
    dev=$(readlink -f "$h/device")
    prod="(built-in or unknown)"
    [[ -r "$dev/../product" ]] && prod=$(<"$dev/../product")
    printf '  %-6s %s\n' "${h##*/}" "$prod"
  done
  (( count > 0 )) || { warn "No Bluetooth controllers found (hci*)."; return 1; }
  return 0
}

gps_fix_mode() {
  # Returns the best TPV mode seen in 25 s: 3=3D fix, 2=2D fix, 1=no fix, empty=no data
  timeout 25 gpspipe -w -n 20 2>/dev/null \
    | grep -o '"mode":[0-9]' | cut -d: -f2 | sort -rn | head -n1
}

hcx_running() { [[ -n "$HCX_PID" ]] && kill -0 "$HCX_PID" 2>/dev/null; }

#------------------------------------------------------------------------------
# hcxdumptool passive-mode machinery. hcxdumptool ATTACKS BY DEFAULT
# (four transmit vectors: AP association for PMKID, DISASSOCIATION frames,
# CLIENT challenges, PROBERESPONSE frames from its ESSID ring buffer). APTK
# is passive-only, so a session may not start unless every vector can be
# pinned off AND the flags are accepted by the installed binary.
#
# Probing method (v2.0.1): ACCEPTANCE probe, not a help-text grep.
#   hcxdumptool 7.x prints its option list under -h — --help only shows
#   "example and trouble shooting". Worse, the help text LIES once:
#   7.0.0 documents --proberesponsetx= but getopt actually accepts
#   --prtxmax= (renamed upstream after the help text was written).
#   Text greps are therefore unreliable. Instead APTK runs
#     hcxdumptool <flag> -L
#   -L = "show physical interface list and terminate": the flag is parsed,
#   the interface list prints, and main() returns EXIT_SUCCESS via the
#   byebye path BEFORE any interface is armed or a single frame captured
#   (verified against the 7.0.0 source). An unknown flag makes getopt
#   print "unrecognized option" and exit 1. Both outcomes are side-effect
#   free, so probing never transmits anything.
#------------------------------------------------------------------------------
hcx_probe_flag() {
  hcxdumptool "$1" -L >/dev/null 2>&1 && return 0
  # Fallback for release families without -L: grep the -h usage. The -h
  # text can lag the getopt table (see above), so callers must offer
  # both spellings of renamed flags as alternatives.
  hcxdumptool -h 2>&1 | grep -q -- "${1%%=*}"
}

hcx_verify_passive() {
  # Resolve every transmit vector to a flag the installed binary accepts
  # and collect the accepted spellings into HCX_PASSIVE_FLAGS.
  local spec alt hit rc=0
  local -a alts
  HCX_PASSIVE_FLAGS=()
  for spec in "${HCX_PASSIVE_SPECS[@]}"; do
    hit=""
    IFS='|' read -r -a alts <<<"$spec"
    for alt in "${alts[@]}"; do
      if hcx_probe_flag "$alt"; then hit="$alt"; break; fi
    done
    if [[ -n "$hit" ]]; then
      HCX_PASSIVE_FLAGS+=("$hit")
    else
      err "hcxdumptool accepts none of: ${spec//|/, } — cannot pin off"
      err "an attack vector. REFUSING to run (passive-only rig)."
      err "installed: $(hcxdumptool --version 2>/dev/null | head -n1)"
      rc=1
    fi
  done
  # sanity: the capture interface flag must be documented. NOTE: -i cannot
  # be acceptance-probed — an "-i <name> -L" run exits 1 on if_nametoindex()
  # before -L is ever reached, so the documented usage is checked instead.
  if ! hcxdumptool -h 2>&1 | grep -Eq -- '-i <INTERFACE|--interface'; then
    err "hcxdumptool documents neither -i nor --interface — unexpected binary"
    rc=1
  fi
  return "$rc"
}

hcx_channelfix() {
  # hcxdumptool 7.x -c wants channel+band tokens ("1a,6a,11a,36b").
  # Band map: a = 2.4 GHz (ch 1-14), b = 5 GHz (ch 15-196). 6 GHz (c) and
  # 60 GHz (d) channel numbers collide with those ranges, so they must be
  # typed with an explicit suffix. Tokens that already carry a suffix and
  # frequency entries ("-f" style, e.g. 2412) pass through untouched.
  # Diagnostics go to stderr — this function's stdout is command-
  # substituted, so anything on stdout would corrupt the scanlist.
  local in="$1" ch
  local -a parts out
  IFS=',' read -r -a parts <<<"$in"
  for ch in "${parts[@]}"; do
    if [[ "$ch" =~ ^[0-9]+[a-e]$ ]]; then
      out+=("$ch")
    elif [[ "$ch" =~ ^[0-9]+$ ]]; then
      if   (( ch >= 1   && ch <= 14  )); then out+=("${ch}a")
      elif (( ch >= 15  && ch <= 196 )); then out+=("${ch}b")
      else
        warn "channel $ch: band ambiguous (6/60 GHz) — type it with a suffix (e.g. ${ch}c)" >&2
      fi
    else
      warn "ignoring invalid scanlist entry '$ch'" >&2
    fi
  done
  (IFS=,; printf '%s' "${out[*]}")
}

hcx_scanlist_args() {
  # Echo the scanlist flags for the installed binary: 7.x uses -c with
  # channel+band tokens and -F for "all frequencies from the interface";
  # older families had --scanlist. No scanlist + no -F falls back to the
  # tool default (7.x: 1a,6a,11a — 2.4 GHz only, warned).
  local -a args
  if [[ -n "$HCX_SCANLIST" ]]; then
    local sl
    sl=$(hcx_channelfix "$HCX_SCANLIST")
    if [[ -z "$sl" ]]; then
      err "scanlist '$HCX_SCANLIST' has no valid channels — not setting one"
      return 1
    fi
    if hcx_probe_flag "--scanlist=1"; then
      args=(--scanlist "$HCX_SCANLIST")
    else
      args=(-c "$sl")
    fi
  else
    hcx_probe_flag "-F" && args=(-F) || true
  fi
  printf '%s\n' "${args[@]}"
}

#==============================================================================
# 1) Pre-flight
#==============================================================================
fn_preflight() {
  banner
  ok "OS     : $(grep PRETTY_NAME /etc/os-release 2>/dev/null | cut -d'"' -f2)"
  msg "Kernel : $(uname -r)"
  msg "Driver : $DRIVER_MODE"
  if [[ "$DRIVER_MODE" == MIXED* ]]; then
    warn "Mixed driver state — remove the out-of-tree driver and reboot."
  fi
  usb_present "$WIFI_USB_ID" && ok "AWUS1900 present on USB ($WIFI_USB_ID)" \
                               || err "AWUS1900 NOT found on USB"
  usb_present "$GPS_USB_ID"  && ok "UG-353 present on USB ($GPS_USB_ID)" \
                               || warn "UG-353 GPS not on USB (check cable)"
  [[ -n "$WIFI_IF" ]] && ok "WiFi iface : $WIFI_IF" \
                         || warn "No WiFi interface bound to an 8814AU driver yet"
  [[ -e "$GPS_DEV" ]] && ok "GPS device : $GPS_DEV" \
                        || warn "GPS device $GPS_DEV not present"
  local cmd
  for cmd in hcxdumptool hcxnmealog hcxpcapngtool gpspipe bettercap btmgmt iw; do
    command -v "$cmd" >/dev/null 2>&1 && ok "tool : $cmd" \
                                          || warn "tool : $cmd MISSING (menu 2 installs)"
  done
  if command -v hcxdumptool >/dev/null 2>&1; then
    if hcx_verify_passive; then
      ok "passive : all hcxdumptool attack vectors can be pinned off"
    else
      warn "passive : hcxdumptool flag problem — sessions will refuse to start"
    fi
  fi
  systemctl is-active gpsd >/dev/null 2>&1 && ok "gpsd : active" \
                                              || warn "gpsd : not active (menu 4)"
  local f; f=$(gps_fix_mode)
  msg "GPS fix : mode=${f:-none} (2/3 = locked, needed for WiGLE export)"
  msg "Log dir : $LOG_BASE ($(du -sh "$LOG_BASE" 2>/dev/null | cut -f1))"
  msg "Disk free: $(df -h "$LOG_BASE" 2>/dev/null | tail -1 | awk '{print $4" of "$2}')"
  pause_ui
}

#==============================================================================
# 2) Dependencies
#==============================================================================
fn_install_deps() {
  banner
  # --- 1) Base tools FIRST, in their own apt transaction -------------------
  # Everything else (bettercap fallback, driver builds) depends on these.
  # Installing them separately means a single missing package can no longer
  # abort the whole transaction (the v1.2 lesson).
  ok "[1/5] Installing base tools (curl, gnupg, git, apt basics) FIRST..."
  apt-get update
  apt-get install -y \
    curl wget ca-certificates gnupg unzip git software-properties-common \
    usbutils iw rfkill bc python3 \
    gpsd gpsd-clients bluez \
    dkms build-essential libelf-dev \
    "linux-headers-$(uname -r)" \
    || { err "Base tool install failed — check the apt output above."
         pause_ui; return 1; }

  # --- 2) universe repository ----------------------------------------------
  ok "[2/5] Making sure the 'universe' repository is enabled..."
  if command -v add-apt-repository >/dev/null 2>&1; then
    add-apt-repository -y universe || warn "could not toggle universe (may already be on)"
    apt-get update
  fi

  # --- 3) hcx capture engine ---------------------------------------------------
  # hcxdumptool + hcxtools are in Ubuntu universe (26.04 ships 7.0.0/7.1.0).
  # ~0.7 MB installed, no compilation — this replaces the entire Kismet
  # repo/source-build machinery of v1.x that froze low-RAM machines.
  ok "[3/5] Installing hcxdumptool + hcxtools (capture engine)..."
  apt-get install -y hcxdumptool hcxtools \
    || { err "hcx stack install failed — is universe enabled (step 2)?"
         pause_ui; return 1; }
  command -v hcxdumptool >/dev/null 2>&1 \
    && ok "engine : $(hcxdumptool --version 2>/dev/null | head -n1)"
  command -v hcxnmealog >/dev/null 2>&1 \
    && ok "gps    : hcxnmealog (session GPS track, same package)" \
    || warn "gps    : hcxnmealog MISSING — exports will lack coordinates"
  hcx_verify_passive \
    && ok "passive : all attack vectors can be pinned off" \
    || warn "passive : flag probe failed — sessions will refuse to start"

  # --- 4) bettercap ----------------------------------------------------------
  ok "[4/5] Installing bettercap..."
  apt-get install -y bettercap 2>/dev/null || true
  if ! command -v bettercap >/dev/null 2>&1; then
    warn "bettercap not packaged on this release; fetching GitHub release binary..."
    install_bettercap_binary
  fi

  # --- 5) WiFi driver --------------------------------------------------------
  ok "[5/5] WiFi driver check..."
  detect_driver_state
  case "$DRIVER_MODE" in
    "rtw88_8814au (in-kernel)")
      ok "In-kernel rtw88_8814au present — no DKMS build needed."
      ;;
    "8814au (out-of-tree)")
      ok "Out-of-tree 8814au driver already installed."
      ;;
    MIXED*)
      warn "Both rtw88_8814au and 8814au modules found — mixed state."
      warn "Recommended: uninstall the out-of-tree driver, reboot, use in-kernel."
      ;;
    *)
      driver_fallback_offer
      ;;
  esac
  ok "If a driver was installed or blacklisted, REBOOT before wardriving."
  pause_ui
}

install_bettercap_binary() {
  local url tmp
  tmp=$(mktemp -d)
  url=$(curl -sL https://api.github.com/repos/bettercap/bettercap/releases/latest \
        | grep -o 'https://[^"]*linux_amd64[^"]*\.zip' | head -n1)
  if [[ -z "$url" ]]; then
    err "Could not locate bettercap release URL — install manually."
    rm -rf "$tmp"; return 1
  fi
  curl -sL "$url" -o "$tmp/bc.zip"
  unzip -o "$tmp/bc.zip" -d "$tmp"
  install -m 0755 "$tmp"/bettercap /usr/local/bin/bettercap
  rm -rf "$tmp"
  command -v bettercap >/dev/null 2>&1 && ok "bettercap installed to /usr/local/bin"
}

driver_fallback_offer() {
  warn "No 8814AU driver for kernel $(uname -r)."
  msg  "Ubuntu 26.04 (kernel 7.x) should already carry the in-kernel"
  msg  "rtw88_8814au driver. The out-of-tree morrownr/8814au driver"
  msg  "supports kernels 5.4–6.18.x and may NOT build on kernel 7.x."
  confirm "Attempt to clone and build morrownr/8814au anyway?" || return 0
  local dir="/usr/local/src/8814au"
  git clone https://github.com/morrownr/8814au.git "$dir" \
    || { err "git clone failed"; return 1; }
  ( cd "$dir" && ./install-driver.sh )
}

#==============================================================================
# 3) Log path
#==============================================================================
fn_set_logpath() {
  banner
  msg "Current log path: $LOG_BASE"
  read -rp "New log directory [${LOG_BASE}]: " p
  p="${p:-$LOG_BASE}"
  if ! mkdir -p "$p"; then err "Cannot create $p"; pause_ui; return 1; fi
  if ! touch "$p/.write_test" 2>/dev/null; then
    err "$p is not writable"; pause_ui; return 1
  fi
  rm -f "$p/.write_test"
  LOG_BASE="$p"
  save_conf
  ok "Log path set: $LOG_BASE (captures, GPS tracks and exports live here)"
  pause_ui
}

#==============================================================================
# 4) GPS
#==============================================================================
fn_gps_menu() {
  while :; do
    banner
    msg "GPS device: $GPS_DEV  (u-blox 7 via cdc_acm)"
    msg "  1) Show status (gpsd + quick fix test)"
    msg "  2) Configure gpsd for this device and (re)start it"
    msg "  3) Live fix test (25 s)"
    msg "  4) Open cgps live monitor (q to exit)"
    msg "  0) Back"
    read -rp "GPS> " c
    case "$c" in
      1) systemctl is-active gpsd >/dev/null 2>&1 \
           && ok "gpsd active" || warn "gpsd down (option 2)"
         local f; f=$(gps_fix_mode)
         msg "Fix mode: ${f:-none}"
         pause_ui ;;
      2) gps_configure; pause_ui ;;
      3) gps_fix_test; pause_ui ;;
      4) if command -v cgps >/dev/null 2>&1; then cgps; else warn "gpsd-clients missing"; fi ;;
      0) break ;;
      *) ;;
    esac
  done
}

gps_configure() {
  [[ -e "$GPS_DEV" ]] || { err "No GPS device at $GPS_DEV"; return 1; }
  if [[ -f "$GPSD_DEFAULT" ]]; then cp -n "$GPSD_DEFAULT" "${GPSD_DEFAULT}.aptk.bak"; fi
  cat > "$GPSD_DEFAULT" <<EOF
# Managed by AccessPointToolKit
DEVICES="${GPS_DEV}"
USBAUTO="true"
EOF
  systemctl enable gpsd >/dev/null 2>&1
  systemctl restart gpsd
  sleep 2
  if systemctl is-active gpsd >/dev/null 2>&1; then
    ok "gpsd active, reading $GPS_DEV"
  else
    err "gpsd failed to start — check 'journalctl -u gpsd -e'"
  fi
}

gps_fix_test() {
  local m
  msg "Waiting up to 25 s for data (first lock outdoors can take 1–2 min)..."
  m=$(gps_fix_mode)
  case "${m:-}" in
    2|3) ok "GPS fix acquired (mode $m). wiglecsv rows will be populated." ;;
    1)   warn "GPS has data but NO fix yet — puck needs clear sky view." ;;
    *)   err "No data from gpsd — check cable, config, and sky view." ;;
  esac
}

#==============================================================================
# 5) Bluetooth
#==============================================================================
fn_bt_menu() {
  while :; do
    banner
    msg "Bluetooth controllers:"
    list_hci || true
    msg "Selected BT863 controller: ${BT_HCI:-none}"
    msg "EBYTE sniffer: PARKED in v2.0 (was Kismet-only; Sniffle is the"
    msg "               candidate replacement — see README)"
    msg ""
    msg "  1) Power OFF all controllers (kills the internal/default adapter)"
    msg "  2) Select & power ON the Techkey BT863"
    msg "  3) Start BLE survey (bettercap ble.recon, BT863, + GPS track)"
    msg "  0) Back"
    read -rp "BT> " c
    case "$c" in
      1) bt_power_off_all; pause_ui ;;
      2) bt_enable_selected; pause_ui ;;
      3) fn_ble_survey ;;
      0) break ;;
      *) ;;
    esac
  done
}

bt_power_off_all() {
  local h count=0
  for h in /sys/class/bluetooth/hci*; do
    btmgmt -i "${h##*/}" power off >/dev/null 2>&1 || true
    msg "  ${h##*/} powered off"
    count=$((count+1))
  done
  rfkill block bluetooth >/dev/null 2>&1 || true
  (( count > 0 )) && ok "All Bluetooth controllers off." \
                    || warn "No controllers found — nothing to power off."
}

bt_enable_selected() {
  local idx
  rfkill unblock bluetooth >/dev/null 2>&1 || true
  read -rp "hci index of the BT863 (e.g. hci1): " idx
  if [[ ! "$idx" =~ ^hci[0-9]+$ ]]; then
    err "Bad index format"; return 1
  fi
  if [[ ! -d "/sys/class/bluetooth/$idx" ]]; then
    err "No such controller: $idx"; return 1
  fi
  BT_HCI="$idx"
  save_conf
  if btmgmt -i "$idx" power on >/dev/null 2>&1; then
    ok "$idx (Techkey BT863) powered on; all others stay off."
  else
    err "Failed to power on $idx — try 'btmgmt -i $idx power on' manually."
  fi
}

fn_ble_survey() {
  if ! command -v bettercap >/dev/null 2>&1; then
    err "bettercap missing — run menu 2 first"; return 1
  fi
  [[ -n "$BT_HCI" ]] || warn "No BT hci selected; bettercap uses the default controller."
  local m log track ts
  read -rp "Survey duration in minutes [10]: " m
  m="${m:-10}"
  [[ "$m" =~ ^[0-9]+$ ]] || m=10
  mkdir -p "$LOG_BASE"
  ts=$(date +%Y%m%d-%H%M%S)
  log="${LOG_BASE}/ble-survey-${ts}.log"
  track="${LOG_BASE}/gpstrack-${ts}.csv"
  # Parallel GPS track: one "time,lat,lon" line per gpsd TPV fix. The BLE
  # event log and this track share the same timestamp suffix, so export
  # (menu 11 -> WiGLE BLE CSV) can merge them by time.
  if command -v gpspipe >/dev/null 2>&1 && systemctl is-active gpsd >/dev/null 2>&1; then
    ( timeout $((m*60)) gpspipe -w 2>/dev/null \
        | python3 -u -c '
import sys, json
for line in sys.stdin:
    try: d = json.loads(line)
    except Exception: continue
    if d.get("class") == "TPV" and "lat" in d and "lon" in d:
        print("%s,%.6f,%.6f" % (d.get("time", ""), d["lat"], d["lon"]))
' >> "$track" ) &
    ok "GPS track logger started -> $track"
  else
    warn "gpsd/gpspipe not available — BLE sightings will have no coordinates"
  fi
  msg "Scanning BLE advertisements for ${m} min -> $log"
  msg "Each discovered device appears as a ble.device.new event. Ctrl+C stops early."
  # Passive observation of BLE advertisement frames only. The event stream
  # (ble.device.new etc.) is written to the log with timestamps via
  # events.stream.output; the time format is set to include the DATE so the
  # WiGLE BLE export (menu 11 -> 3) can merge each sighting with the nearest
  # GPS fix. The module must be cycled when setting the target
  # (bettercap v2 behavior, see bettercap issue #169).
  timeout $((m*60)) bettercap -no-colors \
    -eval "events.stream off; set events.stream.output ${log}; set events.stream.time.format 2006-01-02 15:04:05; events.stream on; ble.recon on" \
    2>/dev/null
  wait 2>/dev/null || true
  local found
  found=$(grep -c "ble.device" "$log" 2>/dev/null || true)
  found=${found:-0}
  ok "Survey finished. BLE-related events in $log: $found"
  msg "Paired GPS track: $track ($(wc -l < "$track" 2>/dev/null || echo 0) fixes)"
  msg "Last events:"; tail -n 5 "$log" 2>/dev/null | sed 's/^/  /'
}

#==============================================================================
# 6) WiFi adapter
#==============================================================================
fn_wifi_menu() {
  while :; do
    banner
    [[ -n "$WIFI_IF" ]] && msg "Interface: $WIFI_IF" \
                        || warn "AWUS1900 interface not detected (plug it in, then menu 1)"
    iw dev "${WIFI_IF:-wlan99}" info 2>/dev/null | sed 's/^/  /'
    msg ""
    msg "  1) Show full adapter status (iw / ip / driver / modes)"
    msg "  2) Make interface unmanaged by NetworkManager (recommended)"
    msg "  3) Set MONITOR mode"
    msg "  4) Restore MANAGED mode"
    msg "  5) Lock to a fixed channel (advanced; hcxdumptool normally hops)"
    msg "  0) Back"
    read -rp "WiFi> " c
    case "$c" in
      1) wifi_info; pause_ui ;;
      2) nm_unmanage; pause_ui ;;
      3) monitor_on;  pause_ui ;;
      4) monitor_off; pause_ui ;;
      5) wifi_set_channel; pause_ui ;;
      0) break ;;
      *) ;;
    esac
  done
}

wifi_info() {
  detect_wifi_if || warn "no 8814au-bound interface found"
  [[ -n "$WIFI_IF" ]] || return 1
  iw dev "$WIFI_IF" info
  ip -br link show "$WIFI_IF"
  msg "Driver: $(basename "$(readlink -f "/sys/class/net/$WIFI_IF/device/driver")")"
  iw list | grep -A8 'Supported interface modes' | head -10
}

nm_unmanage() {
  [[ -n "$WIFI_IF" ]] || { err "Detect the interface first (menu 1)"; return 1; }
  mkdir -p /etc/NetworkManager/conf.d
  cat > "$NM_UNMANAGED" <<EOF
# Managed by AccessPointToolKit — stop NM from touching the capture adapter
[keyfile]
unmanaged-devices=interface-name:${WIFI_IF}
EOF
  systemctl restart NetworkManager
  ok "$WIFI_IF marked unmanaged; NetworkManager restarted."
}

monitor_on() {
  [[ -n "$WIFI_IF" ]] || { err "No interface"; return 1; }
  ip link set "$WIFI_IF" down
  if iw dev "$WIFI_IF" set type monitor; then
    ok "monitor mode set on $WIFI_IF"
  else
    err "monitor mode failed — driver may not support it (check menu 1)"
  fi
  ip link set "$WIFI_IF" up
}

monitor_off() {
  [[ -n "$WIFI_IF" ]] || return 1
  ip link set "$WIFI_IF" down
  iw dev "$WIFI_IF" set type managed 2>/dev/null || true
  ip link set "$WIFI_IF" up
  ok "$WIFI_IF back in managed mode"
}

wifi_set_channel() {
  [[ -n "$WIFI_IF" ]] || { err "No interface"; return 1; }
  read -rp "Channel or frequency (e.g. 6, 36, 5180): " ch
  if iw dev "$WIFI_IF" set channel "$ch"; then
    ok "channel set: $ch"
  else
    err "failed to set channel"
  fi
}

#==============================================================================
# 7) Capture options (hcx passive engine)
#==============================================================================
fn_capture_menu() {
  while :; do
    banner
    msg "engine   : hcxdumptool ($(hcxdumptool --version 2>/dev/null | head -n1))"
    msg "interface: ${WIFI_IF:-not detected}"
    msg "scanlist : ${HCX_SCANLIST:-<default: hop every channel the adapter supports (-F)>}"
    if (( ${#HCX_PASSIVE_FLAGS[@]} )); then
      msg "attack vectors: FORCED OFF (passive rig) —"
      msg "  ${HCX_PASSIVE_FLAGS[*]}"
    else
      msg "attack vectors: FORCED OFF (passive rig) — flag spellings not"
      msg "  verified yet; run option 3 or menu 8 to resolve them"
    fi
    msg ""
    msg "  1) Set channel scanlist (e.g. 1,6,11 or 1,6,11,36,40,44,48,149)"
    msg "     plain channel numbers get the band suffix auto-added (1a, 36b);"
    msg "     6/60 GHz channels need an explicit suffix (e.g. 5c)"
    msg "  2) Clear scanlist (hop every channel the adapter supports)"
    msg "  3) Verify passive flags against installed hcxdumptool"
    msg "  0) Back"
    read -rp "Capture> " c
    case "$c" in
      1) read -rp "Scanlist: " HCX_SCANLIST
         HCX_SCANLIST="${HCX_SCANLIST// /}"
         save_conf
         ok "HCX_SCANLIST=$HCX_SCANLIST saved" ;;
      2) HCX_SCANLIST=""; save_conf; ok "scanlist cleared — default hopping" ;;
      3) if hcx_verify_passive; then
           ok "All attack vectors can be pinned off — passive-safe."
         else
           warn "Flag probe failed — see messages above."
         fi
         pause_ui ;;
      0) break ;;
      *) ;;
    esac
  done
}

#==============================================================================
# 8/9) Session start & stop
#==============================================================================
# Chain-of-custody style manifest: who, what, where, when, how. A report is
# only defensible if the collection parameters are documented with the data.
write_manifest() {
  local mf="${LOG_BASE}/${SESSION_TITLE}.manifest.txt"
  {
    echo "APTK collection manifest"
    echo "================================"
    echo "session:        $SESSION_TITLE"
    echo "started_utc:    $(date -u '+%Y-%m-%d %H:%M:%S')"
    echo "host:           $(hostname)"
    echo "os:             $(grep PRETTY_NAME /etc/os-release 2>/dev/null | cut -d'"' -f2)"
    echo "kernel:         $(uname -r)"
    echo "wifi_driver:    $DRIVER_MODE"
    echo "wifi_iface:     $WIFI_IF"
    echo "gps_device:     $GPS_DEV"
    echo "bt_hci:         ${BT_HCI:-none}"
    echo "engine:         hcxdumptool $(hcxdumptool --version 2>/dev/null | head -n1)"
    echo "scanlist:       ${HCX_SCANLIST:-<default: all supported channels>}"
    echo "passive_flags:  ${HCX_PASSIVE_FLAGS[*]}"
    echo "gps_track:      ${SESSION_TITLE}.nmea (hcxnmealog, merged at export)"
    echo "scope:          passive capture only — no connect / inject / decrypt"
    echo ""
    echo "--- saved config ($CONF_FILE) ---"
    cat "$CONF_FILE" 2>/dev/null
  } > "$mf"
}

fn_start_session() {
  banner
  if ! command -v hcxdumptool >/dev/null 2>&1; then
    err "hcxdumptool not installed (menu 2)"; pause_ui; return 1
  fi
  if ! hcx_verify_passive; then
    err "Session refused: cannot guarantee passive operation."; pause_ui; return 1
  fi
  if [[ -z "$WIFI_IF" ]]; then
    detect_wifi_if || { err "AWUS1900 interface not detected"; pause_ui; return 1; }
  fi
  usb_present "$WIFI_USB_ID" || warn "AWUS1900 not on lsusb — continuing anyway"
  # hcxdumptool can arm (monitor-mode) the interface itself on capable
  # drivers, but a monitor interface that is already up is one less variable.
  if ! iw dev "$WIFI_IF" info 2>/dev/null | grep -q 'type monitor'; then
    msg "Setting monitor mode on $WIFI_IF first..."
    monitor_on || warn "monitor_on failed — hcxdumptool will try to arm the interface"
  fi
  if systemctl is-active gpsd >/dev/null 2>&1; then
    local f; f=$(gps_fix_mode)
    case "${f:-}" in
      2|3) ok "GPS locked (mode $f)" ;;
      *)   warn "gpsd up but no fix yet — WiGLE export will be empty without a fix" ;;
    esac
  else
    err "gpsd not active — run menu 4 first (wardriving without GPS is pointless)"
    pause_ui; return 1
  fi

  mkdir -p "$LOG_BASE" "$PID_DIR"
  SESSION_TITLE="aptk-$(date +%Y%m%d-%H%M%S)"
  SESSION_PCAPNG="${LOG_BASE}/${SESSION_TITLE}.pcapng"
  write_manifest

  # Parallel GPS track. hcxdumptool 7.x has no GPS flags; the companion
  # hcxnmealog (same package) reads gpsd (127.0.0.1:2947, NMEA watch
  # mode) and writes a time-stamped NMEA 0183 track. Exports feed it to
  # hcxpcapngtool --nmea-in so WiGLE rows get coordinates.
  local nmea_log="${LOG_BASE}/${SESSION_TITLE}.nmea"
  if command -v hcxnmealog >/dev/null 2>&1; then
    ( nohup hcxnmealog -d gpsd -n "$nmea_log" \
        > "${LOG_BASE}/${SESSION_TITLE}.gps.log" 2>&1 & \
      echo $! > "${PID_DIR}/hcxnmealog.pid" )
    ok "hcxnmealog GPS track -> $nmea_log"
  else
    warn "hcxnmealog missing (hcxdumptool pkg) — exports will lack coordinates"
  fi

  # Assemble the passive capture command line (probed flags only).
  local -a args=(-i "$WIFI_IF" -w "$SESSION_PCAPNG")
  local extra
  while IFS= read -r extra; do
    [[ -n "$extra" ]] && args+=("$extra")
  done < <(hcx_scanlist_args)
  args+=("${HCX_PASSIVE_FLAGS[@]}")

  msg "Starting hcxdumptool as '${SESSION_TITLE}' (passive)..."
  msg " cmdline: hcxdumptool ${args[*]}"
  ( nohup hcxdumptool "${args[@]}" \
      > "${LOG_BASE}/${SESSION_TITLE}.console.log" 2>&1 & \
    echo $! > "${PID_DIR}/hcxdumptool.pid" )
  HCX_PID=$(cat "${PID_DIR}/hcxdumptool.pid" 2>/dev/null || echo "")
  sleep 4
  if hcx_running; then
    ok "hcxdumptool running (PID $HCX_PID)"
    msg " Capture   : $SESSION_PCAPNG"
    msg " GPS track : ${nmea_log} (merge at export time)"
    msg " Console log: ${LOG_BASE}/${SESSION_TITLE}.console.log"
    msg " Manifest   : ${LOG_BASE}/${SESSION_TITLE}.manifest.txt"
    msg " Stop with menu 9; export with menu 11."
  else
    err "hcxdumptool died at startup. Last console lines:"
    tail -n 25 "${LOG_BASE}/${SESSION_TITLE}.console.log" 2>/dev/null
  fi
  pause_ui
}

stop_session_core() {
  if ! hcx_running; then msg "No active session."; return 0; fi
  kill -INT "$HCX_PID" 2>/dev/null || kill "$HCX_PID" 2>/dev/null || true
  local i
  for i in $(seq 1 15); do
    kill -0 "$HCX_PID" 2>/dev/null || break
    sleep 1
  done
  if kill -0 "$HCX_PID" 2>/dev/null; then
    warn "Still running; sending TERM"
    kill -TERM "$HCX_PID" 2>/dev/null || true
    sleep 3
  fi
  ok "Session stopped."
  local npid
  npid=$(cat "${PID_DIR}/hcxnmealog.pid" 2>/dev/null || true)
  if [[ -n "$npid" ]] && kill -0 "$npid" 2>/dev/null; then
    kill -INT "$npid" 2>/dev/null || true
    sleep 1
    kill -0 "$npid" 2>/dev/null && kill -TERM "$npid" 2>/dev/null || true
    ok "hcxnmealog GPS logger stopped"
  fi
  rm -f "${PID_DIR}/hcxnmealog.pid"
  if [[ -n "${SESSION_TITLE:-}" && -f "${LOG_BASE}/${SESSION_TITLE}.manifest.txt" ]]; then
    echo "stopped_utc:    $(date -u '+%Y-%m-%d %H:%M:%S')" >> "${LOG_BASE}/${SESSION_TITLE}.manifest.txt"
  fi
  HCX_PID=""
  rm -f "${PID_DIR}/hcxdumptool.pid"
}

fn_stop_session() {
  banner
  stop_session_core
  if [[ -n "$WIFI_IF" ]]; then
    confirm "Restore managed mode on $WIFI_IF now?" && monitor_off
  fi
  pause_ui
}

#==============================================================================
# 10) Status
#==============================================================================
fn_status() {
  banner
  if hcx_running; then ok "hcxdumptool: running (PID $HCX_PID)"
                    else warn "hcxdumptool: not running"; fi
  if [[ -n "${SESSION_PCAPNG:-}" && -e "$SESSION_PCAPNG" ]]; then
    msg "pcapng     : $SESSION_PCAPNG ($(du -h "$SESSION_PCAPNG" 2>/dev/null | cut -f1))"
  else
    msg "pcapng     : (none from this shell — see log dir)"
  fi
  if pgrep -x bettercap >/dev/null 2>&1; then ok "bettercap: running"
                                          else msg "bettercap: idle"; fi
  if systemctl is-active gpsd >/dev/null 2>&1; then msg "gpsd     : active"
                                                else warn "gpsd     : down"; fi
  local f; f=$(gps_fix_mode)
  msg "GPS fix  : mode=${f:-none}"
  if [[ -n "$WIFI_IF" ]]; then
    iw dev "$WIFI_IF" info 2>/dev/null | sed 's/^/  /'
  fi
  msg "Log dir  : $LOG_BASE ($(du -sh "$LOG_BASE" 2>/dev/null | cut -f1))"
  df -h "$LOG_BASE" 2>/dev/null | tail -1 | sed 's/^/  /'
  msg "Newest files:"
  ls -lt "$LOG_BASE" 2>/dev/null | head -6 | sed 's/^/  /'
  pause_ui
}

#==============================================================================
# 11) Analyze & export — hcxtools pipeline (pcapng -> csv -> WiGLE/KML)
#==============================================================================

# WiGLE "pre-header" (first line of a wiglecsv) + column header. WiGLE parses
# the leading format token; the appRelease/model fields are informational.
WIGLE_WIFI_PRE="WigleWifi-1.4,appRelease=APTK-${VERSION},model=APTK,release=${VERSION},device=hcxdumptool,display=hcxdumptool,board=hcx,brand=hcx"
WIGLE_BLE_PRE="WigleWifi-1.4,appRelease=APTK-${VERSION},model=APTK,release=${VERSION},device=bettercap,display=bettercap,board=btusb,brand=Techkey"
WIGLE_COLS="MAC,SSID,AuthMode,FirstSeen,Channel,RSSI,CurrentLatitude,CurrentLongitude,AltitudeMeters,AccuracyMeters,Type"

fn_export_menu() {
  while :; do
    banner
    local f n_pcap=0 n_ble=0 n_gps=0 n_wigle=0
    for f in "$LOG_BASE"/*.pcapng; do n_pcap=$((n_pcap+1)); done
    for f in "$LOG_BASE"/ble-survey-*.log; do n_ble=$((n_ble+1)); done
    for f in "$LOG_BASE"/gpstrack-*.csv; do n_gps=$((n_gps+1)); done
    for f in "$LOG_BASE"/*.wigle.csv; do n_wigle=$((n_wigle+1)); done
    msg "Capture artifacts in $LOG_BASE:"
    msg "  pcapng captures : ${n_pcap}    BLE survey logs : ${n_ble}"
    msg "  GPS tracks      : ${n_gps}    WiGLE CSVs      : ${n_wigle}"
    msg ""
    msg "  1) Session summary report  (hcxpcapngtool on newest capture)"
    msg "  2) WiGLE WiFi CSV  (pcapng -> WigleWifi-1.4)"
    msg "  3) WiGLE BLE CSV   (BT863 survey logs + GPS track)"
    msg "  4) KML export      (WiGLE CSV -> Google Earth)"
    msg "  5) Privacy: WiGLE CSV with exclusion zone (scrub near home)"
    msg "  0) Back"
    read -rp "Export> " c
    case "$c" in
      1) fn_report ;;
      2) fn_export_wigle_wifi ;;
      3) fn_export_wigle_ble ;;
      4) fn_export_kml ;;
      5) fn_privacy_exclusion ;;
      0) break ;;
      *) ;;
    esac
  done
}

#------------------------------------------------------------------------------
# 11a) Session summary — hcxpcapngtool stdout statistics on the newest
#      capture, plus per-AP stats from --csv. In passive mode the PMKID and
#      EAPOL counts in the tool output are expected to be 0 — APTK never
#      sends frames to provoke handshakes.
#------------------------------------------------------------------------------
fn_report() {
  banner
  if ! command -v hcxpcapngtool >/dev/null 2>&1; then
    err "hcxpcapngtool not installed — run menu 2 first"; pause_ui; return 1
  fi
  local f rep tmp csv
  f=$(ls -t "$LOG_BASE"/*.pcapng 2>/dev/null | head -n1)
  if [[ -z "$f" || ! -e "$f" ]]; then
    warn "No .pcapng captures in $LOG_BASE yet."
    msg "Start a session first (menu 8)."; pause_ui; return 1
  fi
  rep="${f%.pcapng}.report.txt"
  msg "Analyzing $(basename "$f")  ->  $(basename "$rep")"
  echo ""
  {
    echo "APTK session summary"
    echo "source    : $(basename "$f")"
    echo "generated : $(date -u '+%Y-%m-%d %H:%M:%S') UTC"
    echo ""
    hcxpcapngtool "$f" 2>/dev/null
  } | tee "$rep"
  # --- per-AP statistics from --csv (unique APs, channels, GPS coverage) ---
  tmp=$(mktemp)
  local nmea="${f%.pcapng}.nmea" repok=0
  if [[ -s "$nmea" ]]; then
    hcxpcapngtool --nmea-in "$nmea" "$f" --csv "$tmp" >/dev/null 2>&1 && repok=1
  fi
  if (( ! repok )); then
    hcxpcapngtool "$f" --csv "$tmp" >/dev/null 2>&1 && repok=1
  fi
  if (( repok )) && [[ -s "$tmp" ]]; then
    echo ""
    python3 - "$tmp" <<'PYEOF' | tee -a "$rep"
import csv, sys, collections
rows = list(csv.reader(open(sys.argv[1], newline='', errors='replace'), delimiter='\t'))
print("[ AP statistics (hcxpcapngtool --csv) ]")
if not rows or len(rows[0]) < 21:
    print("  unexpected hcxpcapngtool CSV layout — statistics skipped")
    sys.exit(0)
aps = set()
chan = collections.Counter()
gps_rows = 0
for r in rows:
    aps.add(r[2])
    try:
        lat = float(r[14]); lon = float(r[15])
        if (lat, lon) != (0.0, 0.0):
            gps_rows += 1
    except ValueError:
        pass
    try:
        chan[int(r[8])] += 1
    except ValueError:
        pass
total = len(rows)
pct = 100 * gps_rows // total if total else 0
print(f"  beacon rows: {total}   unique APs: {len(aps)}")
print(f"  rows with GPS: {gps_rows} ({pct}%)")
print("  channel histogram: " + (", ".join(
    f"{k} MHz:{v}" for k, v in sorted(chan.items())) or "(none)"))
if gps_rows == 0:
    print("  NOTE: no GPS-tagged rows — run sessions with gpsd active (menu 4)")
    print("        so hcxdumptool embeds coordinates in the capture.")
PYEOF
  else
    echo "" | tee -a "$rep"
    warn "hcxpcapngtool --csv produced no rows (empty capture?)."
  fi
  rm -f "$tmp"
  csv="${f%.pcapng}.wigle.csv"
  if [[ -e "$csv" ]]; then
    echo ""
    fn_wifi_security_stats "$csv" | tee -a "$rep"
  else
    msg "Tip: run option 2 (WiGLE CSV) on this capture, then re-run the"
    msg "     report to add the Wi-Fi security breakdown."
  fi
  ok "Report saved: $rep"
  pause_ui
}

#------------------------------------------------------------------------------
# 11b) Wi-Fi security breakdown from a wiglecsv (AuthMode classification,
#      2.4 vs 5 GHz split, hidden/cloaked SSID count). Real CSV parsing via
#      python3 — quoted SSIDs containing commas are handled correctly.
#------------------------------------------------------------------------------
fn_wifi_security_stats() {
  command -v python3 >/dev/null 2>&1 || { warn "python3 needed for the security breakdown"; return 1; }
  python3 - "$1" <<'PYEOF'
import csv, sys, collections
path = sys.argv[1]
sec = collections.Counter(); band = collections.Counter()
total = 0; hidden = 0
with open(path, newline='', errors='replace') as f:
    if not f.readline().startswith("WigleWifi"):
        f.seek(0)                      # file has no pre-header line
    for row in csv.DictReader(f):
        if (row.get("Type") or "WIFI").upper() != "WIFI":
            continue                   # skip BLE / other radio rows
        auth = row.get("AuthMode") or ""
        total += 1
        if   "WPA3" in auth or "SAE" in auth: sec["WPA3/SAE"] += 1
        elif "WPA2" in auth: sec["WPA2"] += 1
        elif "WPA1" in auth or "WPA]" in auth: sec["WPA"] += 1
        elif "WEP"  in auth: sec["WEP"] += 1
        else:                sec["OPEN/other"] += 1
        try: ch = int(row.get("Channel") or 0)
        except ValueError: ch = 0
        band["2.4 GHz (ch 1-14)" if 0 < ch <= 14 else "5/6 GHz"] += 1
        if not (row.get("SSID") or "").strip():
            hidden += 1
print("[ Wi-Fi security breakdown (wiglecsv) ]")
print(f"total AP rows: {total}   hidden/cloaked SSIDs: {hidden}")
for k in ("WPA3/SAE", "WPA2", "WPA", "WEP", "OPEN/other"):
    print(f"  {k:<12} {sec[k]:>6}")
for k in ("2.4 GHz (ch 1-14)", "5/6 GHz"):
    print(f"  {k:<18} {band[k]:>6}")
PYEOF
}

#------------------------------------------------------------------------------
# 11c) WiGLE WiFi CSV — hcxpcapngtool --csv to WigleWifi-1.4. Column layout
#      verified against hcxpcapngtool.c writecsv() (21 tab-separated fields):
#      date time mac essid auth cipher akm country channel rssi
#      lat_raw N/S lon_raw E/W lat_deg lon_deg fix sats hdop altitude unit.
#      The hemisphere chars sit at fields 12 (N/S, for latitude) and
#      14 (E/W, for longitude) and are applied here — hcxpcapngtool's own
#      sign logic in the source swaps the two flags. One row per AP, first
#      sighting wins.
#------------------------------------------------------------------------------
fn_export_wigle_wifi() {
  banner
  if ! command -v hcxpcapngtool >/dev/null 2>&1; then
    err "hcxpcapngtool not installed — run menu 2 first"; pause_ui; return 1
  fi
  local f out tmp rc=0 any=0
  for f in "$LOG_BASE"/*.pcapng; do any=1; break; done
  if (( any == 0 )); then
    warn "No .pcapng captures in $LOG_BASE yet."
    msg "Start a session first (menu 8)."; pause_ui; return 1
  fi
  for f in "$LOG_BASE"/*.pcapng; do
    out="${f%.pcapng}.wigle.csv"
    tmp=$(mktemp)
    msg "Converting $(basename "$f") ..."
    # Merge the session's hcxnmealog GPS track (--nmea-in) so rows get
    # coordinates; plain conversion is the fallback for captures without
    # a .nmea track or an older hcxpcapngtool.
    local nmea="${f%.pcapng}.nmea" csvok=0
    if [[ -s "$nmea" ]]; then
      hcxpcapngtool --nmea-in "$nmea" "$f" --csv "$tmp" >/dev/null 2>&1 && csvok=1
      (( csvok )) || warn "  --nmea-in merge failed — retrying without GPS track"
    else
      warn "  no GPS track ($(basename "$nmea")) — rows export without coordinates"
    fi
    (( csvok )) || { hcxpcapngtool "$f" --csv "$tmp" >/dev/null 2>&1 && csvok=1; }
    (( csvok )) || { err "  hcxpcapngtool failed on $(basename "$f")"; rc=1; rm -f "$tmp"; continue; }
    python3 - "$tmp" "$out" "$WIGLE_WIFI_PRE" "$WIGLE_COLS" <<'PYEOF' || rc=1
import csv, sys
src, dst, pre, cols = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
out = []
seen = set()
with open(src, newline='', errors='replace') as fh:
    for r in csv.reader(fh, delimiter='\t'):
        if len(r) < 21:
            print("  ERROR: unexpected hcxpcapngtool CSV layout — "
                  "layout changed?"); sys.exit(1)
        mac = r[2]
        if mac in seen:
            continue                    # first sighting wins
        seen.add(mac)
        auth = (r[4] + r[5] + r[6]) or "OPEN"
        auth = "[ESS]" if auth == "OPEN" else auth + "[ESS]"
        try:
            lat = float(r[14]); lon = float(r[15])
        except ValueError:
            lat = lon = 0.0
        if r[11] == "S" and lat > 0: lat = -lat   # N/S flag, field 12
        if r[13] == "W" and lon > 0: lon = -lon   # E/W flag, field 14
        try:
            alt = float(r[19])
        except ValueError:
            alt = 0.0
        out.append([mac, r[3], auth, f"{r[0]} {r[1]}", r[8], r[9],
                    f"{lat:.6f}", f"{lon:.6f}", f"{alt:.1f}", "0", "WIFI"])
if not out:
    print("  no AP rows extracted (empty capture or no beacons)")
    sys.exit(1)
with open(dst, "w", newline='') as fh:
    fh.write(pre + "\n" + cols + "\n")
    csv.writer(fh).writerows(out)
located = sum(1 for row in out if row[6] != "0.000000" or row[7] != "0.000000")
print(f"  {len(out)} unique APs written ({located} with GPS)")
if located == 0:
    print("  WARNING: no GPS-tagged rows — WiGLE maps only located networks")
PYEOF
    [[ -s "$out" ]] && ok "  -> $(basename "$out")" || rc=1
    rm -f "$tmp"
  done
  if (( rc == 0 )); then ok "WiGLE WiFi CSVs written to $LOG_BASE"
                      else warn "Some conversions failed."; fi
  pause_ui
}

#------------------------------------------------------------------------------
# 11d) WiGLE BLE CSV — merges bettercap BLE survey logs with the parallel
#      GPS track recorded during the survey (matched by timestamp suffix).
#      bettercap streams "ble.device.new" events as
#        [YYYY-MM-DD HH:MM:SS] [ble.device.new] new BLE device <name>
#        detected as <mac> (<vendor>) <rssi> dBm.
#      (fn_ble_survey sets events.stream.time.format to include the date.)
#      Event times are local wall clock; the GPS track stores UTC gpsd
#      time — both are converted to epoch before the nearest-fix merge
#      (10 s tolerance). Tolerant parser: ANSI color codes are stripped,
#      name/vendor/rssi are optional fields.
#------------------------------------------------------------------------------
fn_export_wigle_ble() {
  banner
  local log out track suffix n=0 rc=0
  for log in "$LOG_BASE"/ble-survey-*.log; do n=$((n+1)); done
  if (( n == 0 )); then
    warn "No BLE survey logs (ble-survey-*.log) in $LOG_BASE yet."
    msg "Run menu 5 -> BLE survey first."; pause_ui; return 1
  fi
  for log in "$LOG_BASE"/ble-survey-*.log; do
    out="${log%.log}.wigle.csv"
    suffix="${log##*ble-survey-}"; suffix="${suffix%.log}"
    track="${LOG_BASE}/gpstrack-${suffix}.csv"
    [[ -e "$track" ]] || {
      warn "No GPS track for $(basename "$log") — rows export without coordinates"
      track=""
    }
    msg "Parsing $(basename "$log") ..."
    python3 - "$log" "$track" "$out" "$WIGLE_BLE_PRE" "$WIGLE_COLS" <<'PYEOF' || rc=1
import csv, re, sys, time, calendar
from datetime import datetime

logpath, trackpath, outpath, pre, cols = (sys.argv[i] for i in range(1, 6))
ansi = re.compile(r"\x1b\[[0-9;]*m")
re_full_ts  = re.compile(r"\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\]")
re_timeonly = re.compile(r"\[(\d{2}:\d{2}:\d{2})\]")
re_mac  = re.compile(r"detected as ((?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2})")
re_name = re.compile(r"new BLE device\s*(.*?)\s+detected as")
re_rssi = re.compile(r"(-?\d+) dBm")

def parse_local(ts):                # bettercap logs local wall time
    try:
        return time.mktime(time.strptime(ts, "%Y-%m-%d %H:%M:%S"))
    except ValueError:
        return None

def parse_gpsd(ts):                 # gpsd TPV time is UTC ISO-8601
    if not ts:
        return None
    ts = ts.strip()
    if ts.endswith("Z"):
        ts = ts[:-1]
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S"):
        try:
            return calendar.timegm(
                datetime.strptime(ts, fmt).timetuple())
        except ValueError:
            continue
    return None

# fallback date for time-only timestamps: session start from the filename
m = re.search(r"ble-survey-(\d{8})-\d{6}", logpath)
file_date = (f"{m.group(1)[:4]}-{m.group(1)[4:6]}-{m.group(1)[6:]}"
             if m else "1970-01-01")

tracks = []
if trackpath:
    try:
        with open(trackpath, newline='', errors='replace') as fh:
            for row in csv.reader(fh):
                if len(row) < 3:
                    continue
                t = parse_gpsd(row[0])
                if t is None:
                    continue
                try:
                    tracks.append((t, float(row[1]), float(row[2])))
                except ValueError:
                    pass
    except OSError:
        pass

def nearest_gps(t):
    if not tracks:
        return 0.0, 0.0
    t0, lat, lon = min(tracks, key=lambda p: abs(p[0] - t))
    return (lat, lon) if abs(t0 - t) <= 10 else (0.0, 0.0)

devices = {}
order = []
with open(logpath, errors='replace') as fh:
    for line in fh:
        line = ansi.sub("", line)
        if "ble.device.new" not in line:
            continue
        m = re_mac.search(line)
        if not m:
            continue
        mac = m.group(1).lower()
        if mac in devices:
            continue                    # first sighting wins
        tm = re_full_ts.search(line)
        if tm:
            seen = tm.group(1)
        else:
            tm2 = re_timeonly.search(line)
            seen = f"{file_date} {tm2.group(1)}" if tm2 else ""
        nm = re_name.search(line)
        rs = re_rssi.search(line)
        devices[mac] = [mac, (nm.group(1) if nm else ""), "[BLE]", seen,
                        "0", (rs.group(1) if rs else "0"),
                        "0.000000", "0.000000", "0.0", "0", "BLE"]
        order.append(mac)

rows = []
for mac in order:
    d = devices[mac]
    t = parse_local(d[3]) if d[3] else None
    lat, lon = nearest_gps(t) if t is not None else (0.0, 0.0)
    d[6], d[7] = f"{lat:.6f}", f"{lon:.6f}"
    rows.append(d)

if not rows:
    print("  no ble.device.new lines found — survey saw no BLE devices")
    sys.exit(1)
with open(outpath, "w", newline='') as fh:
    fh.write(pre + "\n" + cols + "\n")
    csv.writer(fh).writerows(rows)
located = sum(1 for r in rows if r[6] != "0.000000" or r[7] != "0.000000")
print(f"  {len(rows)} unique BLE devices written ({located} with GPS)")
if located == 0:
    print("  WARNING: no GPS-tagged rows — WiGLE maps only located networks")
PYEOF
    [[ -s "$out" ]] && ok "  -> $(basename "$out")" || rc=1
  done
  if (( rc == 0 )); then ok "WiGLE BLE CSVs written to $LOG_BASE"
                      else warn "Some conversions failed."; fi
  pause_ui
}

#------------------------------------------------------------------------------
# 11e) KML export — placemarks from any WiGLE CSV (WiFi or BLE). Rows
#      without coordinates are skipped; Google Earth plots only located
#      observations anyway.
#------------------------------------------------------------------------------
fn_export_kml() {
  banner
  local f out n=0 rc=0
  for f in "$LOG_BASE"/*.wigle.csv; do n=$((n+1)); done
  if (( n == 0 )); then
    warn "No WiGLE CSVs (*.wigle.csv) in $LOG_BASE yet."
    msg "Run option 2 or 3 first."; pause_ui; return 1
  fi
  for f in "$LOG_BASE"/*.wigle.csv; do
    out="${f%.wigle.csv}.kml"
    msg "Converting $(basename "$f") ..."
    python3 - "$f" "$out" <<'PYEOF' || rc=1
import csv, sys
from xml.sax.saxutils import escape
src, dst = sys.argv[1], sys.argv[2]
with open(src, errors='replace') as fh:
    lines = fh.read().splitlines()
data = None
for i, l in enumerate(lines):
    if l.startswith("MAC,SSID,"):
        data = lines[i + 1:]
        break
if data is None:
    print("  no WiGLE column header found — not a wigle CSV"); sys.exit(1)
placemarks = []
for row in csv.reader(data):
    if len(row) < 11:
        continue
    mac, ssid, auth, seen, ch, rssi, lat, lon, alt = row[:9]
    typ = row[10] if len(row) > 10 else "WIFI"
    try:
        lat, lon = float(lat), float(lon)
        alt = float(alt or 0)
    except ValueError:
        continue
    if lat == 0 and lon == 0:
        continue
    name = escape(ssid or mac)
    desc = escape(f"MAC {mac} | {auth} | first seen {seen} | "
                  f"ch {ch} | {rssi} dBm | {typ}")
    placemarks.append(
        "  <Placemark>\n"
        f"    <name>{name}</name>\n"
        f"    <description>{desc}</description>\n"
        f"    <Point><coordinates>{lon:.6f},{lat:.6f},{alt:.1f}"
        "</coordinates></Point>\n"
        "  </Placemark>\n")
if not placemarks:
    print("  no located rows — nothing to plot"); sys.exit(1)
with open(dst, "w") as fh:
    fh.write('<?xml version="1.0" encoding="UTF-8"?>\n'
             '<kml xmlns="http://www.opengis.net/kml/2.2">\n<Document>\n'
             + "".join(placemarks) + '</Document>\n</kml>\n')
print(f"  {len(placemarks)} located placemarks written")
PYEOF
    [[ -s "$out" ]] && ok "  -> $(basename "$out")" || rc=1
  done
  if (( rc == 0 )); then ok "KML files written to $LOG_BASE"
                      else warn "Some conversions failed."; fi
  pause_ui
}

#------------------------------------------------------------------------------
# 11f) Privacy: WiGLE CSV with an exclusion zone. Drops observations within
#      a radius of a sensitive point (e.g. your home) — haversine distance,
#      python3, writes <name>.scrubbed.wigle.csv next to each source file.
#      Unlocated rows (no GPS) are kept — they cannot reveal position.
#------------------------------------------------------------------------------
fn_privacy_exclusion() {
  banner
  local f out n=0 lat lon rad
  for f in "$LOG_BASE"/*.wigle.csv; do n=$((n+1)); done
  if (( n == 0 )); then
    warn "No WiGLE CSVs (*.wigle.csv) in $LOG_BASE yet."
    msg "Run option 2 or 3 first."; pause_ui; return 1
  fi
  msg "Copy WiGLE CSVs but drop observations near a sensitive location."
  read -rp "Latitude  (e.g. 41.1234): " lat
  read -rp "Longitude (e.g. -73.9876): " lon
  read -rp "Radius in meters (e.g. 200): " rad
  if [[ ! "$lat" =~ ^-?[0-9]+\.?[0-9]*$ || ! "$lon" =~ ^-?[0-9]+\.?[0-9]*$ || ! "$rad" =~ ^[0-9]+\.?[0-9]*$ ]]; then
    err "Invalid coordinates or radius"; pause_ui; return 1
  fi
  for f in "$LOG_BASE"/*.wigle.csv; do
    [[ "$f" == *.scrubbed.wigle.csv ]] && continue   # do not re-scrub
    out="${f%.wigle.csv}.scrubbed.wigle.csv"
    msg "Scrubbing $(basename "$f") (excluding ${rad} m around ${lat},${lon})"
    python3 - "$f" "$out" "$lat" "$lon" "$rad" <<'PYEOF' || true
import csv, math, sys
src, dst = sys.argv[1], sys.argv[2]
lat0, lon0, rad = float(sys.argv[3]), float(sys.argv[4]), float(sys.argv[5])
with open(src, errors='replace') as fh:
    lines = fh.read().splitlines()
pre = lines[0] if lines and lines[0].startswith("WigleWifi") else ""
data = None
for i, l in enumerate(lines):
    if l.startswith("MAC,SSID,"):
        data = lines[i + 1:]
        break
if data is None:
    print("  no WiGLE column header found — skipped"); sys.exit(1)
def hav(lat, lon):
    R = 6371000.0
    p1, p2 = math.radians(lat0), math.radians(lat)
    dp = p2 - p1
    dl = math.radians(lon - lon0)
    a = (math.sin(dp / 2) ** 2
         + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2)
    return 2 * R * math.asin(math.sqrt(a))
kept, dropped = [], 0
for row in csv.reader(data):
    if len(row) < 11:
        continue
    try:
        lat, lon = float(row[6]), float(row[7])
        if (lat, lon) != (0.0, 0.0) and hav(lat, lon) <= rad:
            dropped += 1
            continue
    except ValueError:
        pass
    kept.append(row)
if pre:
    with open(dst, "w", newline='') as fh:
        fh.write(pre + "\n")
else:
    with open(dst, "w", newline='') as fh:
        pass
with open(dst, "a", newline='') as fh:
    fh.write("MAC,SSID,AuthMode,FirstSeen,Channel,RSSI,"
             "CurrentLatitude,CurrentLongitude,AltitudeMeters,"
             "AccuracyMeters,Type\n")
    csv.writer(fh).writerows(kept)
print(f"  {dropped} rows inside {rad:.0f} m dropped, {len(kept)} kept")
PYEOF
    ok "  -> $(basename "$out")"
  done
  warn "Review the scrubbed files before uploading — WiGLE has no undo."
  pause_ui
}


#==============================================================================
# 12) Cleanup & restore
#==============================================================================
fn_cleanup() {
  banner
  if hcx_running; then
    confirm "hcxdumptool session is running. Stop it now?" && stop_session_core
  fi
  if pgrep -x bettercap >/dev/null 2>&1; then
    confirm "bettercap is running. Kill it?" && pkill -x bettercap
  fi
  if [[ -n "$WIFI_IF" ]]; then
    confirm "Restore managed mode on $WIFI_IF?" && monitor_off
  fi
  if ls /sys/class/bluetooth/hci* >/dev/null 2>&1; then
    if confirm "Power all Bluetooth controllers back on?"; then
      rfkill unblock bluetooth >/dev/null 2>&1 || true
      local h
      for h in /sys/class/bluetooth/hci*; do
        btmgmt -i "${h##*/}" power on >/dev/null 2>&1 || true
      done
      ok "Bluetooth controllers re-enabled."
    fi
  fi
  confirm "Stop gpsd?" && systemctl stop gpsd
  ok "Cleanup done."
  pause_ui
}

#==============================================================================
# Main
#==============================================================================
main() {
  if [[ ${EUID} -ne 0 ]]; then
    if command -v sudo >/dev/null 2>&1; then
      exec sudo -E bash "$0" "$@"
    else
      echo "AccessPointToolKit must run as root."; exit 1
    fi
  fi

  init_colors
  load_conf
  detect_driver_state
  detect_wifi_if || true
  detect_gps_dev || true
  mkdir -p "$PID_DIR"

  trap 'warn "Exiting. hcxdumptool keeps running under nohup — menu 9/12 stops it."' EXIT

  local choice
  while :; do
    draw_menu
    read -r choice
    case "$choice" in
      1)  fn_preflight ;;
      2)  fn_install_deps ;;
      3)  fn_set_logpath ;;
      4)  fn_gps_menu ;;
      5)  fn_bt_menu ;;
      6)  fn_wifi_menu ;;
      7)  fn_capture_menu ;;
      8)  fn_start_session ;;
      9)  fn_stop_session ;;
      10) fn_status ;;
      11) fn_export_menu ;;
      12) fn_cleanup ;;
      q|Q) confirm "Quit AccessPointToolKit?" && break ;;
      *)  ;;
    esac
  done
  clear
  print_logo
  ok "APTK signing off — drive safe, map responsibly."
}

main "$@"

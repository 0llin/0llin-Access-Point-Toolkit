#!/usr/bin/env bash
#==============================================================================
# AccessPointToolKit-Active.sh — "APTK-Active"
# A traditional ACTIVE wardriving scanner: the counterpart to the passive
# Kismet rig in AccessPointToolKit.sh. Save as AccessPointToolKit-Active.sh.
#
# Methodology difference (the point of this tool):
#   PASSIVE (APTK)     : monitor mode, listens only to frames already on the
#                        air (beacons/probe responses emitted by other
#                        clients' traffic). Zero RF emission by you.
#   ACTIVE (this tool) : managed mode, repeatedly triggers the ordinary
#                        client scan (iw dev IFACE scan) — broadcast probe
#                        requests on each channel. APs answer with probe
#                        responses, so hidden/cloaked SSIDs often resolve.
#                        This is NetStumbler-era "traditional" wardriving.
#
# Hardware profile (same rig as APTK):
#   WiFi : Alfa AWUS1900  — RTL8814AU, USB 0bda:8813, rtw88_8814au driver.
#          Runs in MANAGED mode here (probe scans need it; monitor mode
#          would make this passive again).
#   GPS  : VFAN UG-353    — u-blox 7, USB 1546:01a7, cdc_acm /dev/ttyACM0,
#          feeds gpsd on localhost:2947.
#
# Scope & ethics: ACTIVE RF EMISSION. The ONLY frames this script
# transmits are standard broadcast probe requests — identical to what any
# phone or laptop sends while scanning for networks. It does NOT associate
# with, authenticate to, inject traffic into, capture handshakes from, or
# decrypt any network. Probe requests can be logged by APs; transmissions
# are regulated (FCC Part 15 in the US, or your local equivalent). Stay
# within standard client behavior, keep the survey inside the course
# scope, and get written instructor sign-off for any off-campus runs.
#
# Output: session logs land in /var/log/aptk-active/
#   *.aplist    pipe-separated master list, one line per BSSID:
#     bssid|ssid|security|cipher|channel|freq_mhz|best_signal_dbm|
#     first_seen_utc|last_seen_utc|lat|lon|alt|hits|hidden
#   *.wigle.csv WiGLE-compatible export (same columns as the passive rig,
#     so datasets from both tools can be compared directly)
#   *.report.txt session summary report
#   *.daemon.log background scanner output
#
# Requires: iw, gpsd, gpsd-clients, python3, usbutils, rfkill (menu 2).
# No Kismet, no bettercap — the active rig is deliberately minimal.
#==============================================================================
set -u
shopt -s nullglob

VERSION="1.0"

CONF_FILE="/etc/aptk-active.conf"
GPSD_DEFAULT="/etc/default/gpsd"
NM_UNMANAGED="/etc/NetworkManager/conf.d/99-aptk-active.conf"
RUN_DIR="/run/aptk-active"
LOG_BASE="/var/log/aptk-active"
WIFI_USB_ID="0bda:8813"       # Alfa AWUS1900 (RTL8814AU)
GPS_USB_ID="1546:01a7"        # VFAN UG-353 (u-blox 7)

#------------------------------------------------------------------------------
# Persisted settings
#------------------------------------------------------------------------------
IFACE=""
GPS_DEV="/dev/ttyACM0"
SCAN_INTERVAL=15              # seconds of pause between scan rounds

# ---- colors / tput ----------------------------------------------------------
init_colors() {
  if [[ -t 1 ]] && command -v tput >/dev/null 2>&1; then
    C_RED=$(tput setaf 1);  C_GRN=$(tput setaf 2); C_YLW=$(tput setaf 3)
    C_BLU=$(tput setaf 4);  C_MAG=$(tput setaf 5); C_CYN=$(tput setaf 6)
    C_BOLD=$(tput bold);   C_RESET=$(tput sgr0)
  else
    C_RED=""; C_GRN=""; C_YLW=""; C_BLU=""; C_MAG=""; C_CYN=""
    C_BOLD=""; C_RESET=""
  fi
}

msg()  { printf '%s\n' "$*"; }
ok()   { printf '%s\n' "${C_GRN}[+]${C_RESET} $*"; }
warn() { printf '%s\n' "${C_YLW}[!]${C_RESET} $*"; }
err()  { printf '%s\n' "${C_RED}[x]${C_RESET} $*"; }

pause_ui() { printf '\n'; read -rp "Press Enter to return to the menu..."; }
confirm()  { read -rp "$1 [y/N]: " _ans; [[ "${_ans:-}" =~ ^[Yy] ]]; }

hr() {
  local w="${COLUMNS:-78}"
  printf '%s' "${C_MAG}"
  printf '=%.0s' $(seq 1 "$w")
  printf '%s\n' "${C_RESET}"
}

#==============================================================================
# Config persistence
#==============================================================================
save_conf() {
  cat > "$CONF_FILE" <<EOF
# AccessPointToolKit-Active settings
IFACE="$IFACE"
GPS_DEV="$GPS_DEV"
SCAN_INTERVAL=$SCAN_INTERVAL
LOG_BASE="$LOG_BASE"
EOF
}

load_conf() {
  [[ -s "$CONF_FILE" ]] || return 0
  local f
  f=$(mktemp)
  grep -E '^(IFACE|GPS_DEV|SCAN_INTERVAL|LOG_BASE)=' "$CONF_FILE" > "$f" 2>/dev/null || true
  # shellcheck disable=SC1090
  source "$f"
  rm -f "$f"
}

#==============================================================================
# Banner (APTK block art; magenta accent = active)
#==============================================================================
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

print_logo() {
  local cols rows pad i line
  cols="${COLUMNS:-80}"
  rows=$(tput lines 2>/dev/null || echo 0)
  if (( cols < 78 )) || { (( rows > 0 )) && (( rows < 36 )); }; then
    printf '%s\n' "${C_GRN}~ ) ) ) ~${C_RESET} ${C_BOLD}APTK-Active${C_RESET} ${C_GRN}~ ( ( ( ~${C_RESET}"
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
    printf '%s\n' "${C_MAG}${line}${C_RESET}"
  done
  line="AccessPointToolKit-Active v${VERSION} — traditional active-probe wardriving"
  printf '%*s' "$(( pad + (LOGO_WIDTH - ${#line}) / 2 ))" ""
  printf '%s\n' "${C_GRN}${line}${C_RESET}"
}

banner() {
  clear
  printf '\033]0;APTK-Active — AccessPointToolKit\007'
  hr
  print_logo
  hr
  printf '%s\n' " WiFi: AWUS1900 (managed mode) | GPS: UG-353 (u-blox 7) | scan: iw probe"
  printf '%s\n' "${C_YLW} ACTIVE MODE — transmits standard client probe requests${C_RESET}"
  printf '%s\n' "${C_YLW} NO connect / NO inject / NO decrypt / NO association${C_RESET}"
  hr
}

status_line() {
  local sess
  sess="${C_RED}stopped${C_RESET}"
  if session_running; then sess="${C_GRN}running${C_RESET}"; fi
  printf ' iface:%s | gps:%s | interval:%ss | session:%s\n' \
    "${IFACE:-?}" "${GPS_DEV:-?}" "$SCAN_INTERVAL" "$sess"
  hr
}

draw_menu() {
  banner
  status_line
  cat <<EOF
 ${C_BOLD}1${C_RESET})  Pre-flight system check
 ${C_BOLD}2${C_RESET})  Install dependencies
 ${C_BOLD}3${C_RESET})  GPS: check, configure, start
 ${C_BOLD}4${C_RESET})  Adapter: select & prepare (managed mode, NetworkManager)
 ${C_BOLD}5${C_RESET})  Scan settings (round interval)
 ${C_BOLD}6${C_RESET})  START active scan session
 ${C_BOLD}7${C_RESET})  Stop session
 ${C_BOLD}8${C_RESET})  Session status
 ${C_BOLD}9${C_RESET})  Quick scan test (single round, live view)
 ${C_BOLD}10${C_RESET}) Reports & export (wigle CSV, summary)
 ${C_BOLD}11${C_RESET}) Cleanup & restore
 ${C_BOLD}q${C_RESET})  Quit
EOF
  printf '%s' "Select> "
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
  IFACE=""
  for ifc in /sys/class/net/*; do
    [[ -e "$ifc/device/driver" ]] || continue
    drv=$(basename "$(readlink -f "$ifc/device/driver")")
    case "$drv" in
      8814au|rtw88_8814au) IFACE="${ifc##*/}"; return 0 ;;
    esac
  done
  return 1
}

detect_gps_dev() {
  local d
  for d in /dev/ttyACM[0-9]*; do
    [[ -e "$d" ]] && { GPS_DEV="$d"; return 0; }
  done
  return 1
}

iface_in_monitor() {
  [[ -n "$IFACE" ]] || return 1
  iw dev "$IFACE" info 2>/dev/null | grep -q "type monitor"
}

#==============================================================================
# Helpers: frequency -> channel, GPS fix, iw output parsing
#==============================================================================
freq_to_channel() {
  local f
  f=$(printf '%s' "$1" | tr -dc '0-9')
  f=${f:0:5}
  (( f == 0 )) && { echo 0; return; }
  if   (( f >= 2412 && f <= 2472 )); then echo $(( (f - 2407) / 5 ))
  elif (( f == 2484 ));               then echo 14
  elif (( f >= 5160 && f <= 5885 ));  then echo $(( (f - 5000) / 5 ))
  elif (( f >= 5955 && f <= 7115 ));  then echo $(( (f - 5950) / 5 ))
  else echo 0
  fi
}

# Best TPV fix from gpsd in ~8s. Prints "lat lon alt" or nothing.
gps_get_fix() {
  command -v gpspipe >/dev/null 2>&1 || return 1
  timeout 8 gpspipe -w -n 12 2>/dev/null | python3 -c '
import sys, json
best = None
for line in sys.stdin:
    try:
        j = json.loads(line)
    except Exception:
        continue
    if (j.get("class") == "TPV" and j.get("mode", 0) >= 2
            and j.get("lat") is not None):
        best = (j["lat"], j.get("lon") or 0.0, j.get("alt") or 0.0)
if best:
    print("%.6f %.6f %.1f" % best)
'
}

gps_fix_mode() {
  command -v gpspipe >/dev/null 2>&1 || return 1
  timeout 25 gpspipe -w -n 20 2>/dev/null \
    | grep -o '"mode":[0-9]' | cut -d: -f2 | sort -rn | head -n1
}

# Parse `iw dev IFACE scan -u` from stdin into records:
#   mac|freq|signal|ssid|security|cipher|hidden
# Security classification: WPA3-SAE > WPA2-EAP > WPA2-PSK > WPA-PSK > WEP > OPEN
parse_iw_scan() {
  awk '
    function flush() {
      if (MAC == "") return
      SEC = "OPEN"
      if      (RSN == 1 && SAE  == 1) SEC = "WPA3-SAE"
      else if (RSN == 1 && DOT1X == 1) SEC = "WPA2-EAP"
      else if (RSN == 1)              SEC = "WPA2-PSK"
      else if (WPA == 1)              SEC = "WPA-PSK"
      else if (PRIV == 1)             SEC = "WEP"
      print MAC "|" FREQ "|" SIG "|" SSID "|" SEC "|" CIPH "|" HID
    }
    /^BSS / {
      flush()
      MAC = $2; sub(/\(.*/, "", MAC); sub(/--.*/, "", MAC)
      FREQ = 0; SIG = 0; SSID = ""; CIPH = ""
      PRIV = 0; RSN = 0; WPA = 0; SAE = 0; DOT1X = 0; HID = 0
      next
    }
    /^[ \t]*freq:/    { f = $2; sub(/[^0-9].*/, "", f); FREQ = f + 0 }
    /^[ \t]*signal:/  { s = $2 + 0; SIG = sprintf("%.0f", s) }
    /^[ \t]*SSID:/ {
      sub(/^[ \t]*SSID:[ \t]?/, "")
      SSID = $0
      gsub(/\\x00/, "", SSID)
      gsub(/\|/, "~", SSID)
      gsub(/\r/, "", SSID)
      if (SSID == "") HID = 1
    }
    /^[ \t]*capability:/ { if ($0 ~ /Privacy/) PRIV = 1 }
    /^[ \t]*RSN:/ { RSN = 1; CUR = "RSN" }
    /^[ \t]*WPA:/ { WPA = 1; CUR = "WPA" }
    # IE sub-attributes print as " * Authentication suites: PSK" — allow
    # the star prefix (classic awk-regex trap: $4 would be "suites:").
    /Authentication suites:/ {
      if (CUR == "RSN") {
        if ($0 ~ /SAE/)     SAE = 1
        if ($0 ~ /802\.1x/) DOT1X = 1
      }
    }
    /Pairwise ciphers:/ {
      if (CUR == "RSN") {
        p = $0; sub(/.*Pairwise ciphers:[ \t]*/, "", p)
        sub(/[^A-Z0-9].*/, "", p); CIPH = p
      }
    }
    END { flush() }
  '
}

#==============================================================================
# 1) Pre-flight
#==============================================================================
fn_preflight() {
  banner
  ok "OS     : $(grep PRETTY_NAME /etc/os-release 2>/dev/null | cut -d'"' -f2)"
  msg "Kernel : $(uname -r)"
  msg "Driver : $DRIVER_MODE"
  usb_present "$WIFI_USB_ID" && ok "AWUS1900 present on USB ($WIFI_USB_ID)" \
                               || err "AWUS1900 NOT found on USB"
  usb_present "$GPS_USB_ID"  && ok "UG-353 present on USB ($GPS_USB_ID)" \
                               || warn "UG-353 GPS not on USB (check cable)"
  [[ -n "$IFACE" ]] && ok "WiFi iface : $IFACE" || warn "No 8814AU interface detected yet"
  [[ -e "$GPS_DEV" ]] && ok "GPS device : $GPS_DEV" \
                        || warn "GPS device $GPS_DEV not present"
  if [[ -n "$IFACE" ]]; then
    if iface_in_monitor; then
      warn "$IFACE is in MONITOR mode — active probes need MANAGED mode (menu 4)"
    else
      ok "$IFACE is in managed mode (correct for active probing)"
    fi
  fi
  local cmd
  for cmd in iw gpspipe python3 rfkill; do
    command -v "$cmd" >/dev/null 2>&1 && ok "tool : $cmd" \
      || warn "tool : $cmd MISSING (menu 2 installs)"
  done
  systemctl is-active gpsd >/dev/null 2>&1 && ok "gpsd : active" \
    || warn "gpsd : not active (menu 3)"
  local f; f=$(gps_fix_mode 2>/dev/null)
  msg "GPS fix : mode=${f:-none} (2/3 = locked; needed for map coordinates)"
  msg "Log dir : $LOG_BASE ($(du -sh "$LOG_BASE" 2>/dev/null | cut -f1))"
  pause_ui
}

#==============================================================================
# 2) Dependencies
#==============================================================================
fn_install_deps() {
  banner
  confirm "Run apt-get update && install (iw gpsd gpsd-clients python3 usbutils rfkill)?" || return 0
  apt-get update
  apt-get install -y iw gpsd gpsd-clients python3 usbutils rfkill
  ok "Done. The active rig needs no Kismet and no bettercap."
  pause_ui
}

#==============================================================================
# 3) GPS
#==============================================================================
fn_gps_menu() {
  while :; do
    banner
    msg "GPS device: $GPS_DEV  (u-blox 7 via cdc_acm, gpsd on :2947)"
    systemctl is-active gpsd >/dev/null 2>&1 && ok "gpsd active" || warn "gpsd down"
    msg "  1) Check current fix"
    msg "  2) Configure gpsd for $GPS_DEV and restart it"
    msg "  3) Live GPS monitor (cgps)"
    msg "  0) Back"
    read -rp "GPS> " c
    case "$c" in
      1) local f; f=$(gps_fix_mode 2>/dev/null); msg "Fix mode: ${f:-none}"; pause_ui ;;
      2) gps_configure; pause_ui ;;
      3) command -v cgps >/dev/null 2>&1 && cgps || warn "gpsd-clients missing" ;;
      0) break ;;
      *) ;;
    esac
  done
}

gps_configure() {
  [[ -e "$GPS_DEV" ]] || { err "No GPS device at $GPS_DEV"; return 1; }
  if [[ -f "$GPSD_DEFAULT" ]]; then cp -n "$GPSD_DEFAULT" "${GPSD_DEFAULT}.aptk.bak"; fi
  cat > "$GPSD_DEFAULT" <<EOF
# Managed by AccessPointToolKit-Active
DEVICES="${GPS_DEV}"
USBAUTO="true"
EOF
  systemctl enable gpsd >/dev/null 2>&1
  systemctl restart gpsd
  sleep 2
  systemctl is-active gpsd >/dev/null 2>&1 && ok "gpsd active, reading $GPS_DEV" \
    || err "gpsd failed — check 'journalctl -u gpsd -e'"
}

#==============================================================================
# 4) Adapter: managed mode + NetworkManager hands-off
#==============================================================================
fn_adapter_menu() {
  banner
  if detect_wifi_if; then
    ok "Detected 8814AU interface: $IFACE"
    save_conf
  else
    err "No 8814AU interface found — check the dongle (lsusb)."
    pause_ui; return 1
  fi
  rfkill unblock wifi >/dev/null 2>&1 || true
  if iface_in_monitor; then
    warn "$IFACE is in monitor mode — switching to MANAGED for active probing"
    ip link set "$IFACE" down
    iw dev "$IFACE" set type managed
    ip link set "$IFACE" up
  fi
  mkdir -p /etc/NetworkManager/conf.d
  cat > "$NM_UNMANAGED" <<EOF
# Managed by AccessPointToolKit-Active — keep NM away from the scan adapter
[keyfile]
unmanaged-devices=interface-name:${IFACE}
EOF
  systemctl restart NetworkManager
  ip link set "$IFACE" up 2>/dev/null || true
  iw dev "$IFACE" info 2>/dev/null | sed 's/^/  /'
  ok "$IFACE ready: managed mode, up, unmanaged by NetworkManager."
  pause_ui
}

#==============================================================================
# 5) Scan settings
#==============================================================================
fn_scan_settings() {
  banner
  msg "Current pause between scan rounds: ${SCAN_INTERVAL}s"
  msg "(one round takes a few seconds on top of the pause; a scan round"
  msg " sweeps every channel the adapter supports, incl. DFS where allowed)"
  read -rp "New interval in seconds [${SCAN_INTERVAL}]: " n
  n="${n:-$SCAN_INTERVAL}"
  if [[ "$n" =~ ^[0-9]+$ && "$n" -ge 1 ]]; then
    SCAN_INTERVAL="$n"; save_conf
    ok "Interval set to ${SCAN_INTERVAL}s"
  else
    err "Invalid interval — keeping ${SCAN_INTERVAL}s"
  fi
  pause_ui
}

#==============================================================================
# 6/7) Session start & stop
#==============================================================================
session_running() {
  [[ -f "$RUN_DIR/session.pid" ]] || return 1
  local p
  p=$(cat "$RUN_DIR/session.pid" 2>/dev/null) || return 1
  [[ -n "$p" ]] && kill -0 "$p" 2>/dev/null
}

fn_start_session() {
  banner
  command -v iw >/dev/null 2>&1 || { err "iw missing — run menu 2 first"; pause_ui; return 1; }
  if [[ -z "$IFACE" ]]; then
    detect_wifi_if || { err "No 8814AU interface detected (menu 4)"; pause_ui; return 1; }
  fi
  session_running && { warn "A session is already running (menu 7 stops it)."; pause_ui; return 1; }
  usb_present "$WIFI_USB_ID" || warn "AWUS1900 not on lsusb — continuing anyway"
  if iface_in_monitor; then
    err "$IFACE is in MONITOR mode — active probes need MANAGED mode."
    msg "Run menu 4 (Adapter) to fix this, then start the session."
    pause_ui; return 1
  fi
  systemctl is-active gpsd >/dev/null 2>&1 \
    || warn "gpsd not active — records will have empty coordinates (menu 3)"
  local f; f=$(gps_fix_mode 2>/dev/null)
  case "${f:-}" in
    2|3) ok "GPS locked (mode $f)" ;;
    *)   warn "No GPS fix yet — start outdoors with sky view for coordinates" ;;
  esac

  mkdir -p "$LOG_BASE" "$RUN_DIR"
  SESSION_TITLE="aptk-active-$(date +%Y%m%d-%H%M%S)"
  save_conf   # daemon re-execs this file and reads the same config
  touch "$RUN_DIR/session.flag"

  nohup "$0" --daemon "$SESSION_TITLE" \
    > "${LOG_BASE}/${SESSION_TITLE}.daemon.log" 2>&1 &
  echo $! > "$RUN_DIR/session.pid"
  sleep 3
  if session_running; then
    ok "Active scan session '${SESSION_TITLE}' running (PID $(cat "$RUN_DIR/session.pid"))"
    msg " Master list : ${LOG_BASE}/${SESSION_TITLE}.aplist"
    msg " Wigle CSV  : run menu 10 after the session (or mid-session)"
    msg " Daemon log : ${LOG_BASE}/${SESSION_TITLE}.daemon.log"
    msg " Stop with menu 7. The daemon exits cleanly between rounds."
  else
    err "Daemon died at startup. Last lines:"
    tail -n 20 "${LOG_BASE}/${SESSION_TITLE}.daemon.log" 2>/dev/null
  fi
  pause_ui
}

fn_stop_session() {
  banner
  if ! session_running; then
    # A daemon that died unexpectedly leaves stale runtime files behind —
    # clean them so the next session starts from a known state.
    rm -f "$RUN_DIR/session.flag" "$RUN_DIR/session.pid" 2>/dev/null
    msg "No active session."; pause_ui; return 0
  fi
  rm -f "$RUN_DIR/session.flag"
  local p; p=$(cat "$RUN_DIR/session.pid")
  kill -TERM "$p" 2>/dev/null || true
  local i
  for i in $(seq 1 10); do kill -0 "$p" 2>/dev/null || break; sleep 1; done
  kill -0 "$p" 2>/dev/null && kill -KILL "$p" 2>/dev/null
  rm -f "$RUN_DIR/session.pid"
  ok "Session stopped."
  msg " Outputs in $LOG_BASE:"
  ls -lt "$LOG_BASE" 2>/dev/null | head -5 | sed 's/^/  /'
  pause_ui
}

#==============================================================================
# Daemon: the actual scanner (runs via `AccessPointToolKit-Active.sh --daemon`)
#==============================================================================
daemon_loop() {
  local title="$1"
  local aplist="${LOG_BASE}/${title}.aplist"
  local statusf="${RUN_DIR}/status.txt"
  local flag="$RUN_DIR/session.flag"
  local live="${LOG_BASE}/${title}.live.tsv"
  trap 'exit 0' TERM INT
  echo "daemon start $(date -u '+%Y-%m-%d %H:%M:%S') iface=$IFACE interval=${SCAN_INTERVAL}s" \
    >> "$live"

  declare -A A_SSID A_SEC A_CIPH A_CH A_FREQ A_BEST A_FIRST A_LAST \
             A_LAT A_LON A_ALT A_HITS A_HIDDEN
  local rounds=0 errors=0 mac freq sig ssid sec ciph hidden ch
  local ts lat lon alt fix
  local scantmp
  scantmp=$(mktemp)

  while [[ -e "$flag" ]]; do
    ts=$(date -u '+%Y-%m-%d %H:%M:%S')
    fix=$(gps_get_fix)
    lat=""; lon=""; alt=""
    [[ -n "$fix" ]] && read -r lat lon alt <<< "$fix"

    # One scan round per loop. iw can take a few seconds (it probes every
    # supported channel). A failure only bumps the error counter; the
    # daemon keeps trying until the flag file is removed.
    if iw dev "$IFACE" scan -u > "$scantmp" 2>/dev/null; then
      while IFS='|' read -r mac freq sig ssid sec ciph hidden; do
        [[ -n "$mac" ]] || continue
        ch=$(freq_to_channel "$freq")
        printf '%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s\n' \
          "$ts" "$mac" "$freq" "$sig" "$ssid" "$sec" "$ciph" "$hidden" "$lat" "$lon" "$alt" >> "$live"
        if [[ -z "${A_FIRST[$mac]:-}" ]]; then
          A_FIRST[$mac]="$ts"; A_SSID[$mac]="$ssid"; A_SEC[$mac]="$sec"
          A_CIPH[$mac]="$ciph"; A_CH[$mac]="$ch"; A_FREQ[$mac]="$freq"
          A_BEST[$mac]="$sig"; A_LAT[$mac]="$lat"; A_LON[$mac]="$lon"
          A_ALT[$mac]="$alt"; A_HITS[$mac]=1; A_HIDDEN[$mac]="$hidden"
          A_LAST[$mac]="$ts"
        else
          A_HITS[$mac]=$(( ${A_HITS[$mac]} + 1 ))
          A_LAST[$mac]="$ts"
          # dBm signals are negative; a 0 means "missing", never overwrite
          # a real observation with it.
          if (( sig < 0 )) && (( sig > ${A_BEST[$mac]} )); then
            A_BEST[$mac]="$sig"
            [[ -n "$lat" ]] && { A_LAT[$mac]="$lat"; A_LON[$mac]="$lon"; A_ALT[$mac]="$alt"; }
          fi
          if (( ${A_HIDDEN[$mac]} )) && [[ -n "$ssid" ]]; then
            A_SSID[$mac]="$ssid"; A_HIDDEN[$mac]=0
          fi
        fi
      done < <(parse_iw_scan < "$scantmp")
    else
      errors=$((errors + 1))
      echo "$(date -u '+%Y-%m-%d %H:%M:%S') scan round failed (round $((rounds + 1)))" >> "$live"
    fi

    rounds=$((rounds + 1))
    {
      for mac in "${!A_SSID[@]}"; do
        printf '%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s\n' \
          "$mac" "${A_SSID[$mac]}" "${A_SEC[$mac]}" "${A_CIPH[$mac]}" \
          "${A_CH[$mac]}" "${A_FREQ[$mac]}" "${A_BEST[$mac]}" "${A_FIRST[$mac]}" \
          "${A_LAST[$mac]}" "${A_LAT[$mac]}" "${A_LON[$mac]}" "${A_ALT[$mac]}" \
          "${A_HITS[$mac]}" "${A_HIDDEN[$mac]}"
      done
    } | sort > "${aplist}.tmp" && mv "${aplist}.tmp" "$aplist"

    local uniq hid
    uniq=0; hid=0
    for mac in "${!A_SSID[@]}"; do
      uniq=$((uniq + 1))
      if (( ${A_HIDDEN[$mac]} )); then hid=$((hid + 1)); fi
    done
    cat > "$statusf" <<EOF
session:        $title
iface:          $IFACE
interval:       ${SCAN_INTERVAL}s
rounds:         $rounds
unique_aps:     $uniq
hidden_seen:    $hid
scan_errors:    $errors
last_fix:       ${lat:-none} ${lon:-} 
last_round_utc: $ts
EOF
    # Sleep in 1s slices so a removed flag file stops the daemon within a
    # second (bash defers the TERM trap until the current foreground
    # command ends, so a plain "sleep 15" would delay shutdown badly).
    local slept=0
    while (( slept < SCAN_INTERVAL )) && [[ -e "$flag" ]]; do
      sleep 1
      slept=$((slept + 1))
    done
  done
  rm -f "$scantmp"
  echo "daemon stop $(date -u '+%Y-%m-%d %H:%M:%S') after $rounds rounds" >> "$live"
}

#==============================================================================
# 8) Status
#==============================================================================
fn_status() {
  banner
  if session_running; then
    ok "Session running (PID $(cat "$RUN_DIR/session.pid" 2>/dev/null))"
    if [[ -f "$RUN_DIR/status.txt" ]]; then
      sed 's/^/  /' "$RUN_DIR/status.txt"
    fi
  else
    msg "Session: stopped"
  fi
  msg "Log dir: $LOG_BASE ($(du -sh "$LOG_BASE" 2>/dev/null | cut -f1))"
  msg "Newest files:"
  ls -lt "$LOG_BASE" 2>/dev/null | head -5 | sed 's/^/  /'
  pause_ui
}

#==============================================================================
# 9) Quick scan test — one round, live view, nothing written
#==============================================================================
fn_quick_scan() {
  banner
  command -v iw >/dev/null 2>&1 || { err "iw missing — run menu 2"; pause_ui; return 1; }
  [[ -n "$IFACE" ]] || { detect_wifi_if || { err "No 8814AU interface"; pause_ui; return 1; }; }
  msg "Triggering one active scan round on $IFACE (probe requests)..."
  if iface_in_monitor; then
    warn "Monitor mode is set — switch to managed mode (menu 4) for probing."
  fi
  iw dev "$IFACE" scan -u 2>/dev/null | parse_iw_scan > /tmp/aptk-active-quick.$$
  local n
  n=$(wc -l < /tmp/aptk-active-quick.$$)
  msg "APs seen this round: $n"
  printf '%-18s %-22s %-11s %6s %5s %s\n' BSSID SSID SECURITY CH FREQ SIG
  head -30 /tmp/aptk-active-quick.$$ \
    | while IFS='|' read -r mac freq sig ssid sec ciph hidden; do
        [[ -n "$mac" ]] || continue
        printf '%-18s %-22s %-11s %6s %5s %s\n' \
          "$mac" "${ssid:-(hidden)}" "$sec" "$(freq_to_channel "$freq")" "$freq" "$sig"
      done
  (( n > 30 )) && msg "(showing first 30 of $n)"
  rm -f /tmp/aptk-active-quick.$$
  pause_ui
}

#==============================================================================
# 10) Reports & export
#==============================================================================
fn_export_menu() {
  while :; do
    banner
    local n=0 f
    msg "Session master lists in $LOG_BASE:"
    for f in "$LOG_BASE"/*.aplist; do
      msg "  $f"; n=$((n+1))
    done
    (( n == 0 )) && warn "No sessions recorded yet."
    msg ""
    msg "  1) Summary report for the newest session"
    msg "  2) Export newest session -> WiGLE-compatible CSV"
    msg "  3) Live monitor of the newest master list (tail)"
    msg "  0) Back"
    read -rp "Export> " c
    case "$c" in
      1) fn_report ;;
      2) fn_wigle_export ;;
      3) f=$(ls -t "$LOG_BASE"/*.aplist 2>/dev/null | head -n1)
         [[ -n "$f" ]] && { tail -20 "$f" | column -t -s'|'; pause_ui; } ;;
      0) break ;;
      *) ;;
    esac
  done
}

fn_report() {
  command -v python3 >/dev/null 2>&1 || { err "python3 missing (menu 2)"; pause_ui; return 1; }
  local f rep
  f=$(ls -t "$LOG_BASE"/*.aplist 2>/dev/null | head -n1)
  if [[ -z "$f" || ! -e "$f" ]]; then
    warn "No session master lists in $LOG_BASE yet."
    pause_ui; return 1
  fi
  rep="${f%.aplist}.report.txt"
  msg "Analyzing $(basename "$f")  ->  $(basename "$rep")"
  echo ""
  python3 - "$f" "$rep" <<'PYEOF'
import sys, collections

src, dst = sys.argv[1], sys.argv[2]
sec = collections.Counter(); band = collections.Counter(); chan = collections.Counter()
rows = []
with open(src, encoding="utf-8", errors="replace") as fh:
    for line in fh:
        p = line.rstrip("\n").split("|")
        if len(p) != 14:
            continue
        (mac, ssid, s, ciph, ch, freq, best, first, last,
         lat, lon, alt, hits, hidden) = p
        rows.append(p)

def bands(freq):
    f = int(freq) if freq else 0
    if 2412 <= f <= 2484: return "2.4 GHz"
    if 4915 <= f <= 4980: return "5 GHz"
    if 5160 <= f <= 5885: return "5 GHz"
    if 5955 <= f <= 7115: return "6 GHz"
    return "other"

gps_rows = [r for r in rows if r[9] and r[10]]
sigs = [int(r[6]) for r in rows if r[6] not in ("", "0")]
out = []
out.append("APTK-Active session summary")
out.append("source     : " + src.split("/")[-1])
out.append("")
out.append("[ Discovery totals ]")
out.append("unique APs (BSSIDs)      : %d" % len(rows))
out.append("hidden/cloaked SSIDs     : %d" % sum(1 for r in rows if r[13] == "1"))
out.append("APs with GPS coordinates : %d / %d" % (len(gps_rows), len(rows)))
if rows:
    out.append("first seen (UTC)         : %s" % min(r[7] for r in rows))
    out.append("last  seen (UTC)         : %s" % max(r[8] for r in rows))
out.append("")
out.append("[ Security classification (advertised IEs) ]")
for r in rows:
    sec[r[2]] += 1
for k in ("WPA3-SAE", "WPA2-EAP", "WPA2-PSK", "WPA-PSK", "WEP", "OPEN"):
    out.append("  %-10s %5d" % (k, sec[k]))
out.append("")
out.append("[ Band split ]")
for r in rows:
    band[bands(r[5])] += 1
for k in ("2.4 GHz", "5 GHz", "6 GHz", "other"):
    out.append("  %-8s %5d" % (k, band[k]))
out.append("")
out.append("[ Channel histogram ]")
for r in rows:
    if r[4] and r[4] != "0":
        chan[int(r[4])] += 1
for c in sorted(chan):
    out.append("  ch %-4s %5d %s" % (c, chan[c], "#" * min(chan[c], 60)))
out.append("")
out.append("[ Best-signal distribution, dBm ]")
if sigs:
    out.append("  loudest : %d   average : %d   weakest : %d"
               % (max(sigs), sum(sigs) // len(sigs), min(sigs)))
out.append("")
out.append("[ GPS coverage bounds (APs seen with a fix) ]")
if gps_rows:
    lats = [float(r[9]) for r in gps_rows]
    lons = [float(r[10]) for r in gps_rows]
    out.append("  lat %.6f .. %.6f   lon %.6f .. %.6f"
               % (min(lats), max(lats), min(lons), max(lons)))
else:
    out.append("  none — no fix during the session")
out.append("")
out.append("[ Note for the passive-vs-active comparison write-up ]")
out.append("  Hidden SSIDs resolved here are the direct product of active")
out.append("  probing; a passive rig only sees them when another client")
out.append("  associates. Compare: AP counts, hidden-SSID counts, security")
out.append("  mix, and channel spread between the two datasets.")

text = "\n".join(out) + "\n"
print(text)
with open(dst, "w", encoding="utf-8") as fh:
    fh.write(text)
PYEOF
  ok "Report saved: $rep"
  pause_ui
}

fn_wigle_export() {
  command -v python3 >/dev/null 2>&1 || { err "python3 missing (menu 2)"; pause_ui; return 1; }
  local f out
  f=$(ls -t "$LOG_BASE"/*.aplist 2>/dev/null | head -n1)
  if [[ -z "$f" || ! -e "$f" ]]; then
    warn "No session master lists yet."; pause_ui; return 1
  fi
  out="${f%.aplist}.wigle.csv"
  python3 - "$f" "$out" <<'PYEOF'
import csv, sys

src, dst = sys.argv[1], sys.argv[2]
rows = []
with open(src, encoding="utf-8", errors="replace") as fh:
    for line in fh:
        p = line.rstrip("\n").split("|")
        if len(p) != 14:
            continue
        mac, ssid, s, ciph, ch, freq, best, first, last, lat, lon, alt, hits, hidden = p
        auth = "[ESS]"
        c = "-%s" % ciph if ciph else ""
        if   s == "WPA3-SAE":  auth = "[WPA3-SAE%s][ESS]" % c
        elif s == "WPA2-EAP":  auth = "[WPA2-EAP%s][ESS]" % c
        elif s == "WPA2-PSK":  auth = "[WPA2-PSK%s][ESS]" % c
        elif s == "WPA-PSK":   auth = "[WPA-PSK%s][ESS]" % c
        elif s == "WEP":       auth = "[WEP][ESS]"
        rows.append([mac, ssid, auth, first, ch, best, lat, lon, alt or "0",
                     "0", "WIFI"])
with open(dst, "w", newline="", encoding="utf-8") as fh:
    fh.write("WigleWifi-1.4,appRelease=APTK-Active,model=iw-probe,release=1.0,"
             "device=iw,display=cli,board=linux,brand=ubuntu\n")
    w = csv.writer(fh)
    w.writerow(["MAC", "SSID", "AuthMode", "FirstSeen", "Channel", "RSSI",
                "CurrentLatitude", "CurrentLongitude", "AltitudeMeters",
                "AccuracyMeters", "Type"])
    w.writerows(rows)
print("wrote %d rows -> %s" % (len(rows), dst))
PYEOF
  ok "WiGLE CSV: $out (same schema as the passive rig's export)"
  pause_ui
}

#==============================================================================
# 11) Cleanup & restore
#==============================================================================
fn_cleanup() {
  banner
  if session_running; then
    confirm "A scan session is running. Stop it now?" && fn_stop_session_nopause
  fi
  if [[ -f "$NM_UNMANAGED" ]]; then
    rm -f "$NM_UNMANAGED"
    systemctl restart NetworkManager
    ok "NetworkManager unmanaged mark removed; NM restarted."
  fi
  rfkill unblock all >/dev/null 2>&1 || true
  ok "rfkill: everything unblocked."
  if [[ -n "$IFACE" ]]; then
    ip link set "$IFACE" up 2>/dev/null || true
    ok "$IFACE left in managed mode, up."
  fi
  rm -rf "$RUN_DIR"
  ok "Runtime state removed. Logs are KEPT in $LOG_BASE (delete manually"
  msg "or use the APTK uninstaller if you want them gone)."
  pause_ui
}

fn_stop_session_nopause() {
  rm -f "$RUN_DIR/session.flag"
  local p; p=$(cat "$RUN_DIR/session.pid" 2>/dev/null) || return 0
  kill -TERM "$p" 2>/dev/null || true
  local i
  for i in $(seq 1 10); do kill -0 "$p" 2>/dev/null || break; sleep 1; done
  kill -0 "$p" 2>/dev/null && kill -KILL "$p" 2>/dev/null
  rm -f "$RUN_DIR/session.pid"
  ok "Session stopped."
}

#==============================================================================
# Main
#==============================================================================
main() {
  init_colors
  load_conf
  detect_driver_state

  # Hidden subcommand for the background daemon.
  if [[ "${1:-}" == "--daemon" ]]; then
    if [[ $# -lt 2 ]]; then echo "daemon: missing session title" >&2; exit 1; fi
    mkdir -p "$LOG_BASE" "$RUN_DIR"
    daemon_loop "$2"
    exit 0
  fi

  if [[ ${EUID} -ne 0 ]]; then
    echo "AccessPointToolKit-Active must run as root (sudo)."
    exit 1
  fi

  while :; do
    draw_menu
    read -rp "" c
    case "$c" in
      1)  fn_preflight ;;
      2)  fn_install_deps ;;
      3)  fn_gps_menu ;;
      4)  fn_adapter_menu ;;
      5)  fn_scan_settings ;;
      6)  fn_start_session ;;
      7)  fn_stop_session ;;
      8)  fn_status ;;
      9)  fn_quick_scan ;;
      10) fn_export_menu ;;
      11) fn_cleanup ;;
      q|Q) if session_running; then
             confirm "A session is still running. Quit anyway? (daemon keeps scanning)"
           else
             confirm "Quit AccessPointToolKit-Active?"
           fi && break ;;
      *)  ;;
    esac
  done
  ok "APTK-Active signing off — probe politely, map responsibly."
}

main "$@"

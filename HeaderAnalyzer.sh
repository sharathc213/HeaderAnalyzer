#!/usr/bin/env bash

# HTTP response header analyzer 
# Usage:
#   ./HeaderAnalyzer.sh https://example.com
#   ./HeaderAnalyzer.sh --noredirect https://example.com
#   ./HeaderAnalyzer.sh -A https://example.com
#   ./HeaderAnalyzer.sh --json -A https://example.com

FOLLOW_REDIRECTS=1
ANALYSE=0
JSON_MODE=0
URL=""

# ----------------------------
# Colors (for human mode)
# ----------------------------
RED="\033[31m"
YELLOW="\033[33m"
GREEN="\033[32m"
BLUE="\033[34m"
CYAN="\033[36m"
MAGENTA="\033[35m"
BOLD="\033[1m"
RESET="\033[0m"

TAG_HIGH="${RED}[HIGH]${RESET}"
TAG_MEDIUM="${YELLOW}[MEDIUM]${RESET}"
TAG_LOW="${BLUE}[LOW]${RESET}"
TAG_INFO="${CYAN}[INFO]${RESET}"
TAG_ERROR="${RED}[ERROR]${RESET}"

# ----------------------------
# Findings storage
# ----------------------------
FINDINGS_HIGH=()
FINDINGS_MEDIUM=()
FINDINGS_LOW=()
FINDINGS_INFO=()

add_finding() {
  # $1 = severity, $2 = title, $3 = why, $4 = fix
  local severity="$1"
  local title="$2"
  local why="$3"
  local fix="$4"
  local encoded="${title}|||${why}|||${fix}"

  case "$severity" in
    HIGH)   FINDINGS_HIGH+=("$encoded") ;;
    MEDIUM) FINDINGS_MEDIUM+=("$encoded") ;;
    LOW)    FINDINGS_LOW+=("$encoded") ;;
    INFO)   FINDINGS_INFO+=("$encoded") ;;
  esac
}

# ----------------------------
# JSON helpers
# ----------------------------
json_escape() {
  # basic JSON string escaper
  local s="$1"
  s=${s//\\/\\\\}
  s=${s//\"/\\\"}
  s=${s//$'\n'/\\n}
  s=${s//$'\r'/}
  s=${s//$'\t'/\\t}
  echo "$s"
}

# ----------------------------
# Argument Parsing
# ----------------------------
for arg in "$@"; do
  case "$arg" in
    -nr|--noredirect)
      FOLLOW_REDIRECTS=0
      ;;
    -A|--analysis)
      ANALYSE=1
      ;;
    -j|--json)
      JSON_MODE=1
      ;;
    http://*|https://*)
      URL="$arg"
      ;;
    *)
      echo -e "${TAG_ERROR} Unknown option: $arg" >&2
      echo "Usage: $0 [-nr|--noredirect] [-A|--analysis] [-j|--json] <url>" >&2
      exit 1
      ;;
  esac
done

if [ -z "$URL" ]; then
  echo "Usage: $0 [--noredirect] [-A|--analysis] [--json] <url>" >&2
  exit 1
fi

# ----------------------------
# Curl config
# ----------------------------
TMP_HDRS=$(mktemp)
SCAN_TIME=$(date "+%Y-%m-%d %H:%M:%S %Z")

if [ $FOLLOW_REDIRECTS -eq 1 ]; then
  CURL_OPTS="-L"
else
  CURL_OPTS=""
fi

curl -k -s -I $CURL_OPTS -D "$TMP_HDRS" "$URL" -o /dev/null > /dev/null 2>&1

if [ $? -ne 0 ]; then
  if [ "$JSON_MODE" -eq 1 ]; then
    echo "{\"error\":\"Failed to fetch URL\",\"target\":\"$URL\"}"
  else
    echo -e "${TAG_ERROR} Failed to fetch $URL"
  fi
  rm -f "$TMP_HDRS"
  exit 1
fi

# Helper to read a header
get_header() {
  grep -i "^$1:" "$TMP_HDRS" | head -n1 | cut -d':' -f2- | sed 's/^[[:space:]]*//'
}

SCHEME=$(echo "$URL" | awk -F: '{print tolower($1)}')

# ============================================================
#                     ANALYSIS LOGIC
# ============================================================

#######################
# HTTPS check
#######################
if [ "$SCHEME" != "https" ]; then
  add_finding "HIGH" \
    "Connection is not over HTTPS (using '$SCHEME')" \
    "Traffic can be intercepted or modified by attackers on the network (MITM attacks)." \
    "Serve the site over HTTPS only, redirect HTTP to HTTPS, and configure HSTS."
fi

#######################
# HSTS
#######################
HSTS=$(get_header "Strict-Transport-Security")
if [ -z "$HSTS" ]; then
  add_finding "MEDIUM" \
    "Missing Strict-Transport-Security (HSTS)" \
    "Without HSTS, users can be downgraded from HTTPS to HTTP via SSL stripping while thinking they are secure." \
    "Add 'Strict-Transport-Security: max-age=15552000; includeSubDomains; preload' on HTTPS responses."
else
  add_finding "INFO" \
    "HSTS enabled: $HSTS" \
    "" \
    ""

  MAXAGE=$(echo "$HSTS" | tr ';' ' ' | sed -n 's/.*max-age=\([0-9][0-9]*\).*/\1/p' | head -n1)
  if [ -n "$MAXAGE" ]; then
    NOW_TS=$(date +%s)
    EXPIRE_TS=$((NOW_TS + MAXAGE))
    EXPIRE_DATE=$(date -d "@$EXPIRE_TS" "+%Y-%m-%d %H:%M:%S %Z")
    DAYS_LEFT=$((MAXAGE / 86400))

    add_finding "INFO" \
      "HSTS expiry estimate: $EXPIRE_DATE (about $DAYS_LEFT days from now)" \
      "HSTS ensures browsers keep using HTTPS for a period after first contact; understanding expiry helps plan renewals." \
      "Keep HSTS configured permanently; browsers refresh the timer on each response with HSTS."
  else
    add_finding "LOW" \
      "HSTS is present but max-age could not be parsed" \
      "If max-age is malformed, browsers may ignore HSTS or behave inconsistently." \
      "Ensure HSTS uses a valid integer max-age, e.g. 'max-age=15552000'."
  fi
fi

#######################
# X-Content-Type-Options
#######################
XCTO=$(get_header "X-Content-Type-Options")
if [ -z "$XCTO" ]; then
  add_finding "MEDIUM" \
    "Missing X-Content-Type-Options header" \
    "Browsers may MIME-sniff and treat non-JS content as executable JavaScript, enabling XSS attacks." \
    "Add 'X-Content-Type-Options: nosniff' to responses, especially for user-uploaded or dynamic content."
elif [[ "${XCTO,,}" != "nosniff" ]]; then
  add_finding "LOW" \
    "X-Content-Type-Options header is not 'nosniff' (value: $XCTO)" \
    "A non-standard value means browsers may ignore the header and still MIME-sniff content." \
    "Set the header exactly to 'X-Content-Type-Options: nosniff'."
fi

#######################
# X-Frame-Options / CSP frame-ancestors
#######################
XFO=$(get_header "X-Frame-Options")
CSP=$(get_header "Content-Security-Policy")

if [ -z "$XFO" ] && [[ -z "$CSP" || "${CSP,,}" != *"frame-ancestors"* ]]; then
  add_finding "MEDIUM" \
    "No clickjacking protection (missing X-Frame-Options and CSP frame-ancestors)" \
    "Without clickjacking protection, the site can be embedded in attacker-controlled iframes to trick users into unintended actions." \
    "Add 'X-Frame-Options: DENY' or implement CSP with a strict 'frame-ancestors' directive, e.g. 'frame-ancestors 'none''."
fi

#######################
# CSP deep analysis
#######################
analyze_csp() {
  local csp="$1"

  local default_dir script_dir style_dir object_dir
  default_dir=$(echo "$csp" | tr ';' '\n' | grep -i "^default-src")
  script_dir=$(echo "$csp"  | tr ';' '\n' | grep -i "^script-src")
  style_dir=$(echo  "$csp"  | tr ';' '\n' | grep -i "^style-src")
  object_dir=$(echo "$csp"  | tr ';' '\n' | grep -i "^object-src")

  if [ -z "$default_dir" ]; then
    add_finding "MEDIUM" \
      "CSP missing default-src directive" \
      "Without 'default-src', many resource types may fall back to an overly permissive configuration." \
      "Define 'default-src 'self';' and override specific types with more granular directives where needed."
  fi

  check_dir() {
    local name="$1"
    local dir="$2"
    local low
    low=$(echo "$dir" | tr 'A-Z' 'a-z')

    [ -z "$dir" ] && return

    if echo "$low" | grep -q "[[:space:]]\*"; then
      add_finding "MEDIUM" \
        "CSP $name allows '*'" \
        "Using '*' for $name allows loading from any origin, weakening protection against XSS and data exfiltration." \
        "Replace '*' with explicit trusted origins, such as 'self' and specific CDNs or internal domains."
    fi
    if echo "$low" | grep -q "'unsafe-inline'"; then
      add_finding "HIGH" \
        "CSP $name contains 'unsafe-inline'" \
        "'unsafe-inline' allows inline JavaScript or styles to run, making XSS exploitation significantly easier." \
        "Remove inline code where possible and use nonces or hashes in CSP, e.g. 'script-src 'self' 'nonce-random';'."
    fi
    if echo "$low" | grep -q "'unsafe-eval'"; then
      add_finding "HIGH" \
        "CSP $name contains 'unsafe-eval'" \
        "'unsafe-eval' allows eval-like constructs which can turn attacker-controlled data into code." \
        "Refactor code to avoid eval()/new Function() and remove 'unsafe-eval' from the CSP."
    fi
  }

  check_dir "default-src" "$default_dir"
  check_dir "script-src"  "$script_dir"
  check_dir "style-src"   "$style_dir"

  if [ -z "$object_dir" ]; then
    add_finding "LOW" \
      "CSP missing object-src directive" \
      "Without 'object-src', legacy plugin content such as Flash may be implicitly allowed, increasing attack surface." \
      "Set 'object-src 'none'' unless plugin content is explicitly required."
  else
    if ! echo "$object_dir" | grep -qi "object-src[[:space:]]*'none'"; then
      add_finding "MEDIUM" \
        "CSP object-src is not 'none'" \
        "Allowing plugin content can expose vulnerabilities in outdated plugin technologies." \
        "Harden CSP with 'object-src 'none'' unless there is a strict requirement for plugin content."
    fi
  fi
}

if [ -z "$CSP" ]; then
  add_finding "MEDIUM" \
    "Missing Content-Security-Policy header" \
    "Without CSP, the browser has fewer defenses against XSS, data injection, and malicious content inclusion." \
    "Design and deploy a CSP starting with 'default-src 'self';' and gradually tightening script, style, and frame sources."
else
  add_finding "INFO" \
    "Content-Security-Policy header detected" \
    "A CSP is present but may still be weak or misconfigured." \
    "Review the CSP for unsafe patterns ('unsafe-inline', '*') and tighten it where possible."
  analyze_csp "$CSP"
fi

#######################
# Referrer-Policy
#######################
REFP=$(get_header "Referrer-Policy")
if [ -z "$REFP" ]; then
  add_finding "LOW" \
    "Missing Referrer-Policy header" \
    "Without a Referrer-Policy, full URLs (including paths and query parameters) may be leaked to third-party sites." \
    "Set a policy such as 'Referrer-Policy: strict-origin-when-cross-origin' or a stricter option depending on your needs."
fi

#######################
# Permissions-Policy
#######################
PERMP=$(get_header "Permissions-Policy")
if [ -z "$PERMP" ]; then
  PERMP=$(get_header "Feature-Policy")
fi

if [ -z "$PERMP" ]; then
  add_finding "LOW" \
    "Missing Permissions-Policy (or Feature-Policy) header" \
    "Without Permissions-Policy, embedded content may request access to powerful browser features like camera, microphone, or geolocation." \
    "Define a Permissions-Policy restricting features, e.g. 'camera=(), microphone=(), geolocation=()' where appropriate."
fi

#######################
# Server / X-Powered-By
#######################
SERVER=$(get_header "Server")
if [ -n "$SERVER" ]; then
  add_finding "INFO" \
    "Server header reveals technology: $SERVER" \
    "Detailed server banners help attackers fingerprint software and versions to find known vulnerabilities." \
    "Configure the server to hide or minimize version details in the 'Server' header if possible."
fi

XPB=$(get_header "X-Powered-By")
if [ -n "$XPB" ]; then
  add_finding "INFO" \
    "X-Powered-By header reveals backend: $XPB" \
    "Revealing specific frameworks or versions can guide attackers to framework-specific exploits." \
    "Disable or sanitize the 'X-Powered-By' header at the framework or web server level."
fi

#######################
# CORS
#######################
ACAO=$(get_header "Access-Control-Allow-Origin")
if [ -n "$ACAO" ]; then
  if [ "$ACAO" == "*" ]; then
    add_finding "MEDIUM" \
      "CORS allows all origins (Access-Control-Allow-Origin: *)" \
      "Any external site can make cross-origin requests and possibly receive sensitive responses, especially if credentials are allowed." \
      "Restrict CORS to specific trusted origins and avoid '*' for sensitive APIs."
  else
    add_finding "INFO" \
      "CORS origin allowed: $ACAO" \
      "Overly broad CORS origins can still expose APIs to untrusted sites even if '*' is not used." \
      "Review CORS configuration to ensure only genuinely trusted domains are permitted."
  fi
fi

#######################
# Cookies
#######################
while read -r line; do
  cookie=$(echo "$line" | cut -d':' -f2-)
  name=$(echo "$cookie" | cut -d';' -f1 | sed 's/^[[:space:]]*//')
  low=$(echo "$cookie" | tr 'A-Z' 'a-z')

  if [ "$SCHEME" = "https" ] && [[ "$low" != *"secure"* ]]; then
    add_finding "HIGH" \
      "Cookie '$name' missing Secure flag" \
      "Without the Secure flag, cookies may be sent over HTTP, allowing interception by network attackers." \
      "Mark cookies as 'Secure' so they are only transmitted over HTTPS."
  fi

  if echo "$low" | grep -Eq "sess|session|auth|token" && [[ "$low" != *"httponly"* ]]; then
    add_finding "MEDIUM" \
      "Session-like cookie '$name' missing HttpOnly flag" \
      "If JavaScript can read session cookies, any XSS vulnerability can directly lead to account takeover." \
      "Mark authentication/session cookies as 'HttpOnly' so that JavaScript cannot access them."
  fi

  if [[ "$low" != *"samesite"* ]]; then
    add_finding "LOW" \
      "Cookie '$name' missing SameSite attribute" \
      "Cookies without SameSite protections are sent on cross-site requests, making CSRF attacks easier." \
      "Use 'SameSite=Lax' or 'SameSite=Strict' for most cookies; use 'SameSite=None; Secure' only when cross-site cookies are truly required."
  fi

done < <(grep -i "^Set-Cookie:" "$TMP_HDRS")

# ============================================================
#                  JSON OUTPUT (automation)
# ============================================================
if [ "$JSON_MODE" -eq 1 ]; then
  RAW_HEADERS=$(cat "$TMP_HDRS")
  RH_ESCAPED=$(json_escape "$RAW_HEADERS")
  TARGET_ESCAPED=$(json_escape "$URL")
  SCAN_ESCAPED=$(json_escape "$SCAN_TIME")

  echo "{"
  echo "  \"target\": \"${TARGET_ESCAPED}\","
  echo "  \"redirects\": \"$( [ $FOLLOW_REDIRECTS -eq 1 ] && echo FOLLOWING || echo DISABLED )\","
  echo "  \"scan_time\": \"${SCAN_ESCAPED}\","
  echo "  \"analysis_mode\": $( [ $ANALYSE -eq 1 ] && echo true || echo false ),"
  echo "  \"headers_raw\": \"${RH_ESCAPED}\","
  echo "  \"findings\": ["

  first=1

  output_json_group() {
    local severity="$1"; shift
    local -a items=("$@")

    for entry in "${items[@]}"; do
      IFS="|||" read -r title why fix <<< "$entry"
      title=$(json_escape "$title")
      why=$(json_escape "$why")
      fix=$(json_escape "$fix")

      if [ $first -eq 0 ]; then
        echo ","
      fi
      first=0

      echo -n "    {\"severity\":\"$severity\",\"title\":\"$title\""
      if [ "$ANALYSE" -eq 1 ]; then
        echo -n ",\"fix\":\"$fix\""
      fi
      echo -n "}"
    done
  }

  output_json_group "HIGH"   "${FINDINGS_HIGH[@]}"
  output_json_group "MEDIUM" "${FINDINGS_MEDIUM[@]}"
  output_json_group "LOW"    "${FINDINGS_LOW[@]}"
  output_json_group "INFO"   "${FINDINGS_INFO[@]}"

  echo
  echo "  ]"
  echo "}"

  rm -f "$TMP_HDRS"
  exit 0
fi

# ============================================================
#                  HUMAN REPORT PRINTING
# ============================================================

print_group() {
  local title="$1"
  local color_tag="$2"
  shift 2
  local -a items=("$@")

  echo ""
  echo -e "${color_tag} ${BOLD}${title}${RESET}"
  echo "------------------------------------------------------------"

  if [ ${#items[@]} -eq 0 ]; then
    echo "  (none)"
    return
  fi

  for entry in "${items[@]}"; do
    IFS="|||" read -r f_title f_why f_fix <<< "$entry"
    echo "- $f_title"
    if [ "$ANALYSE" -eq 1 ]; then
      [ -n "$f_why" ] && echo "    WHY: $f_why"
      [ -n "$f_fix" ] && echo "    FIX: $f_fix"
    fi
    echo ""
  done
}

clear
echo "============================================================"
echo -e "        ${BOLD}Header Security Analysis Report${RESET}"
echo "============================================================"
echo "Target   : $URL"
if [ $FOLLOW_REDIRECTS -eq 1 ]; then
  echo "Redirects: FOLLOWING"
else
  echo "Redirects: DISABLED (--noredirect)"
fi
echo "Scan Time: $SCAN_TIME"
echo "Analysis : $( [ $ANALYSE -eq 1 ] && echo "Detailed (WHY/FIX enabled)" || echo "Summary only" )"
echo "============================================================"
echo ""

echo -e "${MAGENTA}Raw Response Headers${RESET}"
echo "------------------------------------------------------------"
cat "$TMP_HDRS"
echo "------------------------------------------------------------"

print_group "HIGH RISK ISSUES"   "$TAG_HIGH"   "${FINDINGS_HIGH[@]}"
print_group "MEDIUM RISK ISSUES" "$TAG_MEDIUM" "${FINDINGS_MEDIUM[@]}"
print_group "LOW RISK ISSUES"    "$TAG_LOW"    "${FINDINGS_LOW[@]}"
print_group "INFORMATIONAL"      "$TAG_INFO"   "${FINDINGS_INFO[@]}"

echo ""
echo "============================================================"
echo "End of report"
echo "============================================================"

rm -f "$TMP_HDRS"

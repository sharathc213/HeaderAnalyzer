Param(
    # No redirect flag (full name: -NoRedirect, alias: -nr)
    [Alias('nr')]
    [switch]$NoRedirect,

    # Analysis mode (WHY + FIX). Use -Analysis or -A
    [Alias('A')]
    [switch]$Analysis,

    # JSON output mode. Use -Json or -j
    [Alias('j')]
    [switch]$Json,

    # Target URL (positional)
    [Parameter(Mandatory = $true, Position = 0)]
    [string]$Url
)

# ======================
# Simple Tags (no ANSI)
# ======================
$TAG_HIGH   = "[HIGH]"
$TAG_MEDIUM = "[MEDIUM]"
$TAG_LOW    = "[LOW]"
$TAG_INFO   = "[INFO]"
$TAG_ERROR  = "[ERROR]"

# ======================
# Storage Arrays (script scope)
# ======================
$script:FindHigh   = @()
$script:FindMedium = @()
$script:FindLow    = @()
$script:FindInfo   = @()

function Add-Finding {
    param(
        [string]$Severity,
        [string]$Title,
        [string]$Why,
        [string]$Fix
    )

    $entry = [PSCustomObject]@{
        title = $Title
        why   = $Why
        fix   = $Fix
    }

    switch ($Severity) {
        "HIGH"   { $script:FindHigh   += $entry }
        "MEDIUM" { $script:FindMedium += $entry }
        "LOW"    { $script:FindLow    += $entry }
        "INFO"   { $script:FindInfo   += $entry }
    }
}

# ======================
# Fetch via Invoke-WebRequest
# ======================
$ScanTime = Get-Date -Format "yyyy-MM-dd HH:mm:ss zzz"

$invokeParams = @{
    Uri         = $Url
    Method      = 'Head'
    ErrorAction = 'Stop'
}

if ($NoRedirect) {
    $invokeParams.MaximumRedirection = 0
}

try {
    $resp = Invoke-WebRequest @invokeParams
}
catch {
    if ($Json) {
        Write-Output "{""error"":""Failed to fetch URL"",""target"":""$Url""}"
    } else {
        Write-Host "$TAG_ERROR Failed to fetch $Url" -ForegroundColor Red
        Write-Host "Reason: $($_.Exception.Message)"
    }
    exit 1
}

# Raw headers for display only
$rawContent = $resp.RawContent
if ($rawContent -match "(`r`n){2}") {
    $rawHeaders = ($rawContent -split "(`r`n){2}", 2)[0]
} else {
    $rawHeaders = $rawContent
}

# Use the official Headers collection for analysis
$Headers = @{}
foreach ($key in $resp.Headers.Keys) {
    $Headers[$key] = ($resp.Headers[$key] -join ", ")
}

function Get-Header {
    param([string]$Name)
    $Headers.Keys |
        Where-Object { $_ -ieq $Name } |
        ForEach-Object { $Headers[$_] }
}

# ======================
# Security Checks
# ======================
$Scheme = ($Url -split "://")[0].ToLower()

# ---- HTTPS check ----
if ($Scheme -ne "https") {
    Add-Finding "HIGH" "Connection is not over HTTPS (using '$Scheme')" `
        "Traffic can be intercepted or modified by attackers on the network (MITM attacks)." `
        "Serve the site over HTTPS only, redirect HTTP to HTTPS, and configure HSTS."
}

# ---- HSTS ----
$HSTS = Get-Header "Strict-Transport-Security"
if (-not $HSTS) {
    Add-Finding "MEDIUM" "Missing Strict-Transport-Security (HSTS)" `
        "Without HSTS, users can be downgraded from HTTPS to HTTP via SSL stripping while thinking they are secure." `
        "Add 'Strict-Transport-Security: max-age=15552000; includeSubDomains; preload' on HTTPS responses."
} else {
    Add-Finding "INFO" "HSTS enabled: $HSTS" `
        "HSTS helps prevent protocol downgrade and cookie hijacking on HTTPS sites." `
        "Keep HSTS enabled long-term; consider preload where appropriate."

    if ($HSTS -match "max-age=([0-9]+)") {
        $maxAge     = [int]$matches[1]
        $daysLeft   = [math]::Floor($maxAge / 86400)
        $expireDate = (Get-Date).AddSeconds($maxAge)

        Add-Finding "INFO" "HSTS expiry estimate: $expireDate (about $daysLeft days from now)" `
            "HSTS ensures browsers keep using HTTPS for a period after first contact; understanding expiry helps plan renewals." `
            "Keep HSTS configured permanently; browsers refresh the timer on each response with HSTS."
    } else {
        Add-Finding "LOW" "HSTS is present but max-age could not be parsed" `
            "If max-age is malformed, browsers may ignore HSTS or behave inconsistently." `
            "Ensure HSTS uses a valid integer max-age, e.g. 'max-age=15552000'."
    }
}

# ---- X-Content-Type-Options ----
$XCTO = Get-Header "X-Content-Type-Options"
if (-not $XCTO) {
    Add-Finding "MEDIUM" "Missing X-Content-Type-Options header" `
        "Browsers may MIME-sniff and treat non-JS content as executable JavaScript, enabling XSS attacks." `
        "Add 'X-Content-Type-Options: nosniff' to responses, especially for user-uploaded or dynamic content."
} elseif ($XCTO.Trim().ToLower() -ne "nosniff") {
    Add-Finding "LOW" "X-Content-Type-Options header is not 'nosniff' (value: $XCTO)" `
        "A non-standard value means browsers may ignore the header and still MIME-sniff content." `
        "Set the header exactly to 'X-Content-Type-Options: nosniff'."
}

# ---- X-Frame-Options / CSP frame-ancestors ----
$XFO = Get-Header "X-Frame-Options"
$CSP = Get-Header "Content-Security-Policy"

if (-not $XFO -and (-not $CSP -or $CSP.ToLower() -notmatch "frame-ancestors")) {
    Add-Finding "MEDIUM" "No clickjacking protection (missing X-Frame-Options and CSP frame-ancestors)" `
        "Without clickjacking protection, the site can be embedded in attacker-controlled iframes to trick users into unintended actions." `
        "Add 'X-Frame-Options: DENY' or implement CSP with a strict 'frame-ancestors' directive, e.g. 'frame-ancestors ''none'''."
}

# ---- CSP Deep Analysis ----
function Analyze-CSP {
    param([string]$Csp)

    $directives = $Csp -split ";"

    $defaultDir = $directives | Where-Object { $_.TrimStart() -match "^default-src" }
    $scriptDir  = $directives | Where-Object { $_.TrimStart() -match "^script-src" }
    $styleDir   = $directives | Where-Object { $_.TrimStart() -match "^style-src" }
    $objectDir  = $directives | Where-Object { $_.TrimStart() -match "^object-src" }

    if (-not $defaultDir) {
        Add-Finding "MEDIUM" "CSP missing default-src directive" `
            "Without 'default-src', many resource types may fall back to an overly permissive configuration." `
            "Define 'default-src ''self'';' and override specific types with more granular directives where needed."
    }

    function Check-Dir {
        param(
            [string]$Name,
            [string]$Dir
        )

        if (-not $Dir) { return }

        $low = $Dir.ToLower()

        if ($low -match "\s\*") {
            Add-Finding "MEDIUM" "CSP $Name allows '*'" `
                "Using '*' for $Name allows loading from any origin, weakening protection against XSS and data exfiltration." `
                "Replace '*' with explicit trusted origins, such as 'self' and specific CDNs or internal domains."
        }

        if ($low -match "'unsafe-inline'") {
            Add-Finding "HIGH" "CSP $Name contains 'unsafe-inline'" `
                "'unsafe-inline' allows inline JavaScript or styles to run, making XSS exploitation significantly easier." `
                "Remove inline code where possible and use nonces or hashes in CSP, e.g. 'script-src ''self'' ''nonce-random'';'."
        }

        if ($low -match "'unsafe-eval'") {
            Add-Finding "HIGH" "CSP $Name contains 'unsafe-eval'" `
                "'unsafe-eval' allows eval-like constructs which can turn attacker-controlled data into code." `
                "Refactor code to avoid eval()/new Function() and remove 'unsafe-eval' from the CSP."
        }
    }

    Check-Dir -Name "default-src" -Dir $defaultDir
    Check-Dir -Name "script-src"  -Dir $scriptDir
    Check-Dir -Name "style-src"   -Dir $styleDir

    if (-not $objectDir) {
        Add-Finding "LOW" "CSP missing object-src directive" `
            "Without 'object-src', legacy plugin content such as Flash may be implicitly allowed, increasing attack surface." `
            "Set 'object-src ''none''' unless plugin content is explicitly required."
    } else {
        if ($objectDir -notmatch "object-src\s*'none'") {
            Add-Finding "MEDIUM" "CSP object-src is not 'none'" `
                "Allowing plugin content can expose vulnerabilities in outdated plugin technologies." `
                "Harden CSP with 'object-src ''none''' unless there is a strict requirement for plugin content."
        }
    }
}

if (-not $CSP) {
    Add-Finding "MEDIUM" "Missing Content-Security-Policy header" `
        "Without CSP, the browser has fewer defenses against XSS, data injection, and malicious content inclusion." `
        "Design and deploy a CSP starting with 'default-src ''self'';' and gradually tightening script, style, and frame sources."
} else {
    Add-Finding "INFO" "Content-Security-Policy header detected" `
        "A CSP is present but may still be weak or misconfigured." `
        "Review the CSP for unsafe patterns ('unsafe-inline', '*') and tighten it where possible."
    Analyze-CSP -Csp $CSP
}

# ---- Referrer-Policy ----
$RefP = Get-Header "Referrer-Policy"
if (-not $RefP) {
    Add-Finding "LOW" "Missing Referrer-Policy header" `
        "Without a Referrer-Policy, full URLs (including paths and query parameters) may be leaked to third-party sites." `
        "Set a policy such as 'Referrer-Policy: strict-origin-when-cross-origin' or a stricter option depending on your needs."
}

# ---- Permissions-Policy ----
$PermP = Get-Header "Permissions-Policy"
if (-not $PermP) {
    $PermP = Get-Header "Feature-Policy"
}
if (-not $PermP) {
    Add-Finding "LOW" "Missing Permissions-Policy (or Feature-Policy) header" `
        "Without Permissions-Policy, embedded content may request access to powerful browser features like camera, microphone, or geolocation." `
        "Define a Permissions-Policy restricting features, e.g. 'camera=(), microphone=(), geolocation=()' where appropriate."
}

# ---- Server / X-Powered-By ----
$Server = Get-Header "Server"
if ($Server) {
    Add-Finding "INFO" "Server header reveals technology: $Server" `
        "Detailed server banners help attackers fingerprint software and versions to find known vulnerabilities." `
        "Configure the server to hide or minimize version details in the 'Server' header if possible."
}

$XPB = Get-Header "X-Powered-By"
if ($XPB) {
    Add-Finding "INFO" "X-Powered-By header reveals backend: $XPB" `
        "Revealing specific frameworks or versions can guide attackers to framework-specific exploits." `
        "Disable or sanitize the 'X-Powered-By' header at the framework or web server level."
}

# ---- CORS ----
$ACAO = Get-Header "Access-Control-Allow-Origin"
if ($ACAO) {
    if ($ACAO -eq "*") {
        Add-Finding "MEDIUM" "CORS allows all origins (Access-Control-Allow-Origin: *)" `
            "Any external site can make cross-origin requests and possibly receive sensitive responses, especially if credentials are allowed." `
            "Restrict CORS to specific trusted origins and avoid '*' for sensitive APIs."
    } else {
        Add-Finding "INFO" "CORS origin allowed: $ACAO" `
            "Overly broad CORS origins can still expose APIs to untrusted sites even if '*' is not used." `
            "Review CORS configuration to ensure only genuinely trusted domains are permitted."
    }
}

# ---- Cookies ----
$cookieValues = $resp.Headers['Set-Cookie']
if ($cookieValues) {
    foreach ($cookie in $cookieValues) {
        $name = ($cookie -split ";")[0].Trim()
        $low  = $cookie.ToLower()

        if ($Scheme -eq "https" -and $low -notmatch "secure") {
            Add-Finding "HIGH" "Cookie '$name' missing Secure flag" `
                "Without the Secure flag, cookies may be sent over HTTP, allowing interception by network attackers." `
                "Mark cookies as 'Secure' so they are only transmitted over HTTPS."
        }

        if ($name -match "sess|session|auth|token" -and $low -notmatch "httponly") {
            Add-Finding "MEDIUM" "Session-like cookie '$name' missing HttpOnly flag" `
                "If JavaScript can read session cookies, any XSS vulnerability can directly lead to account takeover." `
                "Mark authentication/session cookies as 'HttpOnly' so that JavaScript cannot access them."
        }

        if ($low -notmatch "samesite") {
            Add-Finding "LOW" "Cookie '$name' missing SameSite attribute" `
                "Cookies without SameSite protections are sent on cross-site requests, making CSRF attacks easier." `
                "Use 'SameSite=Lax' or 'SameSite=Strict' for most cookies; use 'SameSite=None; Secure' only when cross-site cookies are truly required."
        }
    }
}

# ======================
# JSON OUTPUT
# ======================
if ($Json) {
    $jsonObj = [PSCustomObject]@{
        target        = $Url
        redirects     = $(if ($NoRedirect) { "DISABLED" } else { "FOLLOWING" })
        scan_time     = $ScanTime
        analysis_mode = $Analysis.IsPresent
        headers_raw   = $rawHeaders
        findings      = @()
    }

    $addJsonFinding = {
        param($severity, $entry)
        if ($Analysis) {
            $jsonObj.findings += [pscustomobject]@{
                severity = $severity
                title    = $entry.title
                fix      = $entry.fix
            }
        } else {
            $jsonObj.findings += [pscustomobject]@{
                severity = $severity
                title    = $entry.title
            }
        }
    }

    foreach ($x in $script:FindHigh)   { &$addJsonFinding "HIGH"   $x }
    foreach ($x in $script:FindMedium) { &$addJsonFinding "MEDIUM" $x }
    foreach ($x in $script:FindLow)    { &$addJsonFinding "LOW"    $x }
    foreach ($x in $script:FindInfo)   { &$addJsonFinding "INFO"   $x }

    $jsonObj | ConvertTo-Json -Depth 6
    exit 0
}

# ======================
# HUMAN REPORT
# ======================
Clear-Host
Write-Host "============================================================"
Write-Host "        Header Security Analysis Report"
Write-Host "============================================================"
Write-Host "Target   : $Url"
Write-Host ("Redirects: " + $(if ($NoRedirect) { "DISABLED (--NoRedirect)" } else { "FOLLOWING" }))
Write-Host "Scan Time: $ScanTime"
Write-Host ("Analysis : " + $(if ($Analysis) { "Detailed (WHY/FIX enabled)" } else { "Summary only" }))
Write-Host "============================================================"
Write-Host ""

Write-Host "Raw Response Headers" -ForegroundColor Magenta
Write-Host "------------------------------------------------------------"
Write-Host $rawHeaders
Write-Host "------------------------------------------------------------"

function Print-Group {
    param(
        [string]$Title,
        [string]$ColorTag,
        [array]$Items
    )

    switch ($ColorTag) {
        "[HIGH]"   { $color = "Red" }
        "[MEDIUM]" { $color = "Yellow" }
        "[LOW]"    { $color = "Blue" }
        "[INFO]"   { $color = "Cyan" }
        default    { $color = "White" }
    }

    Write-Host ""
    Write-Host "$ColorTag $Title" -ForegroundColor $color
    Write-Host "------------------------------------------------------------"

    if (-not $Items -or $Items.Count -eq 0) {
        Write-Host "  (none)"
        return
    }

    foreach ($entry in $Items) {
        Write-Host "- $($entry.title)"
        if ($Analysis) {
            if ($entry.why) { Write-Host "    WHY: $($entry.why)" }
            if ($entry.fix) { Write-Host "    FIX: $($entry.fix)" }
        }
        Write-Host ""
    }
}

Print-Group "HIGH RISK ISSUES"   $TAG_HIGH   $script:FindHigh
Print-Group "MEDIUM RISK ISSUES" $TAG_MEDIUM $script:FindMedium
Print-Group "LOW RISK ISSUES"    $TAG_LOW    $script:FindLow
Print-Group "INFORMATIONAL"      $TAG_INFO   $script:FindInfo

Write-Host ""
Write-Host "============================================================"
Write-Host "End of report"
Write-Host "============================================================"

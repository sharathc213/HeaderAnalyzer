# HeaderAnalyzer

HeaderAnalyzer is a lightweight CLI tool for analyzing HTTP response headers for common security best practices.

## Supported Platforms

* **Linux/macOS** (Bash script: `HeaderAnalyzer.sh`)
* **Windows** (PowerShell script: `HeaderAnalyzer.ps1`)

## Features

* Checks for important security headers:

  * Strict-Transport-Security (HSTS)
  * X-Content-Type-Options
  * X-Frame-Options / CSP `frame-ancestors`
  * Content-Security-Policy (deep inspection)
  * Referrer-Policy
  * Permissions-Policy
  * CORS (`Access-Control-Allow-Origin`)
  * Cookie flags: **Secure**, **HttpOnly**, **SameSite**
* Severity grouping: **HIGH**, **MEDIUM**, **LOW**, **INFO**
* JSON output for automation
* Optional deep analysis mode (`-A` / `--analysis`)

---

## Linux/macOS Usage (Bash)

### Make executable:

```bash
chmod +x HeaderAnalyzer.sh
```

### Basic usage:

```bash
./HeaderAnalyzer.sh https://example.com
```

### Options:

```
-nr, --noredirect   Do not follow redirects
-A,  --analysis     Enable WHY/FIX details
-j,  --json         Output JSON instead of report
```

---

## Windows Usage (PowerShell)

### Run:

```powershell
.\HeaderAnalyzer.ps1 https://example.com
```

### Options:

```
-nr     Disable redirects
-A      Enable WHY/FIX details
-j      JSON output
```



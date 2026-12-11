#!/usr/bin/env pwsh
<#
.SYNOPSIS
    ByteCheck Pro - Developer Security & Vibe-Coding Governance Hotspot Scanner
.DESCRIPTION
    Scans active codebase diffs or source directories for subtle AI-generated security flaws:
    - BOLA / IDOR authorization gaps
    - Hardcoded API keys and secrets
    - Missing query bounds / Denial-of-Wallet holes (unbounded .find() or missing .limit())
    - Command injection / unescaped shell execution
    - Client bundle leaks via NEXT_PUBLIC_*
    - Overly permissive CORS policies
#>
[CmdletBinding()]
param (
    [string]$TargetDir = (Get-Location).Path,
    [switch]$DiffOnly,
    [switch]$Json
)

Write-Host "========================================================================" -ForegroundColor Magenta
Write-Host " 🛡️ ByteCheck Pro: Developer Vibe-Coding Security Hotspot Scanner" -ForegroundColor Cyan
Write-Host " Target Path: $TargetDir" -ForegroundColor DarkGray
Write-Host "========================================================================" -ForegroundColor Magenta

$findings = [System.Collections.Generic.List[PSCustomObject]]::new()

# File extensions to audit
$includeExt = @("*.ts", "*.tsx", "*.js", "*.jsx", "*.py", "*.go", "*.rs", "*.php", "*.env*", "*.json")

# Exclude directories
$excludeDirs = @("node_modules", ".git", ".next", "dist", "build", "coverage", ".venv", "vendor")

$files = Get-ChildItem -Path $TargetDir -Recurse -File -Include $includeExt -ErrorAction SilentlyContinue |
    Where-Object { 
        $rel = $_.FullName.Replace($TargetDir, "")
        $skip = $false
        foreach ($ex in $excludeDirs) {
            if ($rel -match "[\\/]$ex[\\/]") { $skip = $true; break }
        }
        -not $skip
    }

Write-Host "[*] Analyzing $($files.Count) project files for subtle AI code landmines..." -ForegroundColor DarkCyan

foreach ($file in $files) {
    $lines = Get-Content $file.FullName -ErrorAction SilentlyContinue
    $relPath = $file.FullName.Replace($TargetDir, "").TrimStart("\/")
    
    for ($i = 0; $i -lt $lines.Count; $i++) {
        $line = $lines[$i]
        $lineNum = $i + 1

        # 1. Secret / Key Leakage
        if ($line -match "(sk-[a-zA-Z0-9]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z-_]{35}|ghp_[a-zA-Z0-9]{36})") {
            $findings.Add([PSCustomObject]@{
                File = $relPath
                Line = $lineNum
                Severity = "CRITICAL"
                Category = "Secret Leakage"
                Snippet = $line.Trim().Substring(0, [Math]::Min(80, $line.Trim().Length))
                Remediation = "Exposed API Key detected. Move secret immediately to .env and gitignore."
            })
        }

        # 2. CORS Wildcard
        if ($line -match "Access-Control-Allow-Origin.*[*]" -or $line -match 'cors\(\s*\{\s*origin:\s*[*]') {
            $findings.Add([PSCustomObject]@{
                File = $relPath
                Line = $lineNum
                Severity = "HIGH"
                Category = "Overly Permissive CORS"
                Snippet = $line.Trim()
                Remediation = "CORS set to wildcard (*). Restrict origin to production domain."
            })
        }

        # 3. Unbounded Queries / Denial-of-Wallet
        if ($line -match "(findMany|findAll|find)\(\s*\{\s*(where|\})") {
            if ($line -notmatch "take:|limit:" -and $line -notmatch "pagination") {
                $findings.Add([PSCustomObject]@{
                    File = $relPath
                    Line = $lineNum
                    Severity = "MEDIUM"
                    Category = "Denial-of-Wallet / Unbounded Query"
                    Snippet = $line.Trim()
                    Remediation = "Database query missing hard .limit(N) / take: N bound. Could crash node or OOM on large datasets."
                })
            }
        }

        # 4. Command Injection / Subprocess
        if ($line -match "subprocess\.(Popen|call|check_output|run).*shell\s*=\s*True" -or $line -match "child_process\.(exec|execSync)\(") {
            if ($line -notmatch "parameterized|escape") {
                $findings.Add([PSCustomObject]@{
                    File = $relPath
                    Line = $lineNum
                    Severity = "HIGH"
                    Category = "Command Injection Risk"
                    Snippet = $line.Trim()
                    Remediation = "Shell execution detected. Use parameterized array execution instead of shell=True / raw exec."
                })
            }
        }

        # 5. Dangerous Client Exposure
        if ($line -match "NEXT_PUBLIC_.*(SECRET|KEY|PASSWORD|TOKEN|AUTH)") {
            $findings.Add([PSCustomObject]@{
                File = $relPath
                Line = $lineNum
                Severity = "CRITICAL"
                Category = "Client Bundle Secret Leak"
                Snippet = $line.Trim()
                Remediation = "Secret named with NEXT_PUBLIC_* prefix will be bundled into public browser JS!"
            })
        }

        # 6. Potential BOLA / IDOR Pattern
        if ($line -match "(params|query)\.(id|userId|projectId)" -and $line -match "(delete|update|destroy)") {
            $findings.Add([PSCustomObject]@{
                File = $relPath
                Line = $lineNum
                Severity = "MEDIUM"
                Category = "Potential BOLA / IDOR"
                Snippet = $line.Trim()
                Remediation = "Modifying resource based on client-supplied ID. Verify session user actually owns this record."
            })
        }
    }
}

Write-Host ""
if ($findings.Count -eq 0) {
    Write-Host "[✓] ByteCheck Pro Passed! No high-severity vibe-coding landmines detected." -ForegroundColor Green
    Write-Host "========================================================================" -ForegroundColor Magenta
    exit 0
}

Write-Host "[!] Found $($findings.Count) security hotspot(s) requiring second-pair-of-eyes review:" -ForegroundColor Yellow
Write-Host ""

foreach ($f in $findings) {
    $color = switch ($f.Severity) {
        "CRITICAL" { "Red" }
        "HIGH"     { "DarkYellow" }
        "MEDIUM"   { "Yellow" }
        default    { "White" }
    }
    Write-Host "[$($f.Severity)] $($f.Category)" -ForegroundColor $color
    Write-Host "  -> File: $($f.File):$($f.Line)" -ForegroundColor White
    Write-Host "  -> Snippet: $($f.Snippet)" -ForegroundColor DarkGray
    Write-Host "  -> Fix: $($f.Remediation)" -ForegroundColor Cyan
    Write-Host ""
}

Write-Host "========================================================================" -ForegroundColor Magenta
Write-Host " Scan complete. Review flagged lines before committing or deploying." -ForegroundColor DarkCyan

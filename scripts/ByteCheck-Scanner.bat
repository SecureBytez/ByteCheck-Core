@echo off
setlocal EnableExtensions DisableDelayedExpansion
title ByteCheck IT Intake Scanner

echo ========================================================================
echo  [ByteCheck] Third-Party AI Application IT Intake Scanner
echo  SecureBytez - Institutional Compliance ^& Security Verification
echo ========================================================================
echo.

set "SCRIPT_DIR=%~dp0"
if "%SCRIPT_DIR:~-1%"=="\" set "SCRIPT_DIR=%SCRIPT_DIR:~0,-1%"
for %%I in ("%SCRIPT_DIR%\..") do set "ROOT_DIR=%%~fI"

set "TARGET_DIR=%~1"
if defined TARGET_DIR goto :validate_target

echo [!] No project folder was provided.
echo.
echo Usage:
echo   1. Drag and drop any project folder directly onto this .bat file.
echo   2. Or paste/enter the folder path manually below:
echo.
set /p "TARGET_DIR=Enter Project Path to Audit: "

:validate_target
if not defined TARGET_DIR (
    echo.
    echo [-] Error: No project path was entered.
    goto :finish_fail
)

REM Strip accidental surrounding quotes
set "TARGET_DIR=%TARGET_DIR:"=%"
REM Strip trailing backslash (except drive roots like C:\) to prevent CLI quote-escaping bugs
if not "%TARGET_DIR:~3%"=="" if "%TARGET_DIR:~-1%"=="\" set "TARGET_DIR=%TARGET_DIR:~0,-1%"

if not exist "%TARGET_DIR%" (
    echo.
    setlocal EnableDelayedExpansion
    echo [-] Error: Path "!TARGET_DIR!" does not exist.
    endlocal
    goto :finish_fail
)

if not exist "%TARGET_DIR%\*" (
    echo.
    setlocal EnableDelayedExpansion
    echo [-] Error: "!TARGET_DIR!" is a file, not a folder.
    endlocal
    echo     Please drag and drop a project FOLDER onto ByteCheck-Dropzone.bat.
    goto :finish_fail
)

echo.
setlocal EnableDelayedExpansion
echo [*] Target Project: !TARGET_DIR!
endlocal
echo.
echo Select Intended Application Domain:
echo   [Enter] Standard Web App / SaaS (Universal Security Hygiene - Zero False Positives)
echo   [1]     Commercial, Restaurant ^& POS (MRCNTL + PCI-DSS + Kiosk/POS Hardening)
echo   [2]     Enterprise B2B SaaS (SOC 2 Readiness + Multi-Tenancy + Corporate PII)
echo   [3]     Higher Education ^& Research (FERPA + HECVAT + AI Zero-Retention ^| No COPPA Taint)
echo   [4]     K-12 Schools ^& Youth Platforms (COPPA Under-13 + SDPC Tracking Bans + FERPA)
echo   [5]     Healthcare ^& Life Sciences (HIPAA OCR Technical Safeguards + PHI)
echo   [6]     Comprehensive / All Packs (Warning: May produce false alarms on out-of-domain code)
echo.
set "CHOICE="
set /p "CHOICE=Select Domain Profile [Default=Enter (Standard)]: "
if defined CHOICE set "CHOICE=%CHOICE:"=%"

set "POLICY=general"
set "EXTRA_RULE_PATHS="
set "CROSSWALK_FLAGS="

if "%CHOICE%"=="" (
    set "POLICY=general"
    if exist "%ROOT_DIR%\rules\threat_hunting\insider_threat_and_backdoors.json" (
        set "EXTRA_RULE_PATHS=%ROOT_DIR%\rules\threat_hunting\insider_threat_and_backdoors.json"
    )
) else if "%CHOICE%"=="1" (
    set "POLICY=corp"
    set "EXTRA_RULE_PATHS=%ROOT_DIR%\rules\mrcntl_restaurant_saas_rules.json,%ROOT_DIR%\rules\finance\pci_dss.json,%ROOT_DIR%\rules\threat_hunting\insider_threat_and_backdoors.json"
    set "CROSSWALK_FLAGS=--soc2"
) else if "%CHOICE%"=="2" (
    set "POLICY=corp"
    set "EXTRA_RULE_PATHS=%ROOT_DIR%\rules\corp\corporate_governance_custom.json,%ROOT_DIR%\rules\finance\pci_dss.json,%ROOT_DIR%\rules\threat_hunting\insider_threat_and_backdoors.json"
    set "CROSSWALK_FLAGS=--soc2"
) else if "%CHOICE%"=="3" (
    set "POLICY=higher_ed"
    set "EXTRA_RULE_PATHS=%ROOT_DIR%\rules\edu\campus_lab_custom.json,%ROOT_DIR%\rules\edu\ferpa_core.json,%ROOT_DIR%\rules\threat_hunting\insider_threat_and_backdoors.json"
    set "CROSSWALK_FLAGS=--hecvat"
) else if "%CHOICE%"=="4" (
    set "POLICY=k12"
    set "EXTRA_RULE_PATHS=%ROOT_DIR%\rules\edu\ferpa_core.json,%ROOT_DIR%\rules\threat_hunting\insider_threat_and_backdoors.json"
    set "CROSSWALK_FLAGS=--sdpc"
) else if "%CHOICE%"=="5" (
    set "POLICY=healthcare"
    set "EXTRA_RULE_PATHS=%ROOT_DIR%\rules\healthcare\hipaa_core.json,%ROOT_DIR%\rules\healthcare\hospital_biomed_custom.json,%ROOT_DIR%\rules\threat_hunting\insider_threat_and_backdoors.json"
    set "CROSSWALK_FLAGS=--hipaa"
) else if "%CHOICE%"=="6" (
    set "POLICY=corp"
    set "EXTRA_RULE_PATHS=%ROOT_DIR%\rules"
    set "CROSSWALK_FLAGS=--soc2 --hipaa --hecvat"
) else (
    echo.
    setlocal EnableDelayedExpansion
    echo [!] Unrecognized choice "!CHOICE!" - defaulting to Standard Web App / SaaS.
    endlocal
    set "POLICY=general"
    if exist "%ROOT_DIR%\rules\threat_hunting\insider_threat_and_backdoors.json" (
        set "EXTRA_RULE_PATHS=%ROOT_DIR%\rules\threat_hunting\insider_threat_and_backdoors.json"
    )
)

echo.
setlocal EnableDelayedExpansion
echo [*] Launching ByteCheck Intake Audit on: !TARGET_DIR!
echo [*] Enforced Domain Profile: !POLICY!
if defined EXTRA_RULE_PATHS echo [*] Domain-Specific Rule Packs: Active (Domain-scoped to prevent report taint)
endlocal
echo [*] Generating: Visual Report + Executive PDF Certificate + Compliance Crosswalks...
echo.

set "RUNNER_MODE="
if exist "%SCRIPT_DIR%\bytecheck.py" (
    where python >nul 2>&1
    if not errorlevel 1 set "RUNNER_MODE=python"
)
if not defined RUNNER_MODE if exist "%SCRIPT_DIR%\bytecheck.exe" set "RUNNER_MODE=local_exe"
if not defined RUNNER_MODE if exist "%ROOT_DIR%\bytecheck.exe" set "RUNNER_MODE=root_exe"

if not defined RUNNER_MODE (
    echo [-] Error: Could not find Python + bytecheck.py or bytecheck.exe.
    echo     Install Python 3 or place bytecheck.exe next to this .bat file.
    goto :finish_fail
)

if "%RUNNER_MODE%"=="python" (
    if defined EXTRA_RULE_PATHS (
        python "%SCRIPT_DIR%\bytecheck.py" "%TARGET_DIR%" --policy %POLICY% --custom-rules "%EXTRA_RULE_PATHS%" %CROSSWALK_FLAGS% --poc --no-pdf
    ) else (
        python "%SCRIPT_DIR%\bytecheck.py" "%TARGET_DIR%" --policy %POLICY% %CROSSWALK_FLAGS% --poc --no-pdf
    )
) else if "%RUNNER_MODE%"=="local_exe" (
    if defined EXTRA_RULE_PATHS (
        "%SCRIPT_DIR%\bytecheck.exe" "%TARGET_DIR%" --policy %POLICY% --custom-rules "%EXTRA_RULE_PATHS%" %CROSSWALK_FLAGS% --poc --no-pdf
    ) else (
        "%SCRIPT_DIR%\bytecheck.exe" "%TARGET_DIR%" --policy %POLICY% %CROSSWALK_FLAGS% --poc --no-pdf
    )
) else (
    if defined EXTRA_RULE_PATHS (
        "%ROOT_DIR%\bytecheck.exe" "%TARGET_DIR%" --policy %POLICY% --custom-rules "%EXTRA_RULE_PATHS%" %CROSSWALK_FLAGS% --poc --no-pdf
    ) else (
        "%ROOT_DIR%\bytecheck.exe" "%TARGET_DIR%" --policy %POLICY% %CROSSWALK_FLAGS% --poc --no-pdf
    )
)

set "SCAN_EXIT=%ERRORLEVEL%"
echo.

if exist "%TARGET_DIR%\bytecheck_audit_report.html" (
    setlocal EnableDelayedExpansion
    echo [+] HTML Report generated: !TARGET_DIR!\bytecheck_audit_report.html
    endlocal
    if not defined BYTECHECK_NO_OPEN (
        start "" "%TARGET_DIR%\bytecheck_audit_report.html"
    )
) else (
    echo [!] Audit finished with exit code %SCAN_EXIT%, and no HTML report was found in the target folder.
)

if not defined BYTECHECK_NO_PAUSE pause
exit /b %SCAN_EXIT%

:finish_fail
echo.
if not defined BYTECHECK_NO_PAUSE pause
exit /b 1

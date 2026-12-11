import os
import sys
import re
import argparse
import hashlib
from datetime import datetime

# Rule definitions with severity, category, regex, and actionable fixes
RULES = [
    # --- 1. CREDENTIALS & SECRETS ---
    {
        "id": "SEC-001",
        "category": "Hardcoded Secret / API Token",
        "severity": "CRITICAL",
        "pattern": re.compile(r"(sk-[a-zA-Z0-9]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z-_]{35}|ghp_[a-zA-Z0-9]{36}|xox[baprs]-[0-9a-zA-Z]{10,})"),
        "remediation": "Exposed live API key or token. Move to .env immediately and revoke current key."
    },
    {
        "id": "SEC-002",
        "category": "Private Key / Certificate Disclosure",
        "severity": "CRITICAL",
        "pattern": re.compile(r"-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
        "remediation": "Embedded cryptographic private key. Store keys outside source control."
    },
    {
        "id": "SEC-003",
        "category": "Client Bundle Secret Leak",
        "severity": "CRITICAL",
        "pattern": re.compile(r"NEXT_PUBLIC_.*(?:SECRET|PRIVATE|PASSWORD|SERVICE_ROLE|DATABASE|CONN)|NEXT_PUBLIC_(?!.*(?:PUBLISHABLE_KEY|ANON_KEY|PUBLIC_KEY|CLIENT_KEY)).*(?:KEY|TOKEN|AUTH)", re.I),
        "remediation": "NEXT_PUBLIC_* variables are permanently bundled into public browser JS. Strip NEXT_PUBLIC_ prefix for private credentials. Public keys (PUBLISHABLE_KEY, ANON_KEY, PUBLIC_KEY, CLIENT_KEY) are permitted."
    },

    # --- 2. INJECTION RISKS ---
    {
        "id": "INJ-001",
        "category": "Command Injection Risk",
        "severity": "HIGH",
        "pattern": re.compile(r"(subprocess\.(Popen|call|check_output|run).*shell\s*=\s*True|child_process\.(exec|execSync)\(|os\.system\()"),
        "remediation": "Unescaped shell execution. Pass command arguments as an array instead of using shell=True or raw string concatenation."
    },
    {
        "id": "INJ-002",
        "category": "Raw SQL String Interpolation / ORM Raw Escape Injection",
        "severity": "HIGH",
        "pattern": re.compile(r"(\.execute|\.query|\.\$(queryRaw|executeRaw)(Unsafe)?|\bsql\.raw)\s*\(\s*(f['\"].*(SELECT|INSERT|UPDATE|DELETE)|`.*(SELECT|INSERT|UPDATE|DELETE).*\$\{)"),
        "remediation": "SQL query or ORM raw escape uses string formatting or template literals. Use parameterized queries (? or $1) or tagged templates to prevent SQL injection."
    },
    {
        "id": "INJ-003",
        "category": "Dangerous Dynamic Evaluation (eval / Function)",
        "severity": "HIGH",
        "pattern": re.compile(r"(\beval\s*\(|new\s+Function\s*\()"),
        "remediation": "Dynamic evaluation can execute arbitrary code. Replace with structured parsing (e.g., JSON.parse)."
    },

    # --- 3. DENIAL-OF-WALLET & RESOURCE EXHAUSTION ---
    {
        "id": "RES-001",
        "category": "Denial-of-Wallet / Unbounded Query",
        "severity": "MEDIUM",
        "pattern": re.compile(r"\b(findMany|findAll|select)\s*\(\s*\{?\s*(?![^)]*(take:|limit:|pageSize:|pagination))"),
        "remediation": "Database query lacks pagination or a .limit(N) constraint. Enforce a maximum page size to prevent memory exhaustion and runaway cloud bills."
    },
    {
        "id": "RES-002",
        "category": "Unbounded External API Loop",
        "severity": "MEDIUM",
        "pattern": re.compile(r"(for|while)\s*\(.*(openai|anthropic|gemini|stripe).*\)\s*\{?"),
        "remediation": "Calling paid external AI/payment APIs inside an unmetered loop risks massive bills. Implement batching or rate limiting."
    },

    # --- 4. ACCESS CONTROL & BOLA / IDOR ---
    {
        "id": "AUTH-001",
        "category": "Potential BOLA / IDOR Vector",
        "severity": "MEDIUM",
        "pattern": re.compile(r"(params|query)\.(id|userId|projectId|accountId).*(delete|update|destroy|patch)"),
        "remediation": "Resource modified based on client-supplied ID. Verify session ownership (e.g., where: { id, userId: session.user.id })."
    },
    {
        "id": "AUTH-002",
        "category": "Overly Permissive CORS Policy",
        "severity": "HIGH",
        "pattern": re.compile(r"(Access-Control-Allow-Origin.*[*]|origin:\s*['\"]\*['\"])"),
        "remediation": "CORS wildcard (*) permits any origin to access API endpoints. Restrict origins to your production domain."
    },

    # --- 5. COMPLIANCE & DATA PRIVACY (FERPA / HIPAA / PII) ---
    {
        "id": "COMP-001",
        "category": "PII / FERPA / HIPAA Plaintext Logging",
        "severity": "MEDIUM",
        "pattern": re.compile(r"console\.(log|info|debug)\s*\(.*(password|ssn|student_id|medical|diagnosis|token|req\.body)"),
        "remediation": "Logging sensitive records, medical data, or request bodies risks FERPA/HIPAA non-compliance. Redact PII before logging."
    },
    # --- 6. OWASP TOP 10 FOR LLMS & GENERATIVE AI RADAR ---
    {
        "id": "LLM-01",
        "category": "Direct / Indirect Prompt Injection Risk (OWASP LLM01)",
        "severity": "HIGH",
        "pattern": re.compile(r"(messages\s*:\s*\[.*role['\"]\s*:\s*['\"]user['\"].*\+.*(req\.(body|query)|user_input)|content\s*:\s*f['\"].*\{[a-zA-Z0-9_]*(query|prompt|input|message)\})", re.I),
        "remediation": "Unsanitized user input concatenated directly into LLM prompts without delimiter isolation (###, <user_input>) or system prompt guardrails. Subject to prompt injection."
    },
    {
        "id": "LLM-02",
        "category": "Insecure Output Handling / XSS via LLM (OWASP LLM02)",
        "severity": "HIGH",
        "pattern": re.compile(r"(dangerouslySetInnerHTML|innerHTML\s*=|v-html\s*=).*(\.completion|\.choices|\.content|\.response|llm_output)", re.I),
        "remediation": "Raw LLM output rendered directly as executable HTML without sanitization (e.g. DOMPurify). Attackers can trigger XSS via indirect prompt injection."
    },
    {
        "id": "LLM-04",
        "category": "Model Denial-of-Service / Runaway Context Window (OWASP LLM04)",
        "severity": "MEDIUM",
        "pattern": re.compile(r"(\.chat\.completions\.create|\.generate_content)\s*\(\s*\{?(?![^)]*max_tokens)", re.I),
        "remediation": "LLM generation invoked without an explicit 'max_tokens' or 'max_output_tokens' ceiling. Allows malicious users to trigger massive context consumption and cloud billing spikes."
    },
    {
        "id": "LLM-08",
        "category": "Excessive Agency / Unconstrained Autonomous Tool Execution (OWASP LLM08)",
        "severity": "CRITICAL",
        "pattern": re.compile(r"(function_call|tool_choice)\s*:\s*['\"]auto['\"].*(exec|eval|execute|db\.|delete|drop|send_mail|rmdir)", re.I),
        "remediation": "Autonomous LLM tool-calling granted direct access to destructive system operations (DB delete, eval, exec) without human-in-the-loop (HITL) approval."
    },
    {
        "id": "LLM-09",
        "category": "Insecure RAG Cross-Tenant Vector Search (OWASP LLM09)",
        "severity": "HIGH",
        "pattern": re.compile(r"(\.similarity_search|\.similarity_search_with_score|\.as_retriever|\bvectorstore\.query|\bcollection\.query|\bchroma\.query|\bpinecone\.Index\([^)]*\)\.query)\s*\(\s*(?![^)]*(filter|metadata|userId|tenantId|orgId|namespace))", re.I),
        "remediation": "Vector database RAG query lacks user/tenant metadata filtering. An attacker can ask the LLM to retrieve documents belonging to other users or tenants."
    }
]

EXTENSIONS = (".ts", ".tsx", ".js", ".jsx", ".py", ".go", ".rs", ".php", ".env", ".json")
DEFAULT_EXCLUDES = {
    "node_modules", ".git", ".next", "dist", "build", "coverage", ".venv", "vendor",
    "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", "examples"
}

def calculate_tree_hash(target_dir, custom_excludes=None):
    """Calculates a deterministic SHA-256 hash of the code files for audit verification."""
    hasher = hashlib.sha256()
    effective_excludes = set(DEFAULT_EXCLUDES)
    if custom_excludes:
        effective_excludes.update(c.strip() for c in custom_excludes if c.strip())

    for root, dirs, files in sorted(os.walk(target_dir)):
        dirs[:] = [d for d in sorted(dirs) if d not in effective_excludes]
        for f in sorted(files):
            if any(f.endswith(ext) or f.startswith(".env") for ext in EXTENSIONS):
                p = os.path.join(root, f)
                try:
                    with open(p, "rb") as fp:
                        hasher.update(fp.read())
                except Exception:
                    pass
    return hasher.hexdigest()[:16]

def scan_directory(target_dir, custom_excludes=None):
    findings = []
    scanned_files = 0
    effective_excludes = set(DEFAULT_EXCLUDES)
    if custom_excludes:
        effective_excludes.update(c.strip() for c in custom_excludes if c.strip())

    for root, dirs, files in os.walk(target_dir):
        dirs[:] = [d for d in dirs if d not in effective_excludes]
        for file in files:
            if any(file.endswith(ext) or file.startswith(".env") for ext in EXTENSIONS):
                fpath = os.path.join(root, file)
                rel_path = os.path.relpath(fpath, target_dir)
                scanned_files += 1

                try:
                    with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                        lines = f.readlines()
                        for idx, line in enumerate(lines):
                            linenum = idx + 1
                            stripped = line.strip()
                            if not stripped or stripped.startswith("//") or stripped.startswith("#"):
                                continue

                            # Canonical Engine Self-Exemption:
                            engine_self_path = os.path.abspath(__file__)
                            curr_abs_path = os.path.abspath(fpath)
                            is_own_engine = curr_abs_path == engine_self_path or os.path.basename(curr_abs_path) in ("bytecheck.py", "bytecheck_pro.py")
                            if is_own_engine and (
                                stripped.startswith(('"pattern":', "'pattern':", '"remediation":', "'remediation':", 're.compile(', '"ARCH-002":', "'ARCH-002':")) or
                                're.compile(' in stripped or
                                'EDUCATIONAL_POCS' in stripped
                            ):
                                continue

                            for rule in RULES:
                                if rule["pattern"].search(line):
                                    findings.append({
                                        "id": rule["id"],
                                        "category": rule["category"],
                                        "severity": rule["severity"],
                                        "file": rel_path,
                                        "line": linenum,
                                        "snippet": stripped[:90],
                                        "remediation": rule["remediation"]
                                    })
                except Exception:
                    pass

    return findings, scanned_files

def main():
    parser = argparse.ArgumentParser(description="ByteCheck Pro: Developer Vibe-Coding Security Hotspot Scanner")
    parser.add_argument("path", nargs="?", default=os.getcwd(), help="Target directory to audit (default: current directory)")
    parser.add_argument("--exclude", nargs="+", help="One or more directory names to explicitly exclude from scan scope (e.g. --exclude tests fixtures)")
    parser.add_argument("--exclude-reason", help="Mandatory justification when excluding directories from audit scope")
    parser.add_argument("--json", action="store_true", help="Output findings as JSON for CI/CD or dashboard ingestion")
    parser.add_argument("--install-hook", help="Install ByteCheck Pro as a git pre-commit hook in specified repo")
    args = parser.parse_args()

    if args.install_hook:
        hook_dir = os.path.join(args.install_hook, ".git", "hooks")
        if not os.path.exists(hook_dir):
            print(f"[-] Error: {hook_dir} does not exist. Is this a git repository?")
            sys.exit(1)
        hook_path = os.path.join(hook_dir, "pre-commit")
        script_path = os.path.abspath(__file__).replace("\\", "/")
        with open(hook_path, "w", encoding="utf-8") as h:
            h.write(f'#!/bin/sh\npython "{script_path}" "$(git rev-parse --show-toplevel)"\n')
        print(f"[✓] Git pre-commit hook successfully installed at: {hook_path}")
        sys.exit(0)

    if args.exclude and not args.exclude_reason:
        print("\033[91m[-] Error: --exclude requires --exclude-reason '<justification>' for audit traceability.\033[0m")
        sys.exit(1)

    target_dir = os.path.abspath(args.path)
    audit_hash = calculate_tree_hash(target_dir, args.exclude)

    print("\033[95m========================================================================\033[0m")
    print("\033[96m 🛡️ ByteCheck Pro: Institutional & Developer Security Hotspot Scanner\033[0m")
    print(f"\033[90m Target Path: {target_dir}\033[0m")
    if args.exclude:
        print(f"\033[93m Excluded:    {', '.join(args.exclude)} (Reason: {args.exclude_reason})\033[0m")
    print(f"\033[90m Audit Hash:  SHA256-{audit_hash} | Timestamp: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\033[0m")
    print("\033[95m========================================================================\033[0m")

    findings, scanned_count = scan_directory(target_dir, args.exclude)

    if args.json:
        import json
        output = {
            "target": target_dir,
            "audit_hash": audit_hash,
            "scanned_files": scanned_count,
            "findings_count": len(findings),
            "findings": findings
        }
        print(json.dumps(output, indent=2))
        sys.exit(0 if len(findings) == 0 else 1)

    print(f"[*] Scanned {scanned_count} source files across project tree.\n")

    if not findings:
        print("\033[92m[✓] ByteCheck Pro Passed! No high-severity security landmines detected.\033[0m")
        print("\033[90m    Verified: Credentials, SQL/Command Injection, Denial-of-Wallet, BOLA/IDOR, PII Logging.\033[0m")
        print("\033[95m========================================================================\033[0m")
        sys.exit(0)

    print(f"\033[93m[!] Found {len(findings)} security hotspot(s) requiring review:\033[0m\n")

    for f in findings:
        color = "\033[91m" if f["severity"] == "CRITICAL" else ("\033[93m" if f["severity"] == "HIGH" else "\033[33m")
        print(f"{color}[{f['severity']}] [{f['id']}] {f['category']}\033[0m")
        print(f"  -> File: {f['file']}:{f['line']}")
        print(f"  -> Snippet: \033[90m{f['snippet']}\033[0m")
        print(f"  -> Fix: \033[96m{f['remediation']}\033[0m\n")

    print("\033[95m========================================================================\033[0m")
    print(" Scan complete. Review flagged lines before committing or deploying.")
    sys.exit(1 if any(f["severity"] == "CRITICAL" for f in findings) else 0)

if __name__ == "__main__":
    main()

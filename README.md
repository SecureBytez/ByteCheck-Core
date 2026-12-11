<div align="center">
  <img src="assets/bytecheck-logo.svg" alt="ByteCheck Logo" width="520">
  <br><br>
  <h3>The Air-Gapped Security & Compliance Gate for AI-Generated Code</h3>
  <p>
    <strong>"Airport TSA" for Cursor, Claude, Copilot, and Lovable apps.</strong><br>
    Zero cloud egress • Zero dependencies • Sub-second local scans • 1-click AI fix prompts
  </p>

  <p>
    <a href="https://www.python.org/"><img src="https://img.shields.io/badge/Python-3.9%2B-10b981?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.9+"></a>
    <img src="https://img.shields.io/badge/Air--Gapped-100%25_Local-6366f1?style=for-the-badge" alt="100% Air-Gapped">
    <img src="https://img.shields.io/badge/Dependencies-0_(Stdlib)-0ea5e9?style=for-the-badge" alt="Zero Dependencies">
    <a href=".github/workflows/self-attest.yml"><img src="https://img.shields.io/badge/Self--Attest-36%2F36_PASSED-22c55e?style=for-the-badge" alt="Self-Attest Passed"></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-CC_BY--NC--SA_4.0-f59e0b?style=for-the-badge" alt="License"></a>
  </p>

  <p>
    <a href="#-60-second-quick-start">Quick Start</a> •
    <a href="#-how-it-works">How It Works</a> •
    <a href="#-what-it-catches">What It Catches</a> •
    <a href="#-always-on-mcp--cicd">MCP & CI/CD</a> •
    <a href="#-bytecheck-enterprise">Enterprise</a>
  </p>
</div>

---

## 💡 Why ByteCheck?

AI coding assistants let you ship in hours—but they routinely leave behind **leaked API keys, `eval()`/SQL injection, disabled TLS (`verify=False`), `ngrok` tunnels, and runaway billing loops**.

ByteCheck is **not** a noisy stylistic linter or a cloud SAST that uploads your IP. It is a **deterministic local perimeter gate** that catches real security & compliance traps in milliseconds—before your app ever touches a network.

| Without ByteCheck | With ByteCheck Core |
| :--- | :--- |
| ❌ Accidentally push OpenAI / Supabase `service_role` keys | ✅ Caught in **&lt;10 ms** locally before `git push` |
| ❌ 50-page SAST reports complaining about variable names | ✅ Zero style noise — only real security & compliance risks |
| ❌ Cryptic vulnerability jargon | ✅ Plain-language **"What's wrong:"** + scoped **Copy Prompt** |
| ❌ Sending proprietary code to third-party cloud scanners | ✅ **100% offline** (pure Python stdlib, `$0` token cost) |
| ❌ No proof your code wasn't altered after review | ✅ **Full 64-char SHA-256** tree hash + `--verify` |

---

## 🔄 How It Works

```
  [ Your AI-Generated App ]
             │
             ▼  (Drag & Drop, CLI, MCP, or GitHub Action)
  ┌──────────────────────────────────────────────────────┐
  │  🛡️ ByteCheck Core Engine (0-Token, 100% Local)      │
  │  • Secrets, Injection, SSRF, Reverse Shells, Billing │
  │  • HIPAA, FERPA, SOC 2, PCI-DSS, GDPR, CMMC Packs    │
  │  • CycloneDX 1.5 SBOM + Offline OSV CVE Lookup       │
  └──────────┬───────────────────────────┬───────────────┘
             │                           │
        [ REJECTED ]                [ APPROVED ]
             │                           │
             ▼                           ▼
   HTML Report + "What's wrong:"   64-Char SHA-256 Seal
   + Scoped Copy Prompt Fixes      + --verify Tamper Proof
```

---

## ⚡ 60-Second Quick Start

### Option 1: Windows Drag-and-Drop (Zero Python / Zero Git)
1. Click the green **`<> Code`** button → **Download ZIP** → **Extract All**.
2. Open the **`scripts`** folder.
3. Drag any project folder onto **`ByteCheck-Scanner.bat`** and press `Enter` *(or double-click **`Install-ByteCheck.bat`** to add a Desktop shortcut & CLI `PATH`; on **macOS**, double-click **`scripts/ByteCheck-Scanner.command`**)*.
4. Your mobile-responsive HTML report opens automatically in your browser.

### Option 2: Python CLI (Windows / macOS / Linux)
```bash
git clone https://github.com/SecureBytez/bytecheck-core.git
cd bytecheck-core
python scripts/bytecheck.py examples/demo-capstone-vulnerable
```

---

## 🔍 What It Catches

- **Secrets & Credentials (`SEC-*`)**: OpenAI, Anthropic, AWS, Stripe, GitHub, Supabase `service_role` keys.
- **Injection & RCE (`INJ-*`)**: Command injection, raw SQL interpolation, `eval()`, `pickle.loads()`, stored XSS.
- **Network & Backdoors (`NET-*`)**: Raw reverse-shell sockets, `ngrok`/`localtunnel` bypasses, SSRF/cloud metadata, pastebin prompt fetching.
- **Runaway Billing & DoS (`RES-*`)**: Unbounded DB queries and infinite loops.
- **Supply Chain (`OSV-001`, `LIB-002`, `BIN-001`)**: Automatic **CycloneDX 1.5 SBOM** (`sbom_cyclonedx.json`), optional **offline OSV CVE lookup** (`python scripts/sync_osv.py`), and committed binary detection.
- **AI Shortcuts (`rules/ai/ai_shortcuts.json`)**: Opt-in scan for `TODO`/`FIXME` stubs, empty `catch {}` / `except: pass` blocks, disabled TLS (`verify=False`), and hardcoded `localhost` URLs.

<details>
<summary><strong>📜 View All Included Compliance Rule Packs (Free in Core)</strong></summary>

- **OWASP LLM Top 10** (`rules/ai/owasp_llm_top10.json`)
- **AI Coding Shortcuts** (`rules/ai/ai_shortcuts.json`)
- **Insider Threat & Backdoors** (`rules/threat_hunting/insider_threat_and_backdoors.json`)
- **FERPA / Higher Ed & K-12** (`rules/edu/ferpa_core.json`, `rules/edu/campus_lab_custom.json`)
- **HIPAA / Healthcare** (`rules/healthcare/hipaa_core.json`, `rules/healthcare/hospital_biomed_custom.json`)
- **SOC 2 / Corporate** (`rules/corp/corporate_governance_custom.json`)
- **PCI-DSS / Finance** (`rules/finance/pci_dss.json`)
- **GDPR & EU AI Act** (`rules/privacy/gdpr_eu_ai_act.json`)
- **NIST SP 800-171 / CMMC** (`rules/gov/nist_800_171_cmmc.json`)

</details>

<details>
<summary><strong>🧰 View Useful CLI Flags</strong></summary>

- `--custom-rules rules/ai/ai_shortcuts.json` — Run the optional AI shortcuts scan
- `--strict` — Fail closed on disabled rules or malformed custom packs (ideal for CI)
- `--sarif <path>` — Output SARIF 2.1.0 JSON for GitHub/GitLab PR annotations
- `--verify <report.html>` — Recompute the 64-char SHA-256 tree hash to prove zero tampering
- `--no-pdf` / `--no-html` — Skip PDF or HTML generation for ultra-fast CI runs

</details>

---

## 🤖 Always-On: MCP, Pre-Commit & CI/CD

- **AI Editor (MCP Server)**: Connect `scripts/bytecheck_mcp.py` in Cursor, Claude, or Antigravity so your AI checks its own code automatically as you prompt.
- **Pre-Commit Hook**: Run `pre-commit install` using `.pre-commit-config.yaml` to block secrets before `git push`.
- **GitHub Action**: Use `action.yml` with `--strict` and `--sarif bytecheck.sarif` for inline PR annotations.

---

## 🏢 ByteCheck Enterprise

**ByteCheck Core** is free for builders and individual teams. For **universities, hospitals, and regulated enterprises**, **ByteCheck Enterprise** adds:
- **Intranet Intake Portal, Cold Escrow Vault & CISO Sign-Off Workflow**
- **Automated Procurement Crosswalks** (HECVAT, SDPC, HIPAA, SOC 2, ISO 27001, GDPR, NIST AI RMF)
- **CISO Institutional Policy Bundles (`--policy-bundle`) & SIEM Telemetry (`--siem-log`, `--siem-webhook`)**
- **Commercial SLA, Support & Indemnification**

#!/usr/bin/env python3
"""
🛡️ ByteCheck MCP Server (Model Context Protocol)
=============================================================================
Universal, air-gapped, zero-token JSON-RPC 2.0 stdio server for AI Coding Agents.
Compatible with: Google Antigravity, Cursor, Claude Desktop, Windsurf, Zed.

Provides deterministic statutory intake auditing, prompt remediation, and
cryptographic attestation directly inside the AI IDE loop without cloud egress.
=============================================================================
"""

import sys
import os
import json
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
BYTECHECK_PY = REPO_ROOT / "scripts" / "bytecheck.py"

TOOLS = [
    {
        "name": "bytecheck_audit",
        "description": "Performs an instant, deterministic (0.3s) statutory security audit on a target file or project directory. Inspects for OWASP GenAI Top 10, PCI-DSS, HIPAA, FERPA, binary evasion, prompt injection, and unvetted dependencies.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Relative or absolute path to the file or directory to audit (default: current workspace root)."
                },
                "policy": {
                    "type": "string",
                    "enum": ["auto", "general", "higher_ed", "k12", "corp", "healthcare"],
                    "default": "auto",
                    "description": "Compliance policy profile ('auto' intelligently auto-detects from .bytecheck.json, env, or heuristics)."
                },
                "data_tier": {
                    "type": "string",
                    "enum": ["public", "internal", "confidential", "restricted"],
                    "description": "Universal Data Impact Tier to enforce."
                },
                "strict": {
                    "type": "boolean",
                    "default": True,
                    "description": "Enforce strict zero-tolerance mode (fails on any findings or disabled rules)."
                }
            },
            "required": []
        }
    },
    {
        "name": "bytecheck_remediate_prompt",
        "description": "Scans the codebase and returns copy-pasteable prompt remediation instructions tailored for AI assistants (Cursor, Claude, Copilot) to automatically refactor and fix all flagged compliance issues.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Path to the directory or file needing remediation prompts."
                }
            },
            "required": []
        }
    }
]

def run_bytecheck_cli(args_list):
    """Executes the core bytecheck.py engine locally via pure subprocess."""
    cmd = [sys.executable, str(BYTECHECK_PY)] + args_list
    proc = subprocess.run(cmd, capture_output=True, text=True, cwd=str(REPO_ROOT))
    return proc.returncode, proc.stdout, proc.stderr

def handle_audit(arguments):
    target_path = arguments.get("path", ".")
    policy = arguments.get("policy", "auto")
    data_tier = arguments.get("data_tier")
    strict = arguments.get("strict", True)

    cmd_args = [target_path, "--json"]
    if policy and policy != "auto":
        cmd_args.extend(["--policy", policy])
    if data_tier:
        cmd_args.extend(["--data-tier", data_tier])
    if strict:
        cmd_args.append("--strict")

    retcode, stdout, stderr = run_bytecheck_cli(cmd_args)

    try:
        # Extract pure JSON block from stdout (handles any pre-banner text)
        json_start = stdout.find("{")
        json_end = stdout.rfind("}")
        if json_start != -1 and json_end != -1:
            data = json.loads(stdout[json_start:json_end+1])
        else:
            data = json.loads(stdout)
        summary = (
            f"🛡️ ByteCheck Verdict: {data.get('verdict', 'REJECTED')}\n"
            f"• Target: {data.get('target')}\n"
            f"• Policy Profile: {data.get('policy', '').upper()}\n"
            f"• Audit Hash: SHA256-{data.get('audit_hash')}\n"
            f"• Scanned Files: {data.get('scanned_files')}\n"
            f"• Violations Detected: {data.get('findings_count', 0)}\n\n"
        )
        if data.get("findings"):
            summary += "Critical / High Findings:\n"
            for f in data["findings"][:10]:
                loc = f"{f['file']}:{f['line']}" if f.get('line', 0) > 0 else f['file']
                summary += f"  [{f['severity']}] {f['id']} at {loc}: {f['category']}\n    Fix: {f['remediation']}\n"
            if len(data["findings"]) > 10:
                summary += f"  ... and {len(data['findings']) - 10} more items.\n"

        return {
            "content": [
                {
                    "type": "text",
                    "text": summary.strip()
                }
            ],
            "isError": retcode != 0
        }
    except Exception as e:
        return {
            "content": [
                {
                    "type": "text",
                    "text": f"ByteCheck execution output:\n{stdout}\n{stderr}"
                }
            ],
            "isError": retcode != 0
        }

def handle_remediate(arguments):
    target_path = arguments.get("path", ".")
    cmd_args = [target_path, "--json", "--prompt-remediation"]
    retcode, stdout, stderr = run_bytecheck_cli(cmd_args)

    try:
        # Extract pure JSON block from stdout (handles any pre-banner text)
        json_start = stdout.find("{")
        json_end = stdout.rfind("}")
        if json_start != -1 and json_end != -1:
            data = json.loads(stdout[json_start:json_end+1])
        else:
            data = json.loads(stdout)
        findings = data.get("findings", [])
        if not findings:
            return {
                "content": [{"type": "text", "text": "✅ Codebase is 100% compliant. No prompt remediations needed."}],
                "isError": False
            }

        instructions = "### 🤖 ByteCheck AI Prompt Remediation Guide\n"
        instructions += "Copy and paste the following prompt instructions into your AI coding assistant:\n\n"
        for idx, f in enumerate(findings, 1):
            loc = f"{f['file']}:{f['line']}" if f.get('line', 0) > 0 else f['file']
            instructions += (
                f"{idx}. In `{loc}` ({f['category']}):\n"
                f"   Prompt: \"Refactor {f['file']} (around line {f.get('line', 'start')}). {f['remediation']}\"\n\n"
            )

        return {
            "content": [{"type": "text", "text": instructions.strip()}],
            "isError": False
        }
    except Exception as e:
        return {
            "content": [{"type": "text", "text": f"Error parsing findings: {e}\n{stdout}"}],
            "isError": True
        }

def main():
    """Main JSON-RPC 2.0 stdio event loop."""
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            continue

        req_id = req.get("id")
        method = req.get("method")
        params = req.get("params", {})

        if method == "initialize":
            res = {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {
                        "tools": {}
                    },
                    "serverInfo": {
                        "name": "bytecheck-mcp",
                        "version": "1.0.0"
                    }
                }
            }
        elif method == "tools/list":
            res = {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "tools": TOOLS
                }
            }
        elif method == "tools/call":
            tool_name = params.get("name")
            tool_args = params.get("arguments", {})

            if tool_name == "bytecheck_audit":
                tool_res = handle_audit(tool_args)
            elif tool_name == "bytecheck_remediate_prompt":
                tool_res = handle_remediate(tool_args)
            else:
                tool_res = {
                    "content": [{"type": "text", "text": f"Unknown tool '{tool_name}'"}],
                    "isError": True
                }

            res = {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": tool_res
            }
        elif method == "notifications/initialized":
            continue
        else:
            res = {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": -32601,
                    "message": f"Method '{method}' not found"
                }
            }

        sys.stdout.write(json.dumps(res) + "\n")
        sys.stdout.flush()

if __name__ == "__main__":
    main()

"""
Offline OSV (osv.dev) Vulnerability Database Sync Tool
Downloads Apache-2.0 OSV ecosystem dumps (PyPI, npm) and compiles a compact
O(1) lookup index at rules/osv_offline.json for 100% air-gapped CVE/GHSA scanning.
"""

import io
import json
import os
import urllib.request
import zipfile


OSV_ENDPOINTS = {
    "PyPI": "https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip",
    "npm": "https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip",
}


def build_offline_index(output_path):
    index = {"PyPI": {}, "npm": {}, "meta": {"source": "osv.dev", "ecosystems": ["PyPI", "npm"]}}
    for eco, url in OSV_ENDPOINTS.items():
        print(f"[*] Downloading {eco} OSV dump from {url} ...")
        with urllib.request.urlopen(url, timeout=60) as resp:
            z = zipfile.ZipFile(io.BytesIO(resp.read()))
        count = 0
        for name in z.namelist():
            if not name.endswith(".json"):
                continue
            try:
                data = json.loads(z.read(name))
            except Exception:
                continue
            if data.get("withdrawn"):
                continue
            vuln_id = data.get("id", "")
            summary = (data.get("summary") or data.get("details") or "Known vulnerability")[:120].replace("\n", " ")
            for aff in data.get("affected", []):
                pkg = aff.get("package", {})
                pkg_name = str(pkg.get("name", "")).lower().strip()
                if not pkg_name:
                    continue
                fixed_ver = ""
                for r in aff.get("ranges", []):
                    for ev in r.get("events", []):
                        if "fixed" in ev:
                            fixed_ver = ev["fixed"]
                            break
                    if fixed_ver:
                        break
                bucket = index[eco].setdefault(pkg_name, [])
                if len(bucket) < 5:  # Cap per-package entries to keep index compact & fast
                    bucket.append({"id": vuln_id, "fixed": fixed_ver, "summary": summary})
                    count += 1
        print(f"[+] Indexed {count} {eco} advisory mappings across {len(index[eco])} packages.")

    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(index, f, separators=(",", ":"))
    size_mb = os.path.getsize(output_path) / (1024 * 1024)
    print(f"[✓] Saved offline OSV index to {output_path} ({size_mb:.2f} MB)")


if __name__ == "__main__":
    out = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "assets", "osv_offline.json"))
    build_offline_index(out)

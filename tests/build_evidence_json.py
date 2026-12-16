#!/usr/bin/env python3
"""evidence/vulnerabilities_report.json faylini vulnerabilities_catalog.py-den qurur."""
import json
import os
import sys

sys.dont_write_bytecode = True
from local_harness import EVIDENCE_DIR  # noqa: E402
from vulnerabilities_catalog import CATALOG, self_check  # noqa: E402


def main():
    self_check()
    os.makedirs(EVIDENCE_DIR, exist_ok=True)
    out_path = os.path.join(EVIDENCE_DIR, "vulnerabilities_report.json")
    payload = {
        "assessment": "NV ProjectLab -- Login Security Review (NVPL-CY-01), Intern Access Portal lab",
        "scope": "Yalniz lokal 127.0.0.1 test mühiti: app/intern_portal_insecure.py ve app/intern_portal_hardened.py",
        "vulnerabilities": CATALOG,
    }
    with open(out_path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, ensure_ascii=False, indent=2)
    print("Yazildi:", out_path)


if __name__ == "__main__":
    main()

# -*- coding: utf-8 -*-

import os
import subprocess
import sys

def main():
    print("[*] Starting AndroidManifest Security Auditor batch runs...")
    
    samples = [
        ("samples/manifest_malware.xml", "reports/malware_report"),
        ("samples/manifest_social.xml", "reports/social_report"),
        ("samples/manifest_calculator.xml", "reports/calculator_report")
    ]
    
    # Ensure reports directory exists
    os.makedirs("reports", exist_ok=True)
    
    success = True
    for manifest, output in samples:
        print(f"\n[*] Auditing {manifest}...")
        cmd = [sys.executable, "src/manifest_auditor.py", "--manifest", manifest, "--output", output]
        
        result = subprocess.run(cmd, capture_output=True, text=True)
        if result.returncode == 0:
            print(result.stdout.strip())
        else:
            print(f"[-] Failed to audit {manifest}")
            print(result.stderr, file=sys.stderr)
            success = False
            
    if success:
        print("\n[+] Batch audits complete! Reports generated in the './reports' folder.")
    else:
        print("\n[-] Batch audits completed with errors.")
        sys.exit(1)

if __name__ == "__main__":
    main()

#!/usr/bin/env python3
import hashlib
import json
import os
import sys

def compute_hashes(filename):
    with open(filename, "rb") as f:
        data = f.read()
    return {
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest()
    }

def save_hashes(hashes, json_file="hashes.json"):
    with open(json_file, "w") as f:
        json.dump(hashes, f, indent=4)
    print(f"[+] Hashes saved to {json_file}")

def verify_integrity(filename, json_file="hashes.json"):
    if not os.path.exists(json_file):
        print(f"[!] No hash file found: {json_file}")
        return False
    
    with open(json_file) as f:
        stored = json.load(f)
    
    current = compute_hashes(filename)
    
    print("\n--- Integrity Check ---")
    print(f"File: {filename}")
    print(f"Stored SHA-256 : {stored['sha256']}")
    print(f"Current SHA-256: {current['sha256']}")
    
    if stored["sha256"] == current["sha256"]:
        print("INTEGRITY CHECK: PASSED")
        return True
    else:
        print("INTEGRITY CHECK: FAILED - FILE HAS BEEN TAMPERED!")
        print("MD5   differ:", stored["md5"] != current["md5"])
        print("SHA-1 differ:", stored["sha1"] != current["sha1"])
        print("SHA-256 differ:", stored["sha256"] != current["sha256"])
        return False

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage:")
        print("  python3 hash_util.py original.txt        # compute & save hashes")
        print("  python3 hash_util.py tampered.txt        # verify against stored hashes")
        sys.exit(1)
    
    file_to_check = sys.argv[1]
    
    if not os.path.exists("hashes.json"):
        print(f"[+] Computing hashes for {file_to_check}...")
        hashes = compute_hashes(file_to_check)
        save_hashes(hashes)
    else:
        verify_integrity(file_to_check)

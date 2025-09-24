import argparse
import json
import os
import sys
import base64
import getpass
import hashlib
import secrets
import time
from pathlib import Path

import requests
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.backends import default_backend
from colorama import init as colorama_init, Fore, Style
from tabulate import tabulate

colorama_init(autoreset=True)

VAULT_FILE ="vault.json"
SALT_SIZE = 16
KDF_ITERS = 390000

def derive_key(password:bytes, salt:bytes, iterations:int = KDF_ITERS) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm = hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=iterations,
        backend=default_backend()
    )
    key = base64.urlsafe_b64decode(kdf.derive(password))
    return key

def generate_salt(n=SALT_SIZE) -> bytes:
    return secrets.token_bytes(n)

def sha1_hex(s:str) ->str:
    return hashlib.sha1(s.encode("utf-8")).hexdigest().upper()

LOWER = "abcdefghijklmnopqrstuvwxyz"
UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
DIGITS ="0123456789"
SYMBOLS ="!@#$%^&*()-_=+[]{};:,.<>/?|"

def generate_password(length=16, use_upper =True, use_lower=True, use_digits=True, use_symbols=True) -> str:
    if length < 4:
        raise ValueError("Password Length should be greater than or equal to 4")
    pool = ""
    if use_lower: pool += LOWER
    if use_upper: pool += UPPER
    if use_digits: pool += DIGITS
    if use_symbols: pool += SYMBOLS
    if not pool:
        raise ValueError("Atleast one charachter set must be selected")
    password_chars = []
    if use_lower: password_chars.append(secrets.choice(LOWER))
    if use_upper: password_chars.append(secrets.choice(UPPER))
    if use_digits: password_chars.append(secrets.choice(DIGITS))
    if use_symbols: password_chars.append(secrets.choice(SYMBOLS))
    while len(password_chars) < length:
        password_chars.append(secrets.choice(pool))
    secrets.SystemRandom().shuffle(password_chars)
    return  "".join(password_chars[:length])

def estimate_strength(password: str) -> tuple[str, float]:
    length = len(password)
    categories = 0
    categories += any(c.islower() for c in password)
    categories += any(c.isupper() for c in password)
    categories += any(c.isdigit() for c in password)
    categories += any(c in SYMBOLS for c in password)

    pool = 0
    if categories >=1:
        if any(c.islower() for c in password): pool += 26
        if any(c.isupper() for c in password): pool += 26
        if any(c.isdigit() for c in password): pool += 19
        if any(c in SYMBOLS for c in password): pool += len(SYMBOLS)
    entropy = length * (0 if pool == 0 else (pool.bit_length()))

    score = min(1.0, (length/20.0) + (categories - 1) * 0.2)
    if length < 8 or categories < 2:
        label = "WEAK"
    elif score < 0.6:
        label = "MEDIUM"
    else:
        label = "STRONG"
    return label, round(score, 2)
HIBP_RANGE_URL = "https://api.pwnedpasswords.com/range/{}"

def pwned_check(password: str) -> int:
    sha1 = sha1_hex(password)
    prefix, suffix = sha1[:5], sha1[5:]
    try:
        r = requests.get(HIBP_RANGE_URL.format(prefix), timeout=10)
        if r.status_code != 200:
            return -1
        lines = r.text.splitlines()
        for line in lines:
            h, count= line.split(":")
            if h.strip() == suffix:
                return int(count)
        return 0
    except requests.RequestException:
        return -1
    

def init_vault_if_missing():
    if not os.path.exists(VAULT_FILE):
        empty = {"encrypted": "", "salt": "", "iterations": KDF_ITERS}
        with open(VAULT_FILE, "w") as f:
            json.dump(empty, f)

def load_vault(master_password: str):
    init_vault_if_missing()
    with open(VAULT_FILE, "r") as f:
        data = json.load(f)
    if not data.get("encrypted"):
        return {}
    salt = base64.b64decode(data["salt"])
    key = derive_key(master_password.encode("utf-8"), salt)
    fernet = Fernet(key)
    try:
        decrypted = fernet.decrypt(data["encrypted"].encode("utf-8"))
        return json.loads(decrypted.decode("utf-8"))
    except InvalidToken:
        raise ValueError("Invalid Master password (cannot decrypt vault).")
    
def save_vault(master_password: str, vault_data: dict):
    salt = generate_salt()
    key = derive_key(master_password.encode("utf-8"), salt)
    fernet = Fernet(key)
    payload = json.dumps(vault_data).encode("utf-8")
    token = fernet.encrypt(payload)
    out = {"encrypted": token.decode("utf-8"), "salt": base64.b64encode(salt).decode("utf-8"), "iterations": KDF_ITERS}
    with open(VAULT_FILE, "w") as f:
        json.dump(out, f)

def cmd_generate(args):
    pwd = generate_password(length=args.length, use_upper=not args.no_upper,
                            use_lower= not args.no_lower, use_digits = not args.no_digits,
                            use_symbols=not args.no_symbols)
    label, score = estimate_strength(pwd)
    print(Fore.CYAN + f"\nGenerated Password: {Fore.WHITE}{pwd}")
    print(Fore.YELLOW + f"Strength: {label} (score {score})")
    if args.check:
        cnt = pwned_check(pwd)
        if cnt == -1:
            print(Fore.MAGENTA + "Breach check unavailable (network/API error).")
        elif cnt ==0:
            print(Fore.GREEN + "Not found in known breaches.")
        else:
            print(Fore.RED + f"FOUND in breaches {cnt} time(s) - DO NOT USE.")
    if args.save:
        master = getpass.getpass("Enter Vault Master password: ")
        try:
            vault = load_vault(master)
        except ValueError:
            print(Fore.RED + "Could not decrypt vault. Aborting save")
            return
        name = args.name or f"pass_{int(time.time())}"
        existing_values = [v["password"] for v in vault.values()] if  isinstance(vault, dict) else []
        if pwd in existing_values:
            print(Fore.YELLOW + "This password already exists in the vault - discarding duplicates.")
        else:
            if not isinstance(vault, dict):
                vault = {}
            vault[name] = {"password": pwd, "meta": {"length": len(pwd), "created": int(time.time())}}
            save_vault(master, vault)
            print(Fore.GREEN + f"Saved to vault as '{name}'.")

def cmd_check(args):
    pwd = args.password
    if not pwd:
        pwd = getpass.getpass("Enter password to check: ")
    label, score = estimate_strength(pwd)
    print(Fore.YELLOW + f"Local strength: {label} (score {score})")
    cnt = pwned_check(pwd)
    if cnt == -1:
        print(Fore.MAGENTA + "Breach check unavailable.")
    elif cnt == 0:
        print(Fore.GREEN + "Not found in known breaches.")
    else:

        print(Fore.RED + f"FOUND in breaches {cnt} time(s) - please change it")

def cmd_vault_list(args):
    master = getpass.getpass("Enter Vault Master Password: ")
    try:
        vault = load_vault(master)
    except ValueError:
        print(Fore.RED + "Could not decrypt the vault.")
        return
    if not vault:
        print(Fore.YELLOW + "Vault is empty.")
        return
    rows = []
    for name, entry in vault.items():
        pwd = entry.get("password", "")
        created = entry.get("meta", {}).get("created", None)
        created_str = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(created)) if created else "?"
        label, score = estimate_strength(pwd)
        rows.append([name, f"{pwd[:3]}...{pwd[-3:]}", label, score, created_str])
    print(tabulate(rows, headers=["Name", "Password (partial)", "Strength", "Score", "Created"], tablefmt="grid"))


def cmd_export(args):
    master = getpass.getpass("Enter Vault Master Password: ")
    try:
        vault = load_vault(master)
    except ValueError:
        print(Fore.RED + "Could not decrypt.")
        return
    if not vault:
        print(Fore.YELLOW + "Vault is empty.")
        return
    if args.json:
        out_file = args.json
        with open(out_file, "w") as f:
            json.dump(vault, f, ident=2)
        print(Fore.Green + f"Exported vault to {out_file}")
    if args.csv:
        import csv
        out_file =args.csv
        rows = []
        for name, entry in vault.items():
            rows.append([name, entry.get("password", ""), entry.get("meta", {}).get("created", "")])
        with open(out_file, "w", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(["name", "password", "created"])
            writer.writerows(rows)
        print(Fore.GREEN + f"Exported vault to {out_file}")

def cmd_init(args):
    if os.path.exists(VAULT_FILE):
        print(Fore.YELLOW + "Vault already exists. Use --force to overwrite")
        if not args.force:
            return
    master = getpass.getpass("Choose a master password for the vault: ")
    confirm =getpass.getpass("Confirm Master Password: ")
    if master != confirm:
        print(Fore.RED + "Passwords do not match")
        return
    save_vault(master, {})
    print(Fore.GREEN + f"Vault intialized and saved to {VAULT_FILE}")

def build_parser():
    p = argparse.ArgumentParser(prog="pypassgen", description="PyPassGen - secure password generator and vault")
    sub = p.add_subparsers(dest="command", required=True)

    g = sub.add_parser("generate", help="Generate a password")
    g.add_argument("--length", type=int, default = 16)
    g.add_argument("--no-upper", action="store_true", help="Exclude uppercase")
    g.add_argument("--no-lower", action="store_true", help="Exclude lowercase")
    g.add_argument("--no-digits", action="store_true", help="Exclude digits")
    g.add_argument("--no-symbols", action="store_true", help="Exclude symbols" )
    g.add_argument("--check", action="store_true", help="Check against HaveIBeenPwned")
    g.add_argument("--save", action="store_true", help="Save to encrypted vault  (will ask master password)")
    g.add_argument("--name", type=str, help="Name to save in vault")

    c = sub.add_parser("check", help="Check a password's strength and breaches")
    c.add_argument("--password", type=str, help="Password to check (not recommended on CLI)")

    v = sub.add_parser("vault", help="Vault operations")
    vsub = v.add_subparsers(dest="vault_cmd", required=True)
    vlist = vsub.add_parser("list", help="List vault entries")
    vlist.set_defaults(func=cmd_vault_list)
    vexp = vsub.add_parser("export", help="Export vault to file")
    vexp.add_argument("--json", type=str, help="Export vault to JSON file path")
    vexp.add_argument("--csv", type=str, help="Export vault to CSV file path")
    vexp.set_defaults(func=cmd_export)
    vinit = vsub.add_parser("init", help="Initialize a new vault (create master password)")
    vinit.add_argument("--force", action="store_true", help="Force overwrite existing vault")
    vinit.set_defaults(func=cmd_init)

    return p


def main():
    parser = build_parser()
    args = parser.parse_args()
    if args.command == "generate":
        cmd_generate(args)
    elif args.command == "check":
        cmd_check(args)
    elif args.command == "vault":
        # vault.* commands routed via subparser defaults
        if hasattr(args, "func"):
            args.func(args)
        else:
            print("Vault command required.")
    else:
        parser.print_help()


if __name__ == "__main__":
    main()


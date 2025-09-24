<p align="center">
  <img src="https://img.shields.io/badge/PyPassGen-Secure%20Password%20Generator-blueviolet?style=for-the-badge&logo=python" alt="PyPassGen Badge">
  <img src="https://img.shields.io/badge/Encryption-AES256-green?style=for-the-badge&logo=lock" alt="Encryption Badge">
  <img src="https://img.shields.io/badge/Breach%20Check-HIBP-red?style=for-the-badge&logo=hackaday" alt="Breach Check Badge">
  <img src="https://img.shields.io/badge/Made%20With-Python3-yellow?style=for-the-badge&logo=python" alt="Python Badge">
</p>

---

# 🔐 PyPassGen – Smart Secure Password Generator

<p align="center">
  <img src="https://img.shields.io/github/stars/<your-username>/PyPassGen?style=social" alt="GitHub stars">
  <img src="https://img.shields.io/github/forks/<your-username>/PyPassGen?style=social" alt="GitHub forks">
</p>

**PyPassGen** is a smart password generator that goes beyond random characters.  
It generates **strong customizable passwords**, checks them against **known breaches (HaveIBeenPwned)**, and stores them in an **AES-256 encrypted local vault**.  

---

## ✨ Features
- ✅ Strong password generation with custom rules (length, symbols, digits, etc.)  
- ✅ Local encrypted vault (`vault.json`) using AES-256 + PBKDF2  
- ✅ Duplicate detection — avoids saving same password twice  
- ✅ Export vault to JSON / CSV  
- ✅ Password breach check (HaveIBeenPwned k-anonymity)  
- ✅ CLI with colorful output + tabulated vault  

---

## 🚀 Quick Start

### Install
```bash
git clone https://github.com/<your-username>/PyPassGen.git
cd PyPassGen
pip install -r requirements.txt

Initialize Vault
python pypassgen.py vault init

Generate Password
python pypassgen.py generate --length 18 --check --save --name bank_login

Check Password
python pypassgen.py check

List Vault
python pypassgen.py vault list

Export Vault
python pypassgen.py vault export --json export.json --csv export.csv

🖥 Demo

Here’s how PyPassGen looks in action:

<p align="center"> <img src="https://img.shields.io/badge/Demo-CLI-success?style=for-the-badge&logo=terminal" alt="demo badge"><br> <img src="https://github.com/<your-username>/PyPassGen/raw/main/demo.gif" width="600" alt="Demo GIF"> </p>

🛠 Tech Used

Python 3.10+

cryptography (Fernet) – AES-256 vault encryption

requests – API call to HIBP

colorama + tabulate – Pretty CLI UI

---

## 📜 License  
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

This project is licensed under the MIT License — you’re free to use, modify, and distribute it with proper attribution.

 
**PyPassGen — Your Passwords, Smarter. Safer. Stronger. 🔥**  

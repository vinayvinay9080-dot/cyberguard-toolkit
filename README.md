<div align="center">

<img src="./assets/banner.svg" alt="CyberGuard Toolkit" width="100%" />

<br/>

![Python](https://img.shields.io/badge/Python-3.10%2B-111827?style=for-the-badge&logo=python&logoColor=FFD700)
![Dependencies](https://img.shields.io/badge/Dependencies-None-111827?style=for-the-badge&logo=checkmarx&logoColor=FFD700)
![License](https://img.shields.io/badge/License-MIT-111827?style=for-the-badge&logo=opensourceinitiative&logoColor=FFD700)
![Status](https://img.shields.io/badge/Status-Working-111827?style=for-the-badge&logo=githubactions&logoColor=FFD700)

### A beginner-friendly cybersecurity toolkit built with pure Python.

**Check weak passwords. Generate strong passwords. Spot phishing links. Create hashes.**

</div>

---

## Why This Project?

Weak passwords and phishing links are two of the most common ways people lose their accounts. **CyberGuard Toolkit** combines three most-searched beginner cybersecurity tools into one clean command-line project:

1. 🔐 **Password Strength Checker**
2. 🎲 **Secure Password Generator**
3. 🎣 **Phishing URL Detector**
4. #️⃣ **Hash Generator**

No external libraries are needed. It runs anywhere Python runs.

---

## Features

### 🔐 Password Strength Checker
- Gives a clear **score out of 100**
- Shows rating: Very Weak, Weak, Medium, Strong or Excellent
- Estimates password entropy in bits
- Detects common passwords, repeated characters and sequences like `abcd` / `1234`
- Gives simple feedback to improve the password
- Password is typed privately and is **never stored or sent anywhere**

### 🎲 Secure Password Generator
- Uses Python's `secrets` module for cryptographic randomness
- Guarantees lowercase, uppercase, number and symbol characters
- Custom length support

### 🎣 Phishing URL Detector
Checks a link for common scam signs, including:
- Missing HTTPS
- IP address instead of a domain name
- Brand impersonation, for example a fake `google` login domain
- Suspicious words like `verify`, `otp`, `kyc`, `refund` and `urgent`
- Shortened links that hide the final website
- Too many subdomains or hyphens
- Suspicious domain endings such as `.xyz`, `.zip` and `.click`
- Punycode domains that imitate real brand names

> ⚠️ This is an educational warning tool. It checks the shape of a URL without visiting it, so a low score does not guarantee that a link is safe.

### #️⃣ Hash Generator
- SHA-256 and SHA-512 for modern use
- SHA-1 and MD5 included only for learning and comparison

---

## Quick Start

### 1. Clone the project

```bash
git clone https://github.com/vinayvinay9080-dot/cyberguard-toolkit.git
cd cyberguard-toolkit
```

### 2. Run the demo

```bash
python main.py demo
```

### 3. Open the interactive menu

```bash
python main.py
```

That is all. There is nothing to install.

---

## Usage

### Generate a strong password

```bash
python main.py password --generate 16
```

### Check your password privately

```bash
python main.py password --check
```

### Check a suspicious link

```bash
python main.py url "http://secure-login-verify.example.xyz/account/update"
```

### Create a SHA-256 hash

```bash
python main.py hash "hello" --algorithm sha256
```

---

## Demo Output

```text
=== DEMO 1: Weak password ===

Strength : Very Weak
Score    : 10/100
Entropy  : 41.4 bits (approx.)
Feedback :
  - Make it 12 or more characters for extra safety.
  - Add uppercase letters.
  - Add symbols like @, #, $ or !.
  - This is a very common password. Never use it.

=== DEMO 3: Suspicious phishing-style URL ===

URL       : http://secure-login-verify.example.xyz/account/update
Verdict   : High Risk - Do Not Open
Risk score: 60/100
Warnings  :
  - The link does not use HTTPS.
  - The '.xyz' domain ending is often abused for scams.
  - Suspicious words found: account, login, secure, update, verify.
```

---

## Project Structure

```text
cyberguard-toolkit/
├── main.py                     # Command-line interface and demo
├── cyberguard/
│   ├── __init__.py
│   ├── password_tools.py       # Strength checker + generator
│   ├── url_tools.py            # Phishing URL detector
│   └── hash_tools.py           # Hash generator
├── tests/
│   └── test_cyberguard.py      # Unit tests
├── assets/
│   └── banner.svg
├── LICENSE
└── README.md
```

---

## Run Tests

```bash
python -m unittest discover -s tests -v
```

Expected result:

```text
Ran 9 tests in 0.001s

OK
```

---

## What I Learned

- Python functions, modules and clean project structure
- Regular expressions for password and URL analysis
- Secure random generation with the `secrets` module
- URL parsing with `urllib`
- Hashing with `hashlib`
- Writing unit tests with `unittest`
- Building a command-line interface with `argparse`

---

## Future Improvements

- [ ] Add a simple web interface
- [ ] Add password breach checking with a privacy-safe API
- [ ] Add QR-code safety checking
- [ ] Add email-header phishing analysis
- [ ] Add a graphical dashboard with risk charts

---

## Author

**Vinay**  
B.Tech CSE Student, CMR University, Bangalore

[![GitHub](https://img.shields.io/badge/GitHub-vinayvinay9080--dot-111827?style=for-the-badge&logo=github&logoColor=FFD700)](https://github.com/vinayvinay9080-dot)
[![Instagram](https://img.shields.io/badge/Instagram-%40itzzvinay24-111827?style=for-the-badge&logo=instagram&logoColor=FFD700)](https://www.instagram.com/itzzvinay24/)

---

<div align="center">

### 👑 Build. Learn. Stay Secure. 👑

If this project helped you, consider giving it a ⭐

</div>

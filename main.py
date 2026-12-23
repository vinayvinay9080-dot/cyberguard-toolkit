#!/usr/bin/env python3
"""CyberGuard Toolkit command-line interface.

Examples:
    python main.py
    python main.py demo
    python main.py password --generate 16
    python main.py password --check
    python main.py url https://example.com
    python main.py hash "hello" --algorithm sha256
"""

from __future__ import annotations

import argparse
import getpass
import sys

from cyberguard import check_password_strength, check_url, generate_password, hash_text


BANNER = r"""
   ____      _               ____                     _
  / ___|   _| |__   ___ _ __/ ___|_   _  __ _ _ __ __| |
 | |  | | | | '_ \ / _ \ '__| |  _| | | |/ _` | '__/ _` |
 | |__| |_| | |_) |  __/ |  | |_| | |_| | (_| | | | (_| |
  \____\__, |_.__/ \___|_|   \____|\__,_|\__,_|_|  \__,_|
       |___/              TOOLKIT v1.0
"""


def show_password_report(password: str) -> None:
    report = check_password_strength(password)
    print(f"\nStrength : {report.rating}")
    print(f"Score    : {report.score}/100")
    print(f"Entropy  : {report.entropy_bits} bits (approx.)")
    print("Feedback :")
    for item in report.feedback:
        print(f"  - {item}")


def show_url_report(url: str) -> None:
    report = check_url(url)
    print(f"\nURL       : {report.url}")
    print(f"Verdict   : {report.verdict}")
    print(f"Risk score: {report.risk_score}/100")
    print("Warnings  :")
    for warning in report.warnings:
        print(f"  - {warning}")


def run_demo() -> None:
    print(BANNER)
    print("=== DEMO 1: Weak password ===")
    show_password_report("vinay123")

    print("\n=== DEMO 2: Strong generated password ===")
    generated = generate_password(16)
    print(f"\nGenerated: {generated}")
    show_password_report(generated)

    print("\n=== DEMO 3: Suspicious phishing-style URL ===")
    show_url_report("http://secure-login-verify.example.xyz/account/update")

    print("\n=== DEMO 4: Normal URL ===")
    show_url_report("https://github.com")

    print("\n=== DEMO 5: SHA-256 hash ===")
    print(f"\nhello -> {hash_text('hello', 'sha256')}")


def interactive_menu() -> None:
    print(BANNER)
    while True:
        print("\nChoose an option:")
        print("  1. Check password strength")
        print("  2. Generate a strong password")
        print("  3. Check a suspicious URL")
        print("  4. Hash text")
        print("  5. Run demo")
        print("  0. Exit")

        choice = input("\nEnter your choice: ").strip()
        if choice == "1":
            password = getpass.getpass("Enter password (hidden): ")
            show_password_report(password)
        elif choice == "2":
            raw_length = input("Password length [16]: ").strip()
            try:
                length = int(raw_length) if raw_length else 16
                print(f"\nGenerated password: {generate_password(length)}")
            except ValueError as error:
                print(f"Error: {error}")
        elif choice == "3":
            show_url_report(input("Paste the URL: "))
        elif choice == "4":
            text = input("Enter text: ")
            algorithm = input("Algorithm [sha256]: ").strip() or "sha256"
            try:
                print(f"\n{algorithm.upper()}: {hash_text(text, algorithm)}")
            except ValueError as error:
                print(f"Error: {error}")
        elif choice == "5":
            run_demo()
        elif choice == "0":
            print("\nStay safe online. Goodbye!")
            return
        else:
            print("Please enter a number from 0 to 5.")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="CyberGuard Toolkit - password, phishing URL and hash tools.")
    subparsers = parser.add_subparsers(dest="command")

    subparsers.add_parser("demo", help="Run a ready-made demo")

    password_parser = subparsers.add_parser(
        "password", help="Check or generate a password")
    password_group = password_parser.add_mutually_exclusive_group(required=True)
    password_group.add_argument("--check", action="store_true",
                                help="Check a password typed privately")
    password_group.add_argument("--generate", type=int, metavar="LENGTH",
                                help="Generate a password of LENGTH characters")
    password_parser.add_argument("--no-symbols", action="store_true",
                                 help="Generate without symbols")

    url_parser = subparsers.add_parser("url", help="Check a URL for phishing signs")
    url_parser.add_argument("url", help="The URL to check")

    hash_parser = subparsers.add_parser("hash", help="Hash text")
    hash_parser.add_argument("text", help="Text to hash")
    hash_parser.add_argument("--algorithm", default="sha256",
                             choices=["sha256", "sha512", "sha1", "md5"])

    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    try:
        if args.command is None:
            interactive_menu()
        elif args.command == "demo":
            run_demo()
        elif args.command == "password":
            if args.check:
                show_password_report(getpass.getpass("Enter password (hidden): "))
            else:
                password = generate_password(
                    args.generate, use_symbols=not args.no_symbols)
                print(password)
        elif args.command == "url":
            show_url_report(args.url)
        elif args.command == "hash":
            print(hash_text(args.text, args.algorithm))
    except (ValueError, KeyboardInterrupt) as error:
        if isinstance(error, KeyboardInterrupt):
            print("\nStopped.")
            return 130
        print(f"Error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

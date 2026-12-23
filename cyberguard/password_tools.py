"""Password strength checking and secure password generation."""

from __future__ import annotations

import math
import re
import secrets
import string
from dataclasses import dataclass


COMMON_PASSWORDS = {
    "123456", "123456789", "12345678", "password", "qwerty", "abc123",
    "111111", "123123", "admin", "letmein", "welcome", "monkey",
    "football", "iloveyou", "sunshine", "master", "shadow", "superman",
    "password123", "vinay123", "india123",
}


@dataclass
class PasswordReport:
    score: int
    rating: str
    entropy_bits: float
    feedback: list[str]


def _has_sequence(password: str) -> bool:
    lowered = password.lower()
    sequences = ("abcdefghijklmnopqrstuvwxyz", "0123456789", "qwertyuiop")
    for sequence in sequences:
        for index in range(len(sequence) - 3):
            if sequence[index:index + 4] in lowered:
                return True
    return False


def check_password_strength(password: str) -> PasswordReport:
    """Return a 0-100 strength score with simple, useful feedback."""
    feedback: list[str] = []
    score = 0

    if len(password) >= 8:
        score += 15
    else:
        feedback.append("Use at least 8 characters (12+ is better).")

    if len(password) >= 12:
        score += 15
    elif len(password) >= 8:
        feedback.append("Make it 12 or more characters for extra safety.")

    if len(password) >= 16:
        score += 10

    checks = [
        (r"[a-z]", 10, "Add lowercase letters."),
        (r"[A-Z]", 10, "Add uppercase letters."),
        (r"\d", 10, "Add numbers."),
        (r"[^A-Za-z0-9]", 15, "Add symbols like @, #, $ or !."),
    ]
    for pattern, points, message in checks:
        if re.search(pattern, password):
            score += points
        else:
            feedback.append(message)

    if password.lower() in COMMON_PASSWORDS:
        score = min(score, 10)
        feedback.append("This is a very common password. Never use it.")

    if re.search(r"(.)\1{2,}", password):
        score -= 10
        feedback.append("Avoid repeating the same character many times.")

    if _has_sequence(password):
        score -= 10
        feedback.append("Avoid sequences like abcd, 1234 or qwerty.")

    # Rough entropy estimate based on the character pool actually used.
    pool = 0
    if re.search(r"[a-z]", password):
        pool += 26
    if re.search(r"[A-Z]", password):
        pool += 26
    if re.search(r"\d", password):
        pool += 10
    if re.search(r"[^A-Za-z0-9]", password):
        pool += 32
    entropy = round(len(password) * math.log2(pool), 1) if pool else 0.0

    score = max(0, min(100, score))
    if score >= 85:
        rating = "Excellent"
    elif score >= 70:
        rating = "Strong"
    elif score >= 50:
        rating = "Medium"
    elif score >= 30:
        rating = "Weak"
    else:
        rating = "Very Weak"

    if not feedback:
        feedback.append("Great password. Keep it unique for every account.")

    return PasswordReport(score=score, rating=rating,
                          entropy_bits=entropy, feedback=feedback)


def generate_password(length: int = 16, use_symbols: bool = True) -> str:
    """Generate a cryptographically secure random password."""
    if length < 8:
        raise ValueError("Password length must be at least 8.")

    groups = [string.ascii_lowercase, string.ascii_uppercase, string.digits]
    if use_symbols:
        groups.append("!@#$%^&*()-_=+[]{}<>?")

    # Guarantee at least one character from every selected group.
    password_chars = [secrets.choice(group) for group in groups]
    alphabet = "".join(groups)
    password_chars += [secrets.choice(alphabet)
                       for _ in range(length - len(password_chars))]

    # Shuffle securely so guaranteed characters are not always first.
    for index in range(len(password_chars) - 1, 0, -1):
        swap_index = secrets.randbelow(index + 1)
        password_chars[index], password_chars[swap_index] = (
            password_chars[swap_index], password_chars[index])

    return "".join(password_chars)

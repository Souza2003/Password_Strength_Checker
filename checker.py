import math
import re
import hashlib
import urllib.request

COMMON_PATTERNS = [
    r'(.)\1{2,}',
    r'(012|123|234|345|456|567|678|789|890)',
    r'(abc|bcd|cde|def|efg|fgh|ghi|hij|ijk|jkl|klm|lmn|mno|nop|opq|pqr|qrs|rst|stu|tuv|uvw|vwx|wxy|xyz)',
    r'(qwerty|asdf|zxcv|qazwsx|password|letmein|iloveyou|welcome|admin|login)',
]

LEET_MAP = str.maketrans('@31!0$5', 'aelioSs')


def calculate_entropy(password: str) -> float:
    charset = 0
    if re.search(r'[a-z]', password):
        charset += 26
    if re.search(r'[A-Z]', password):
        charset += 26
    if re.search(r'\d', password):
        charset += 10
    if re.search(r'[^a-zA-Z0-9]', password):
        charset += 32
    if charset == 0:
        return 0.0
    return len(password) * math.log2(charset)


def check_hibp(password: str) -> int:
    """Check Have I Been Pwned using k-anonymity (only SHA-1 prefix sent)."""
    sha1 = hashlib.sha1(password.encode('utf-8')).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]
    try:
        url = f"https://api.pwnedpasswords.com/range/{prefix}"
        req = urllib.request.Request(url, headers={'User-Agent': 'PasswordStrengthChecker/1.0'})
        with urllib.request.urlopen(req, timeout=3) as resp:
            hashes = resp.read().decode('utf-8')
        for line in hashes.splitlines():
            h, count = line.split(':')
            if h == suffix:
                return int(count)
    except Exception:
        return -1
    return 0


def detect_patterns(password: str) -> list[str]:
    issues = []
    lower = password.lower()
    normalised = lower.translate(LEET_MAP)

    for pattern in COMMON_PATTERNS:
        if re.search(pattern, normalised):
            if r'(.)\1' in pattern:
                issues.append("Repeated characters detected (e.g. 'aaa')")
            elif r'012|123' in pattern:
                issues.append("Sequential digits detected (e.g. '123')")
            elif r'abc|bcd' in pattern:
                issues.append("Sequential letters detected (e.g. 'abc')")
            else:
                issues.append("Common keyboard pattern or word detected")

    if lower != normalised:
        for pattern in COMMON_PATTERNS[3:]:
            if re.search(pattern, normalised) and not re.search(pattern, lower):
                issues.append("Leet-speak substitution of common word detected")
                break

    return list(dict.fromkeys(issues))


def analyse_password(password: str, check_breach: bool = True) -> dict:
    length = len(password)
    entropy = calculate_entropy(password)
    patterns = detect_patterns(password)

    has_lower = bool(re.search(r'[a-z]', password))
    has_upper = bool(re.search(r'[A-Z]', password))
    has_digit = bool(re.search(r'\d', password))
    has_symbol = bool(re.search(r'[^a-zA-Z0-9]', password))
    char_types = sum([has_lower, has_upper, has_digit, has_symbol])

    breach_count = check_hibp(password) if check_breach else None

    score = 0
    feedback = []

    if length >= 20:
        score += 30
    elif length >= 16:
        score += 25
    elif length >= 12:
        score += 18
    elif length >= 8:
        score += 10
    else:
        score += 2
        feedback.append("Use at least 12 characters")

    if entropy >= 80:
        score += 25
    elif entropy >= 60:
        score += 18
    elif entropy >= 40:
        score += 10
    elif entropy >= 28:
        score += 5
    else:
        feedback.append("Increase character variety to raise entropy")

    score += char_types * 8
    if not has_upper:
        feedback.append("Add uppercase letters")
    if not has_lower:
        feedback.append("Add lowercase letters")
    if not has_digit:
        feedback.append("Add numbers")
    if not has_symbol:
        feedback.append("Add symbols (e.g. !, @, #)")

    score -= len(patterns) * 15
    feedback.extend(patterns)

    if breach_count and breach_count > 0:
        score -= 40
        feedback.append(f"Found in {breach_count:,} data breaches — change immediately")

    score = max(0, min(100, score))

    if score >= 80:
        label, color = "Very strong", "green"
    elif score >= 60:
        label, color = "Strong", "blue"
    elif score >= 40:
        label, color = "Moderate", "orange"
    elif score >= 20:
        label, color = "Weak", "red"
    else:
        label, color = "Very weak", "red"

    return {
        "score": score,
        "label": label,
        "color": color,
        "entropy_bits": round(entropy, 1),
        "length": length,
        "char_types": char_types,
        "has_lower": has_lower,
        "has_upper": has_upper,
        "has_digit": has_digit,
        "has_symbol": has_symbol,
        "patterns_found": patterns,
        "breach_count": breach_count,
        "feedback": feedback,
    }


# ── CLI ──────────────────────────────────────────────────────────────────────

def _color_code(color: str) -> str:
    return {"green": "\033[92m", "blue": "\033[94m", "orange": "\033[93m", "red": "\033[91m"}.get(color, "")


RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"


def cli_report(result: dict) -> None:
    c = _color_code(result["color"])
    bar_filled = int(result["score"] / 5)
    bar_empty = 20 - bar_filled
    bar = f"[{c}{'█' * bar_filled}{RESET}{'░' * bar_empty}]"

    print()
    print(f"  {BOLD}Password Strength Checker{RESET}")
    print(f"  {'─' * 38}")
    print(f"  Score   : {c}{BOLD}{result['score']}/100  {result['label']}{RESET}")
    print(f"  {bar}")
    print()
    print(f"  Entropy : {result['entropy_bits']} bits")
    print(f"  Length  : {result['length']} characters")
    print(
        f"  Charset : {result['char_types']}/4 types  "
        f"({'✓' if result['has_lower'] else '✗'}lower "
        f"{'✓' if result['has_upper'] else '✗'}upper "
        f"{'✓' if result['has_digit'] else '✗'}digit "
        f"{'✓' if result['has_symbol'] else '✗'}symbol)"
    )
    print()

    if result["breach_count"] is None:
        print(f"  {DIM}Breach check: skipped (--no-breach){RESET}")
    elif result["breach_count"] == -1:
        print(f"  {DIM}Breach check: API unavailable{RESET}")
    elif result["breach_count"] == 0:
        print(f"  \033[92m✓ Not found in any known data breaches{RESET}")
    else:
        print(f"  \033[91m✗ Found in {result['breach_count']:,} data breaches — change this password!{RESET}")

    if result["feedback"]:
        print()
        print(f"  {BOLD}Recommendations:{RESET}")
        for tip in result["feedback"]:
            print(f"    → {tip}")
    print()


def main() -> None:
    import argparse
    import getpass
    import sys

    parser = argparse.ArgumentParser(
        prog="checker",
        description="Analyse password strength from the command line.",
    )
    parser.add_argument(
        "password",
        nargs="?",
        help="Password to analyse. Omit to be prompted securely (hidden input).",
    )
    parser.add_argument(
        "--no-breach",
        action="store_true",
        help="Skip the Have I Been Pwned API check.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output raw JSON instead of the formatted report.",
    )
    args = parser.parse_args()

    if args.password:
        password = args.password
    else:
        try:
            password = getpass.getpass("  Enter password (hidden): ")
        except (KeyboardInterrupt, EOFError):
            print("\nCancelled.")
            sys.exit(0)

    if not password:
        print("No password provided.")
        sys.exit(1)

    result = analyse_password(password, check_breach=not args.no_breach)

    if args.json:
        import json
        print(json.dumps(result, indent=2))
    else:
        cli_report(result)

    if result["score"] >= 60:
        sys.exit(0)
    elif result["score"] >= 40:
        sys.exit(1)
    else:
        sys.exit(2)


if __name__ == "__main__":
    main()
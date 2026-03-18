"""
password_auditor.py
-------------------
A password strength auditor that:
  1. Scores passwords on complexity (length, character variety, patterns)
  2. Checks passwords against a list of commonly used/breached passwords
  3. Estimates how long it would take to brute-force crack the password
  4. Gives actionable feedback on how to improve weak passwords
  5. Can audit a single password interactively OR a batch list from a file

Usage:
  python password_auditor.py                         (interactive mode)
  python password_auditor.py --password "MyP@ss1"    (single password)
  python password_auditor.py --file passwords.txt    (batch audit)
  python password_auditor.py --file passwords.txt --report report.txt

Author: dsixta
"""

import argparse       # Command-line argument handling
import re             # Regular expressions for pattern matching
import math           # Used for entropy calculation
import string         # Provides character sets (letters, digits, punctuation)
import sys            # For reading from stdin
from datetime import datetime  # For timestamping reports
import getpass        # For hidden password input (doesn't echo to screen)


# ─────────────────────────────────────────────
# COMMON PASSWORD LIST
# ─────────────────────────────────────────────
# These are among the most commonly used passwords found in data breaches.
# A real auditor would load thousands from a file (like rockyou.txt),
# but this built-in list covers the most critical cases.

COMMON_PASSWORDS = {
    "123456", "password", "123456789", "12345678", "12345",
    "1234567", "qwerty", "abc123", "football", "monkey",
    "letmein", "shadow", "master", "dragon", "111111",
    "baseball", "iloveyou", "trustno1", "sunshine", "princess",
    "welcome", "admin", "login", "passw0rd", "password1",
    "password123", "superman", "batman", "starwars", "hello",
    "qwerty123", "1q2w3e4r", "123qwe", "zxcvbnm", "qwertyuiop",
    "1234567890", "000000", "987654321", "123123", "666666",
    "pass", "test", "guest", "root", "toor", "changeme",
    "letmein1", "qazwsx", "hunter2", "mustang", "access",
}

# ─────────────────────────────────────────────
# SCORING WEIGHTS & THRESHOLDS
# ─────────────────────────────────────────────

# Score thresholds for each rating
SCORE_RATINGS = [
    (0,  20,  "CRITICAL",  "🔴"),
    (21, 40,  "WEAK",      "🟠"),
    (41, 60,  "MODERATE",  "🟡"),
    (61, 80,  "STRONG",    "🟢"),
    (81, 100, "VERY STRONG","⭐"),
]

# Cracking speeds (guesses per second) for different attack scenarios
# These are realistic estimates for modern hardware/cloud cracking
CRACK_SPEEDS = {
    "Online attack (throttled)":   100,          # Rate-limited login page
    "Online attack (unthrottled)": 10_000,       # No rate limiting
    "Offline attack (MD5 hash)":   10_000_000_000,  # Cracking stolen hash file
    "Offline attack (bcrypt)":     10_000,       # bcrypt is slow by design
}


# ─────────────────────────────────────────────
# CORE ANALYSIS FUNCTIONS
# ─────────────────────────────────────────────

def check_common(password: str) -> bool:
    """
    Returns True if the password appears in our common password list.
    Checks case-insensitively — 'PASSWORD' is just as bad as 'password'.
    """
    return password.lower() in COMMON_PASSWORDS


def analyze_character_sets(password: str) -> dict:
    """
    Identifies which character types are present in the password.
    Returns a dictionary of booleans and the total character pool size.

    A larger character pool = more possible combinations = harder to crack.
    """
    has_lower  = bool(re.search(r'[a-z]', password))
    has_upper  = bool(re.search(r'[A-Z]', password))
    has_digit  = bool(re.search(r'\d', password))
    has_symbol = bool(re.search(r'[!@#$%^&*()_+\-=\[\]{};\'\\:"|,.<>\/?`~]', password))

    # Calculate the size of the character pool used
    pool_size = 0
    if has_lower:  pool_size += 26   # a-z
    if has_upper:  pool_size += 26   # A-Z
    if has_digit:  pool_size += 10   # 0-9
    if has_symbol: pool_size += 32   # common special characters

    return {
        "has_lower":  has_lower,
        "has_upper":  has_upper,
        "has_digit":  has_digit,
        "has_symbol": has_symbol,
        "pool_size":  pool_size,
    }


def detect_patterns(password: str) -> list:
    """
    Detects weak patterns that make a password predictable even if it
    passes basic complexity checks. Returns a list of warnings found.

    Example: 'Password1!' passes most checkers but is very predictable.
    """
    warnings = []

    # Repeated characters (e.g., 'aaa', '111')
    if re.search(r'(.)\1{2,}', password):
        warnings.append("Contains repeated characters (e.g. 'aaa' or '111')")

    # Sequential numbers (e.g., '1234', '6789')
    if re.search(r'(0123|1234|2345|3456|4567|5678|6789|7890)', password):
        warnings.append("Contains sequential numbers (e.g. '1234')")

    # Sequential letters (e.g., 'abcd', 'qwerty')
    if re.search(r'(abcd|bcde|cdef|defg|efgh|qwer|wert|erty|asdf|sdfg)', password.lower()):
        warnings.append("Contains sequential letters or keyboard patterns (e.g. 'qwer')")

    # Common substitutions that attackers already know
    # l33tspeak like '@' for 'a', '3' for 'e', etc. are in every wordlist
    leet_password = password.lower()
    leet_password = leet_password.replace('@', 'a').replace('3', 'e')
    leet_password = leet_password.replace('1', 'i').replace('0', 'o')
    leet_password = leet_password.replace('$', 's').replace('!', 'i')
    if leet_password in COMMON_PASSWORDS:
        warnings.append("Is a common password with simple character substitutions (l33tspeak)")

    # Ends with a number (extremely common weak pattern)
    if re.search(r'\d{1,4}$', password):
        warnings.append("Ends with numbers — a very common and predictable pattern")

    # Starts with a capital then lowercase (Title Case — very common)
    if re.match(r'^[A-Z][a-z]', password):
        warnings.append("Starts with one capital letter — attackers try this first")

    return warnings


def calculate_entropy(password: str, pool_size: int) -> float:
    """
    Calculates password entropy in bits.

    Entropy = log2(pool_size ^ length) = length * log2(pool_size)

    Higher entropy = more randomness = harder to crack.
    - < 28 bits: Very weak
    - 28-35 bits: Weak
    - 36-59 bits: Moderate
    - 60-127 bits: Strong
    - 128+ bits: Very strong
    """
    if pool_size == 0:
        return 0.0
    return len(password) * math.log2(pool_size)


def estimate_crack_time(entropy: float) -> dict:
    """
    Estimates how long it would take to brute-force crack the password
    given different attack scenarios.

    Total combinations = 2^entropy
    Time = combinations / guesses_per_second
    """
    total_combinations = 2 ** entropy
    results = {}

    for scenario, speed in CRACK_SPEEDS.items():
        seconds = total_combinations / speed

        # Convert seconds into a human-readable format
        if seconds < 1:
            time_str = "Instantly"
        elif seconds < 60:
            time_str = f"{seconds:.1f} seconds"
        elif seconds < 3600:
            time_str = f"{seconds/60:.1f} minutes"
        elif seconds < 86400:
            time_str = f"{seconds/3600:.1f} hours"
        elif seconds < 31536000:
            time_str = f"{seconds/86400:.1f} days"
        elif seconds < 3.154e10:
            time_str = f"{seconds/31536000:.1f} years"
        elif seconds < 3.154e13:
            time_str = f"{seconds/3.154e10:.1f} thousand years"
        elif seconds < 3.154e16:
            time_str = f"{seconds/3.154e13:.1f} million years"
        else:
            time_str = "Longer than the age of the universe"

        results[scenario] = time_str

    return results


def score_password(password: str) -> dict:
    """
    Master function that runs all checks and calculates a final score (0-100).

    Scoring breakdown:
      - Length:          up to 30 points
      - Character sets:  up to 30 points
      - Entropy:         up to 20 points
      - Pattern penalty: up to -30 points
      - Common password: automatic 0
    """
    result = {
        "password":     password,
        "length":       len(password),
        "is_common":    check_common(password),
        "char_sets":    analyze_character_sets(password),
        "patterns":     detect_patterns(password),
        "score":        0,
        "rating":       "",
        "rating_icon":  "",
        "entropy":      0.0,
        "crack_times":  {},
        "feedback":     [],
        "score_breakdown": {}
    }

    # ── Instant fail: common password ──
    if result["is_common"]:
        result["score"] = 0
        result["rating"] = "CRITICAL"
        result["rating_icon"] = "🔴"
        result["feedback"].append("This is one of the most commonly used passwords — change it immediately!")
        result["entropy"] = calculate_entropy(password, result["char_sets"]["pool_size"])
        result["crack_times"] = estimate_crack_time(result["entropy"])
        return result

    score = 0
    breakdown = {}
    feedback = []

    # ── Length score (0-30 points) ──
    length = len(password)
    if length >= 20:    length_score = 30
    elif length >= 16:  length_score = 25
    elif length >= 12:  length_score = 20
    elif length >= 10:  length_score = 15
    elif length >= 8:   length_score = 10
    elif length >= 6:   length_score = 5
    else:               length_score = 0

    score += length_score
    breakdown["Length"] = f"{length_score}/30"

    if length < 12:
        feedback.append(f"Increase length to at least 12 characters (currently {length})")

    # ── Character set score (0-30 points) ──
    cs = result["char_sets"]
    char_score = 0
    if cs["has_lower"]:  char_score += 5
    if cs["has_upper"]:  char_score += 8
    if cs["has_digit"]:  char_score += 8
    if cs["has_symbol"]: char_score += 9

    score += char_score
    breakdown["Character variety"] = f"{char_score}/30"

    if not cs["has_upper"]:  feedback.append("Add uppercase letters (A-Z)")
    if not cs["has_digit"]:  feedback.append("Add numbers (0-9)")
    if not cs["has_symbol"]: feedback.append("Add special characters (!@#$%^&*)")

    # ── Entropy score (0-20 points) ──
    entropy = calculate_entropy(password, cs["pool_size"])
    result["entropy"] = entropy

    if entropy >= 80:    entropy_score = 20
    elif entropy >= 60:  entropy_score = 16
    elif entropy >= 40:  entropy_score = 12
    elif entropy >= 28:  entropy_score = 8
    elif entropy >= 20:  entropy_score = 4
    else:                entropy_score = 0

    score += entropy_score
    breakdown["Entropy"] = f"{entropy_score}/20  ({entropy:.1f} bits)"

    # ── Pattern penalty (up to -30 points) ──
    patterns = result["patterns"]
    pattern_penalty = min(len(patterns) * 10, 30)
    score -= pattern_penalty
    score = max(0, score)  # Don't go below 0

    if pattern_penalty > 0:
        breakdown["Pattern penalty"] = f"-{pattern_penalty}"

    result["score"] = min(score, 100)
    result["score_breakdown"] = breakdown
    result["feedback"] = feedback
    result["crack_times"] = estimate_crack_time(entropy)

    # ── Determine rating ──
    for low, high, rating, icon in SCORE_RATINGS:
        if low <= result["score"] <= high:
            result["rating"] = rating
            result["rating_icon"] = icon
            break

    return result


# ─────────────────────────────────────────────
# DISPLAY / OUTPUT FUNCTIONS
# ─────────────────────────────────────────────

def print_banner():
    print("=" * 65)
    print("           PASSWORD STRENGTH AUDITOR")
    print("           github.com/dsixta")
    print("=" * 65)
    print(f"  Audit started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 65)


def format_result(result: dict, show_password: bool = False) -> str:
    """
    Formats a single password audit result into a readable report string.
    If show_password is False, it masks the password (for privacy).
    """
    lines = []
    pw_display = result["password"] if show_password else "*" * len(result["password"])
    cs = result["char_sets"]

    lines.append(f"\n  Password : {pw_display}")
    lines.append(f"  Length   : {result['length']} characters")
    lines.append(f"  Score    : {result['score']}/100")
    lines.append(f"  Rating   : {result['rating_icon']} {result['rating']}")
    lines.append(f"  Entropy  : {result['entropy']:.1f} bits")

    # Character composition
    composition = []
    if cs["has_lower"]:  composition.append("lowercase")
    if cs["has_upper"]:  composition.append("UPPERCASE")
    if cs["has_digit"]:  composition.append("digits")
    if cs["has_symbol"]: composition.append("symbols")
    lines.append(f"  Contains : {', '.join(composition) if composition else 'nothing useful'}")

    # Score breakdown
    if result["score_breakdown"]:
        lines.append("\n  [ Score Breakdown ]")
        for category, points in result["score_breakdown"].items():
            lines.append(f"    {category:<22} {points}")

    # Common password warning
    if result["is_common"]:
        lines.append("\n  ⚠️  FOUND IN COMMON PASSWORD LIST — CHANGE IMMEDIATELY")

    # Pattern warnings
    if result["patterns"]:
        lines.append("\n  [ Weak Patterns Detected ]")
        for p in result["patterns"]:
            lines.append(f"    ⚠️  {p}")

    # Crack time estimates
    lines.append("\n  [ Estimated Crack Times ]")
    for scenario, time in result["crack_times"].items():
        lines.append(f"    {scenario:<38} {time}")

    # Improvement suggestions
    if result["feedback"]:
        lines.append("\n  [ How to Improve ]")
        for tip in result["feedback"]:
            lines.append(f"    → {tip}")

    lines.append("\n" + "-" * 65)
    return "\n".join(lines)


def print_result(result: dict, show_password: bool = False):
    """Prints a formatted result to the terminal."""
    print(format_result(result, show_password))


def print_batch_summary(results: list):
    """Prints a summary table after auditing multiple passwords."""
    print("\n" + "=" * 65)
    print("  BATCH AUDIT SUMMARY")
    print("=" * 65)
    print(f"  {'#':<5} {'SCORE':<8} {'RATING':<14} {'LENGTH':<8} PASSWORD")
    print(f"  {'-'*5} {'-'*8} {'-'*14} {'-'*8} --------")

    for i, r in enumerate(results, 1):
        visible   = min(3, len(r["password"]))
        pw_masked = r["password"][:visible] + "*" * (len(r["password"]) - visible)
        print(f"  {i:<5} {r['score']:<8} {r['rating_icon']} {r['rating']:<12} {r['length']:<8} {pw_masked}")

    # Stats
    scores = [r["score"] for r in results]
    critical = sum(1 for r in results if r["rating"] == "CRITICAL")
    weak     = sum(1 for r in results if r["rating"] == "WEAK")
    strong   = sum(1 for r in results if r["rating"] in ("STRONG", "VERY STRONG"))

    print(f"\n  Total passwords audited : {len(results)}")
    print(f"  Average score           : {sum(scores)/len(scores):.1f}/100")
    print(f"  Critical/Weak           : {critical + weak}")
    print(f"  Strong/Very Strong      : {strong}")
    print("=" * 65)


# ─────────────────────────────────────────────
# ARGUMENT PARSING
# ─────────────────────────────────────────────

def parse_arguments():
    parser = argparse.ArgumentParser(
        description="Password Strength Auditor — analyzes passwords for security weaknesses",
        formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument(
        "--password",
        help="A single password to audit.\nExample: --password 'MyP@ssword1'"
    )
    parser.add_argument(
        "--file",
        help="Path to a text file with one password per line (batch mode).\nExample: --file passwords.txt"
    )
    parser.add_argument(
        "--report",
        help="Save full results to a text file.\nExample: --report results.txt"
    )
    parser.add_argument(
        "--show-passwords",
        action="store_true",
        help="Show passwords in plain text in output (default: masked)"
    )
    return parser.parse_args()


# ─────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────

def main():
    args = parse_arguments()

    print_banner()
    results = []
    report_lines = []

    # ── Mode 1: Single password via --password flag ──
    if args.password:
        result = score_password(args.password)
        print_result(result, show_password=args.show_passwords)
        results.append(result)

    # ── Mode 2: Batch file ──
    elif args.file:
        try:
            with open(args.file, "r") as f:
                passwords = [line.strip() for line in f if line.strip()]
        except FileNotFoundError:
            print(f"[!] File not found: {args.file}")
            return

        print(f"\n  [*] Auditing {len(passwords)} password(s) from '{args.file}'...\n")

        for pw in passwords:
            result = score_password(pw)
            results.append(result)
            formatted = format_result(result, show_password=args.show_passwords)
            print(formatted)
            report_lines.append(formatted)

        print_batch_summary(results)

    # ── Mode 3: Interactive (no flags given) ──
    else:
        print("\n  Interactive mode — type a password to audit it.")
        print("  Your input will be hidden as you type.")
        print("  Press Ctrl+C to exit.\n")

        while True:
            try:
                # getpass hides input so the password isn't visible on screen
                password = getpass.getpass("  Enter password to audit: ")
                if not password:
                    print("  [!] No password entered. Try again.\n")
                    continue

                result = score_password(password)
                print_result(result, show_password=False)  # Always mask in interactive

                another = input("  Audit another password? (y/n): ").strip().lower()
                if another != "y":
                    break
                print()

            except KeyboardInterrupt:
                print("\n\n  Exiting. Stay secure!\n")
                break

    # ── Save report if requested ──
    if args.report and results:
        try:
            with open(args.report, "w") as f:
                f.write("PASSWORD AUDIT REPORT\n")
                f.write(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
                f.write("=" * 65 + "\n")
                for r in results:
                    f.write(format_result(r, show_password=False))
                    f.write("\n")
            print(f"\n  [+] Report saved to: {args.report}")
        except Exception as e:
            print(f"  [!] Could not save report: {e}")


if __name__ == "__main__":
    main()

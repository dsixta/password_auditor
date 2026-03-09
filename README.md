# 🔐 Password Strength Auditor

A Python tool that analyzes passwords for security weaknesses, scores them on a 0–100 scale, estimates real-world crack times, and provides actionable improvement suggestions. Built with zero third-party dependencies.

---

## 📋 Features

- **Strength Scoring** — 0–100 score based on length, character variety, and entropy
- **Common Password Detection** — Checks against a built-in list of breached/common passwords
- **Pattern Detection** — Flags predictable patterns (sequential numbers, keyboard walks, l33tspeak, title case)
- **Entropy Calculation** — Measures true randomness in bits
- **Crack Time Estimation** — Shows realistic time-to-crack across 4 attack scenarios
- **Batch Auditing** — Audit an entire file of passwords at once with a summary report
- **Report Export** — Save full audit results to a text file
- **Interactive Mode** — Hidden password input (doesn't echo to screen)

---

## 🚀 Usage

### Interactive mode (hidden input)
```bash
python password_auditor.py
```

### Single password
```bash
python password_auditor.py --password "MyP@ssword1"
```

### Batch audit from file (one password per line)
```bash
python password_auditor.py --file sample_passwords.txt
```

### Save results to a report file
```bash
python password_auditor.py --file sample_passwords.txt --report audit_report.txt
```

### Show passwords in plain text (instead of masked)
```bash
python password_auditor.py --file sample_passwords.txt --show-passwords
```

---

## 📄 Example Output

```
=================================================================
           PASSWORD STRENGTH AUDITOR
           github.com/yourusername
=================================================================
  Audit started: 2024-11-15 14:55:00
=================================================================

  Password : ****************
  Length   : 16 characters
  Score    : 82/100
  Rating   : ⭐ VERY STRONG
  Entropy  : 104.8 bits
  Contains : lowercase, UPPERCASE, digits, symbols

  [ Score Breakdown ]
    Length                 25/30
    Character variety      30/30
    Entropy                16/20  (104.8 bits)

  [ Estimated Crack Times ]
    Online attack (throttled)              Longer than the age of the universe
    Online attack (unthrottled)            Longer than the age of the universe
    Offline attack (MD5 hash)              3.2 million years
    Offline attack (bcrypt)                Longer than the age of the universe

-----------------------------------------------------------------
```

---

## 📦 Requirements

No third-party packages required. Uses only Python standard library:

| Module | Purpose |
|--------|---------|
| `re` | Pattern detection with regular expressions |
| `math` | Entropy calculation |
| `argparse` | Command-line flags |
| `getpass` | Hidden password input |

Python 3.8+ recommended.

---

## ⚙️ How Scoring Works

| Category | Max Points | How It's Earned |
|----------|-----------|-----------------|
| Length | 30 | 8+ chars = 10pts, 12+ = 20pts, 20+ = 30pts |
| Character variety | 30 | Lowercase(5) + Uppercase(8) + Digits(8) + Symbols(9) |
| Entropy | 20 | Scales with bits of entropy (60+ bits = 16pts, 80+ = 20pts) |
| Pattern penalty | -30 | Each weak pattern detected deducts 10 points |

---

## 🔬 Concepts Demonstrated

`Password Security` · `Entropy & Randomness` · `Brute Force Attack Modeling` · `Regex Pattern Matching` · `Cryptographic Principles` · `Security Auditing`

---

## 🛠️ Potential Improvements

- [ ] Load external wordlists (e.g. rockyou.txt) for deeper common-password checks
- [ ] Integrate with HaveIBeenPwned API to check real breach databases
- [ ] Add NIST 800-63B compliance checking
- [ ] Generate strong random passwords as suggestions
- [ ] Hash the audited passwords and check against local breach hash databases

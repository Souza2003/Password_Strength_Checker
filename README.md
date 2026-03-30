# Password Strength Checker

![CI](https://github.com/YOUR_USERNAME/password-strength-checker/actions/workflows/ci.yml/badge.svg)
![Python](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12-blue)
![License](https://img.shields.io/badge/license-MIT-green)

A Python tool that analyses password security using entropy calculation, pattern detection, and breach lookup via the Have I Been Pwned API. Available as both a Streamlit web app and a CLI tool.

---

## Screenshot

![Streamlit UI](docs/screenshot.png)

> <img width="1292" height="823" alt="Screenshot 2026-03-30 073445" src="https://github.com/user-attachments/assets/3f720309-166c-430f-8277-df9ee72a013c" />

> <img width="1314" height="810" alt="Screenshot 2026-03-30 073519" src="https://github.com/user-attachments/assets/bceb80cb-c793-4ee7-910b-2ac28a1f0a52" />


---

## Features

| Feature | Detail |
|---|---|
| Entropy calculation | Bits of randomness based on charset size × length |
| Pattern detection | Sequential chars, repeats, keyboard walks, leet-speak |
| HIBP breach check | k-anonymity: only SHA-1 prefix sent, password never leaves machine |
| Actionable feedback | Specific recommendations per weakness found |
| CLI mode | Works without Streamlit — pipe-friendly with `--json` and exit codes |
| Streamlit UI | Visual score bar, metrics, character type checklist |

---

## Quick start

```bash
git clone https://github.com/YOUR_USERNAME/password-strength-checker
cd password-strength-checker
pip install -r requirements.txt
```

**Web app:**
```bash
streamlit run app.py
```

**CLI — pass password as argument:**
```bash
python checker.py "MyPassword123!"
```

**CLI — hidden prompt (recommended):**
```bash
python checker.py
# Enter password (hidden):
```

**CLI — skip breach check (offline / CI):**
```bash
python checker.py "MyPassword123!" --no-breach
```

**CLI — machine-readable JSON:**
```bash
python checker.py "MyPassword123!" --no-breach --json
```

---

## CLI output example

```
  Password Strength Checker
  ──────────────────────────────────────
  Score   : 74/100  Strong
  [██████████████░░░░░░]

  Entropy : 79.5 bits
  Length  : 14 characters
  Charset : 4/4 types  (✓lower ✓upper ✓digit ✓symbol)

  ✓ Not found in any known data breaches

  Recommendations:
    → Use at least 16 characters for very strong rating
```

**Exit codes:**

| Code | Meaning |
|---|---|
| `0` | Strong or very strong (score ≥ 60) |
| `1` | Moderate (score 40–59) |
| `2` | Weak or very weak (score < 40) |

---

## How scoring works

| Factor | Points |
|---|---|
| Length ≥ 20 chars | +30 |
| Length 16–19 | +25 |
| Length 12–15 | +18 |
| Length 8–11 | +10 |
| Entropy ≥ 80 bits | +25 |
| Entropy 60–79 bits | +18 |
| Entropy 40–59 bits | +10 |
| Each character type (×4 max) | +8 each |
| Each pattern detected | −15 |
| Found in breach database | −40 |

---

## Project structure

```
password-strength-checker/
├── .github/
│   └── workflows/
│       └── ci.yml          # CI: tests on Python 3.10/3.11/3.12 + lint
├── docs/
│   └── screenshot.png      # Add after first run of streamlit run app.py
├── app.py                  # Streamlit UI
├── checker.py              # Core logic — importable as module + CLI entry point
├── tests.py                # Unit tests (no external dependencies)
├── requirements.txt
└── README.md
```

---

## Use as a module

```python
from checker import analyse_password

result = analyse_password("Tr0ub4dor&3", check_breach=False)
print(result["score"])          # 60
print(result["label"])          # "Strong"
print(result["entropy_bits"])   # 72.1
print(result["feedback"])       # []
```

---

## Technical concepts

- **Shannon entropy** — `H = L × log₂(N)` where `L` = length, `N` = charset size.
- **k-anonymity (HIBP)** — Only the first 5 chars of the SHA-1 hash are sent to the API. Your password never leaves your machine.
- **Leet-speak normalisation** — Substitutions (`@→a`, `3→e`, `1→l`) applied before pattern matching, catching passwords like `P@ssw0rd`.

---

## Running tests

```bash
python tests.py
```

Zero external dependencies — no internet required.

---

## License

MIT

# Password Strength Analyzer

A web-based cybersecurity learning project that estimates how hard a password is to guess and explains how to improve it. Built with Python and Streamlit. All analysis runs on your own computer.

> **Educational tool.** It cannot guarantee that a password is secure. See [Limitations](#14-limitations) and [Disclaimer](#16-disclaimer).

---

## 1. Project description

Password Strength Analyzer takes a password, checks it against several security criteria (length, character variety, predictable patterns and a small list of common passwords) and shows:

- a strength rating (Very Weak, Weak, Moderate, Strong, Very Strong),
- a score from 0 to 100 with a colour-coded progress bar,
- the character composition,
- the weaknesses it found,
- recommendations that match those weaknesses,
- a downloadable report that never contains the password.

## 2. Problem statement

Many people still choose passwords that look complicated but are easy to guess, such as `Summer2024!`. Simple "must contain a symbol" rules do not show *why* a password is weak. This project demonstrates a transparent, explainable scoring approach that rewards unpredictability and penalises well-known patterns.

## 3. Project objectives

- Practise secure handling of sensitive input (no storage, no logging, no network calls).
- Implement a scoring algorithm that is easy to read, explain and test.
- Detect common weaknesses with simple, modular Python and regular expressions.
- Build a clean, professional interface with Streamlit.
- Write automated tests for the analysis engine.

## 4. Technologies used

| Technology | Purpose |
| --- | --- |
| Python 3.12 | Main language |
| Streamlit | Web interface |
| `re` (regular expressions) and string operations | Pattern detection |
| Python standard library | Everything else (`dataclasses`, `math`, `textwrap`, ...) |
| Pytest | Automated tests |

## 5. Main features

- Masked password field (use the eye icon in the field to show or hide it) and an **Analyze Password** button. The field is cleared after each analysis.
- Five strength levels and a 0-100 score with a colour-coded bar (red = weak, orange = moderate, green = strong).
- Composition overview: total characters, uppercase, lowercase, numbers, special characters and character diversity. Individual characters are never displayed.
- Detection of common passwords, repeated characters, sequences (`1234`, `abcd`, descending too), keyboard patterns (`qwerty`, `asdf`), years, common words, look-alike substitutions (`@` for `a`) and the "Word + digits + symbol" habit.
- Recommendations generated from the actual findings; advice for things that are already fine is not shown.
- An expandable "How this score was calculated" table.
- Downloadable plain-text report (no password inside).
- Eight short educational topics for beginners.

## 6. System architecture

```
 Browser (localhost)  ──►  app.py  ──►  analyzer.py  ──►  patterns.py
                              │              │
                              │              └──►  AnalysisResult (no password inside)
                              └──►  report.py  ◄──  AnalysisResult
```

| File | Responsibility |
| --- | --- |
| `app.py` | Streamlit interface, layout and styling, shows results, offers the report download |
| `analyzer.py` | Character statistics, scoring algorithm, classification, findings, recommendations |
| `patterns.py` | Local dictionaries and detectors (common passwords, repeats, sequences, keyboard, years, words) |
| `report.py` | Builds the downloadable report from an `AnalysisResult` only |
| `tests/test_analyzer.py` | Automated tests |
| `.streamlit/config.toml` | Light theme, listen on `127.0.0.1`, analytics off |

**Privacy by design:** `AnalysisResult` has no field that can hold the password, and the pattern detectors return *positions and categories*, not the matched text. `report.py` only receives an `AnalysisResult`, so the password cannot reach the report.

### Scoring methodology

The score is the sum of four components (maximum 100), followed by caps.

| Component | Max | How it is calculated |
| --- | --- | --- |
| Length | 40 | 2.5 points per *effective* character, full marks at 16 |
| Character variety | 20 | 5 points for each type present: lowercase, uppercase, digits, special |
| Unique characters | 20 | Number of different characters, full marks at 15 |
| Pattern-free bonus | 20 | Awarded only if no predictable pattern is found |

**Effective length** is the real length minus the characters that belong to predictable parts (repeats, sequences, keyboard patterns, common words, years, repeated groups, or a whole common password). Each predictable chunk counts as one character. This is why `passwordpasswordpassword` does not get credit for its 24 characters.

**Caps.** The final score cannot exceed the smallest cap that applies:

| Condition | Maximum score |
| --- | --- |
| Exact match with a very common password | 5 |
| Close variant of a common password or word (look-alike swaps, a few digits or symbols added, repetition) | 25 |
| Almost entirely predictable (effective length 3 or less) | 19 |
| Length 4 or less | 15 |
| Length under 8 | 39 |
| Length under 12 (so "Very Strong" needs 12+ characters) | 79 |
| Digits only | 49 |
| One character type and under 16 characters | 59 |

**Classification:** 0-19 Very Weak, 20-39 Weak, 40-59 Moderate, 60-79 Strong, 80-100 Very Strong.

**Entropy estimate.** The app also shows `length × log2(pool size)` as a rough estimate in bits, once for the effective length and once for the full length. It assumes random characters, so it is an upper bound for human-chosen passwords. It does not change the score.

**Unicode.** Characters that are neither cased letters nor decimal digits (including spaces, symbols, emoji and caseless scripts such as Chinese) count as "special characters".

## 7. Project folder structure

```
password-strength-analyzer/
├── app.py
├── analyzer.py
├── patterns.py
├── report.py
├── requirements.txt
├── README.md
├── .gitignore
├── .streamlit/
│   └── config.toml
└── tests/
    └── test_analyzer.py
```

## 8. Installation (Windows 11 + VS Code)

Prerequisite: Python 3.12 from [python.org](https://www.python.org/downloads/windows/) (tick **Add python.exe to PATH** during installation).

1. **Open the project folder in VS Code:** *File → Open Folder…* and choose `password-strength-analyzer`.
2. **Open a terminal:** *Terminal → New Terminal*.
3. **Create a virtual environment:**
   ```powershell
   python -m venv venv
   ```
4. **Activate it:**
   ```powershell
   venv\Scripts\activate
   ```
   Your prompt should start with `(venv)`.
5. **Install the dependencies:**
   ```powershell
   python -m pip install -r requirements.txt
   ```

## 9. Running the application

```powershell
python -m streamlit run app.py
```

The app opens at <http://127.0.0.1:8501>. It is configured to listen on `127.0.0.1` only, so other computers on your network cannot reach it. Stop it with `Ctrl+C` in the terminal.

On the very first run Streamlit may ask for an email address in the terminal. You can leave it empty and press Enter.

## 10. Running the tests

```powershell
python -m pytest -q
```

### Troubleshooting

| Problem | Likely reason | Fix |
| --- | --- | --- |
| `python` is not recognised | Python is not installed or not on PATH | Reinstall Python and tick *Add python.exe to PATH*, or use `py -3.12 -m venv venv` |
| `venv\Scripts\activate` fails with "running scripts is disabled" (PowerShell) | PowerShell execution policy | Run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`, then activate again. Or use `venv\Scripts\activate.bat` in Command Prompt |
| `No module named streamlit` or `No module named pytest` | Virtual environment is not active, or dependencies are not installed | Activate `venv`, then run `python -m pip install -r requirements.txt` |
| `No module named analyzer` when running tests | Tests started from the wrong folder | Run the command from the `password-strength-analyzer` folder |
| Port 8501 is already in use | Another Streamlit app is running | `python -m streamlit run app.py --server.port 8502` |
| Browser does not open | Browser auto-open blocked | Open <http://127.0.0.1:8501> manually |

## 11. Example screenshots

*No screenshots are included yet.* After running the app, add your own, for example:

```markdown
![Analysis of an example password](docs/screenshot-results.png)
```

Use only example passwords in screenshots, never real ones.

## 12. Security and privacy considerations

- All analysis happens locally in Python. There are no external API calls, no analytics (`gatherUsageStats = false`) and no downloaded password lists. The common-password list is a small hand-written list in `patterns.py`.
- The password travels only between your browser and the Streamlit process on the same computer (`127.0.0.1`).
- It is not stored in a database, written to a file or logged, and the input field is cleared after each analysis.
- Only the analysis result (scores, counts, findings) is kept in the Streamlit session so the results remain visible and the report can be downloaded. It contains no password text. **Clear results** removes it.
- Error messages are generic and never echo the input.
- Input is limited to 256 characters.
- Even so, **use example passwords, not ones you use for real accounts.** Any tool that receives a real password deserves caution.

## 13. How to read the tests

`tests/test_analyzer.py` covers: empty, very short, numbers-only, letters-only and special-character inputs; repeated and sequential patterns; common passwords; long predictable passwords; random-looking synthetic passwords; Unicode; score boundaries and classification; recommendation relevance; and that reports never contain the password. It also checks that scores stay between 0 and 100 for 600 randomly generated inputs.

## 14. Limitations

- The common-password list is small. A real attacker's lists contain millions of entries, so a password that passes this tool may still be common in the real world.
- The tool does not know whether a password has appeared in a data breach.
- Pattern detection is rule-based. It can miss clever patterns (personal information, unusual keyboard layouts, other languages) and can occasionally flag a harmless coincidence.
- The entropy figure is an estimate that assumes random choice.
- It cannot judge how a service stores passwords, whether the account has multi-factor authentication, or whether the password has been phished.
- The interface was written without a live browser test in the development environment, so small visual differences between Streamlit versions are possible.

## 15. Future improvements

- A larger offline word list (with a documented source and licence) and name lists in more languages.
- Date-pattern detection (`DDMMYYYY`) and more keyboard layouts.
- A passphrase generator.
- Optional offline breach check using k-anonymity (`Have I Been Pwned`) as an explicit, opt-in feature.
- Unit tests for the Streamlit interface using Streamlit's `AppTest`.
- Export the report as PDF.

## 16. Disclaimer

This is an educational password assessment tool created for learning and portfolio purposes. Its results are estimates. It cannot guarantee that a password is secure and must not be the only basis for security decisions. Use unique passwords, a password manager and multi-factor authentication for real accounts.

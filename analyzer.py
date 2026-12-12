"""analyzer.py - password analysis engine and scoring algorithm.

The score is built from four positive components (100 points in total) and is
then limited by a few simple caps. Everything is listed in the constants below
so the algorithm is easy to read, explain and test.

    Length points      up to 40   2.5 points per *effective* character (max at 16)
    Variety points     up to 20   5 points for each character type present
    Uniqueness points  up to 20   based on the number of different characters (max at 15)
    Pattern-free bonus      20    only if no predictable pattern was found

"Effective length" is the length minus the characters that belong to
predictable parts (repeats, sequences, keyboard patterns, common words,
years ...). Each predictable chunk is worth just one character, so a long but
predictable password does not get a long-password score.

Caps (the score can never exceed the smallest cap that applies):

    exact match with a very common password ........ 5
    close variant of a common password or word ..... 25
    almost entirely predictable (effective length 3 or less) .. 19
    length 4 or less ............................... 15
    length under 8 ................................. 39
    length under 12 ................................ 79
    digits only .................................... 49
    one character type and under 16 characters ..... 59

The analysis result never stores the password itself.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field

import patterns

# ---------------------------------------------------------------------------
# Scoring constants
# ---------------------------------------------------------------------------

MAX_PASSWORD_LENGTH = 256

LENGTH_MAX_POINTS = 40
LENGTH_FULL_AT = 16          # effective characters needed for full length points
VARIETY_POINTS_PER_TYPE = 5  # lowercase, uppercase, digits, special
UNIQUE_MAX_POINTS = 20
UNIQUE_FULL_AT = 15          # different characters needed for full points
NO_PATTERN_BONUS = 20

# (minimum score, label) - checked from the top.
STRENGTH_LEVELS = (
    (80, "Very Strong"),
    (60, "Strong"),
    (40, "Moderate"),
    (20, "Weak"),
    (0, "Very Weak"),
)
STRENGTH_LABELS = tuple(label for _, label in reversed(STRENGTH_LEVELS))

SPECIAL_POOL_ASCII = 33
SPECIAL_POOL_UNICODE = 100


# ---------------------------------------------------------------------------
# Result types
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class CharacterStats:
    """Counts of character types. Never holds the characters themselves."""

    length: int
    uppercase: int
    lowercase: int
    digits: int
    special: int      # everything that is not a cased letter or a decimal digit (incl. spaces)
    non_ascii: int
    unique: int

    @property
    def has_uppercase(self) -> bool:
        return self.uppercase > 0

    @property
    def has_lowercase(self) -> bool:
        return self.lowercase > 0

    @property
    def has_digits(self) -> bool:
        return self.digits > 0

    @property
    def has_special(self) -> bool:
        return self.special > 0

    @property
    def types_present(self) -> int:
        return sum([self.has_uppercase, self.has_lowercase, self.has_digits, self.has_special])

    @property
    def unique_ratio(self) -> float:
        return self.unique / self.length if self.length else 0.0

    @property
    def missing_types(self) -> list[str]:
        missing = []
        if not self.has_lowercase:
            missing.append("lowercase letters")
        if not self.has_uppercase:
            missing.append("uppercase letters")
        if not self.has_digits:
            missing.append("numbers")
        if not self.has_special:
            missing.append("special characters")
        return missing


@dataclass(frozen=True)
class ScoreComponent:
    name: str
    points: float
    max_points: int
    note: str


@dataclass(frozen=True)
class Finding:
    """A detected weakness. ``severity`` is ``high``, ``medium`` or ``low``."""

    code: str
    severity: str
    title: str
    detail: str


@dataclass(frozen=True)
class Recommendation:
    code: str
    text: str


@dataclass
class AnalysisResult:
    score: int
    label: str
    tone: str  # "danger", "warning" or "success"
    stats: CharacterStats
    effective_length: int
    entropy_bits: float
    effective_entropy_bits: float
    components: list[ScoreComponent] = field(default_factory=list)
    caps_applied: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    recommendations: list[Recommendation] = field(default_factory=list)
    explanation: str = ""
    truncated: bool = False
    is_empty: bool = False


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def classify_score(score: int | float) -> str:
    """Map a 0-100 score to one of the five strength labels."""
    for minimum, label in STRENGTH_LEVELS:
        if score >= minimum:
            return label
    return STRENGTH_LEVELS[-1][1]


def strength_tone(label: str) -> str:
    """Colour group for a label: red (weak), orange (moderate), green (strong)."""
    if label in ("Very Weak", "Weak"):
        return "danger"
    if label == "Moderate":
        return "warning"
    return "success"


def character_stats(password: str) -> CharacterStats:
    """Count the character types in a password."""
    upper = lower = digits = special = non_ascii = 0
    for ch in password:
        if ch.isupper():
            upper += 1
        elif ch.islower():
            lower += 1
        elif ch.isdecimal():
            digits += 1
        else:
            special += 1
        if ord(ch) > 127:
            non_ascii += 1
    return CharacterStats(
        length=len(password),
        uppercase=upper,
        lowercase=lower,
        digits=digits,
        special=special,
        non_ascii=non_ascii,
        unique=len(set(password)),
    )


def estimate_entropy_bits(length: int, stats: CharacterStats) -> float:
    """Theoretical entropy if ``length`` characters were chosen at random.

    This is an *upper bound*: it assumes a random choice from the character
    types used. Human-chosen passwords are usually far more predictable.
    """
    pool = 0
    if stats.has_lowercase:
        pool += 26
    if stats.has_uppercase:
        pool += 26
    if stats.has_digits:
        pool += 10
    if stats.has_special:
        pool += SPECIAL_POOL_ASCII
    if stats.non_ascii:
        pool += SPECIAL_POOL_UNICODE
    if pool < 2 or length <= 0:
        return 0.0
    return round(length * math.log2(pool), 1)


def _predictable_char_count(spans: list[patterns.Span]) -> int:
    """Characters inside predictable regions, counting one character per region as 'new'."""
    merged = patterns._merge_intervals([(s.start, s.end) for s in spans])
    return sum(end - start - 1 for start, end in merged)


# ---------------------------------------------------------------------------
# Findings and recommendations
# ---------------------------------------------------------------------------

_COMMON_DETAILS = {
    "exact": "This password appears in lists of the most commonly used passwords, so it would be one of the first guesses.",
    "substitution": "It matches a very common password once look-alike characters (such as @ for a or 0 for o) are replaced.",
    "affix": "It is built from a common password or word with a few digits or symbols added at the start or end.",
    "word": "It is a common word, which is easy to find with a dictionary.",
    "repeat": "It repeats a common password or word.",
}


def _build_findings(stats: CharacterStats, pr: patterns.PatternResult) -> list[Finding]:
    findings: list[Finding] = []
    n = stats.length

    if pr.common_match == "exact":
        findings.append(Finding("common_exact", "high", "Very common password", _COMMON_DETAILS["exact"]))
    elif pr.common_match == "variant":
        findings.append(Finding("common_variant", "high", "Close to a common password", _COMMON_DETAILS[pr.common_reason]))

    if n < 12:
        severity = "high" if n < 8 else "medium"
        findings.append(Finding(
            "short", severity, "Short password",
            f"This password has {n} characters. Shorter passwords have far fewer possible combinations to try.",
        ))

    if stats.types_present < 3 and n < 16:
        missing = ", ".join(stats.missing_types)
        findings.append(Finding(
            "low_variety", "medium", "Limited character variety",
            f"Only {stats.types_present} of 4 character types are used. Not used: {missing}.",
        ))

    if n >= 6 and stats.unique_ratio < 0.5 and stats.unique < 12:
        findings.append(Finding(
            "low_uniqueness", "medium", "Few different characters",
            f"Only {stats.unique} different characters are used in {n}.",
        ))

    if pr.repeated_runs:
        longest = max(s.length for s in pr.repeated_runs)
        findings.append(Finding(
            "repeated", "high" if longest >= 5 else "medium", "Repeated characters",
            f"Found {len(pr.repeated_runs)} run(s) of the same character repeated; the longest is {longest} in a row.",
        ))

    if pr.sequences:
        longest = max(s.length for s in pr.sequences)
        findings.append(Finding(
            "sequence", "high" if longest >= 5 else "medium", "Sequential characters",
            f"Found {len(pr.sequences)} sequence(s) of consecutive numbers or letters, ascending or descending; the longest is {longest} characters.",
        ))

    if pr.keyboard:
        findings.append(Finding(
            "keyboard", "high", "Keyboard pattern",
            "Found keys that sit next to each other on the keyboard. These patterns are included in common guessing lists.",
        ))

    if pr.repeated_blocks:
        findings.append(Finding(
            "block", "medium", "Repeated group of characters",
            "A group of characters is repeated back to back, which adds length but very little protection.",
        ))

    if pr.years:
        findings.append(Finding(
            "year", "medium", "Year or date-like number",
            "Years such as birth years are among the first numbers an attacker tries.",
        ))

    if pr.words and not pr.common_match:
        findings.append(Finding(
            "word", "medium", "Common word or name",
            f"Found {len(pr.words)} common word(s) or name(s) that appear in typical guessing lists.",
        ))

    if pr.substitutions_used and not pr.common_match:
        findings.append(Finding(
            "substitution", "medium", "Look-alike substitutions",
            "Characters like @, 0, 3 or $ replace letters. Attackers try these swaps automatically.",
        ))

    if pr.predictable_structure and not pr.common_match and not pr.words:
        findings.append(Finding(
            "structure", "low", "Predictable structure",
            "A word followed by numbers and a symbol is a very common habit that guessing tools try early.",
        ))

    return findings


def _build_recommendations(
    stats: CharacterStats, findings: list[Finding], score: int
) -> list[Recommendation]:
    codes = {f.code for f in findings}
    recs: list[Recommendation] = []

    def add(code: str, text: str) -> None:
        recs.append(Recommendation(code, text))

    if stats.length < 12:
        add("short", "Increase the length to at least 12 characters. A passphrase of four or more unrelated words is long and still easy to remember.")
    if "low_variety" in codes:
        add("low_variety", "Add more character types. Not used yet: " + ", ".join(stats.missing_types) + ".")
    if "low_uniqueness" in codes:
        add("low_uniqueness", "Use more different characters instead of reusing the same few.")
    if codes & {"common_exact", "common_variant"}:
        add("common", "Choose a different password. This one matches or closely resembles passwords that attackers try first.")
    if "repeated" in codes:
        add("repeated", "Avoid repeating the same character several times in a row.")
    if "sequence" in codes:
        add("sequence", "Avoid sequences of consecutive numbers or letters, such as 1234 or abcd, in either direction.")
    if "keyboard" in codes:
        add("keyboard", "Avoid keyboard patterns such as qwerty or asdf.")
    if "block" in codes:
        add("block", "Avoid repeating the same group of characters. Repeating adds length but not unpredictability.")
    if "year" in codes:
        add("year", "Avoid years and dates, especially birth years.")
    if "word" in codes:
        add("word", "Avoid common words and names, even with numbers added. Combine unrelated words or use random characters.")
    if "substitution" in codes:
        add("substitution", "Swapping letters for look-alike symbols (such as a to @) adds little protection. Use unrelated words or random characters instead.")
    if "structure" in codes:
        add("structure", "Avoid the pattern of a word followed by numbers and a symbol. A longer passphrase of unrelated words is stronger.")

    if not findings and score >= 80:
        add("keep", "No specific weaknesses were found. Keep this password in a password manager rather than memorising it for several sites.")
    add("unique", "Use a unique password for every account, and turn on multi-factor authentication wherever it is offered.")
    return recs


_EXPLANATIONS = {
    "Very Weak": "This password is very easy to guess. It would be among the first guesses an automated tool tries.",
    "Weak": "This password could be guessed quickly with common word lists and simple rules.",
    "Moderate": "This password offers some protection, but it has weaknesses that make guessing easier than necessary.",
    "Strong": "This password resists most common guessing methods. Making it longer or less predictable would improve it further.",
    "Very Strong": "This password is long, varied and free of the common patterns this tool checks. No tool can guarantee a password is safe, so keep it unique and use multi-factor authentication.",
}


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------

def analyze_password(password: str) -> AnalysisResult:
    """Analyze a password and return a result that does not contain the password."""
    if not isinstance(password, str):
        raise TypeError("The password must be provided as text.")

    truncated = len(password) > MAX_PASSWORD_LENGTH
    if truncated:
        password = password[:MAX_PASSWORD_LENGTH]

    stats = character_stats(password)

    if stats.length == 0:
        return AnalysisResult(
            score=0,
            label="Very Weak",
            tone="danger",
            stats=stats,
            effective_length=0,
            entropy_bits=0.0,
            effective_entropy_bits=0.0,
            findings=[Finding("empty", "high", "No password entered", "There is nothing to analyze yet.")],
            recommendations=[Recommendation("enter", "Enter a password to see its analysis.")],
            explanation="No password was entered.",
            is_empty=True,
        )

    pr = patterns.detect_patterns(password)
    predictable = _predictable_char_count(pr.spans)
    effective_length = max(1, stats.length - predictable)

    # --- Positive components -------------------------------------------------
    length_points = min(effective_length, LENGTH_FULL_AT) * (LENGTH_MAX_POINTS / LENGTH_FULL_AT)
    variety_points = stats.types_present * VARIETY_POINTS_PER_TYPE
    unique_points = min(stats.unique, UNIQUE_FULL_AT) / UNIQUE_FULL_AT * UNIQUE_MAX_POINTS
    bonus_points = 0 if pr.has_any else NO_PATTERN_BONUS

    components = [
        ScoreComponent(
            "Length", length_points, LENGTH_MAX_POINTS,
            f"{stats.length} characters, {effective_length} counted after removing predictable parts",
        ),
        ScoreComponent(
            "Character variety", variety_points, 4 * VARIETY_POINTS_PER_TYPE,
            f"{stats.types_present} of 4 character types used",
        ),
        ScoreComponent(
            "Unique characters", unique_points, UNIQUE_MAX_POINTS,
            f"{stats.unique} different characters",
        ),
        ScoreComponent(
            "Pattern-free bonus", bonus_points, NO_PATTERN_BONUS,
            "No predictable pattern found" if bonus_points else "Not awarded because a predictable pattern was found",
        ),
    ]
    raw = sum(c.points for c in components)

    # --- Caps ----------------------------------------------------------------
    caps: list[tuple[int, str]] = []
    if pr.common_match == "exact":
        caps.append((5, "Matches a very common password (maximum 5)"))
    elif pr.common_match == "variant":
        caps.append((25, "Close to a common password or word (maximum 25)"))
    if effective_length <= 3:
        caps.append((19, "Almost entirely predictable parts (maximum 19)"))
    if stats.length <= 4:
        caps.append((15, "Four characters or fewer (maximum 15)"))
    if stats.length < 8:
        caps.append((39, "Fewer than 8 characters (maximum 39)"))
    if stats.length < 12:
        caps.append((79, "Fewer than 12 characters, so not 'Very Strong' (maximum 79)"))
    if stats.digits == stats.length:
        caps.append((49, "Digits only (maximum 49)"))
    elif stats.types_present == 1 and stats.length < 16:
        caps.append((59, "Only one character type and under 16 characters (maximum 59)"))

    limit = min((c for c, _ in caps), default=100)
    score = int(round(max(0.0, min(raw, limit, 100.0))))
    caps_applied = [text for cap, text in caps if raw > cap]

    label = classify_score(score)
    findings = _build_findings(stats, pr)
    if truncated:
        findings.append(Finding(
            "truncated", "low", "Very long input",
            f"Only the first {MAX_PASSWORD_LENGTH} characters were analyzed.",
        ))

    return AnalysisResult(
        score=score,
        label=label,
        tone=strength_tone(label),
        stats=stats,
        effective_length=effective_length,
        entropy_bits=estimate_entropy_bits(stats.length, stats),
        effective_entropy_bits=estimate_entropy_bits(effective_length, stats),
        components=components,
        caps_applied=caps_applied,
        findings=findings,
        recommendations=_build_recommendations(stats, findings, score),
        explanation=_EXPLANATIONS[label],
        truncated=truncated,
    )

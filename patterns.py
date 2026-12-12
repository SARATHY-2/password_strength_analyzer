"""patterns.py - detection of common password weaknesses.

Every detector in this module takes a password string and returns *positions*
and *categories* of weaknesses (``Span`` objects). Detectors never return the
characters they matched, so nothing built on top of them can accidentally leak
parts of the password into the interface or into a report.

All dictionaries are small, hand-written lists kept in this file. Nothing is
downloaded and nothing leaves the computer.

To improve detection later, add entries to the lists below or add a new
``find_*`` function and call it from ``detect_patterns``.
"""

from __future__ import annotations

import re
import string
from dataclasses import dataclass, field

# ---------------------------------------------------------------------------
# Local dictionaries (lowercase only)
# ---------------------------------------------------------------------------

COMMON_PASSWORDS = frozenset(
    {
        "123456", "1234567", "12345678", "123456789", "1234567890", "12345",
        "1234", "111111", "11111111", "000000", "00000000", "123123", "121212",
        "654321", "666666", "123321", "987654321", "87654321", "12341234",
        "123654", "1111", "112233", "123abc", "abc123", "abc1234", "abc12345",
        "abcd1234", "1234abcd", "a1b2c3", "qwerty", "qwerty1", "qwerty12",
        "qwerty123", "qwertyui", "qwertyuiop", "qwer1234", "qwe123", "123qwe",
        "asdfgh", "asdfghjkl", "asdf1234", "zxcvbn", "zxcvbnm", "azerty",
        "1q2w3e", "1q2w3e4r", "1q2w3e4r5t", "1qaz2wsx", "qazwsx", "zaq12wsx",
        "password", "password1", "password12", "password123", "password1234",
        "password!", "passw0rd", "p@ssw0rd", "p@ssword", "pass1234", "pass123",
        "iloveyou", "iloveyou1", "iloveu", "loveyou", "letmein", "letmein1",
        "welcome", "welcome1", "welcome123", "admin", "admin1", "admin123",
        "admin1234", "administrator", "root", "toor", "guest", "test",
        "test123", "login", "changeme", "default", "secret", "hello",
        "hello123", "freedom", "whatever", "trustno1", "monkey", "monkey123",
        "dragon", "dragon123", "master", "master123", "shadow", "shadow1",
        "sunshine", "sunshine1", "princess", "princess1", "football",
        "football1", "baseball", "soccer", "hockey", "batman", "batman123",
        "superman", "superman1", "michael", "jessica", "ashley", "charlie",
        "jordan", "hunter", "buster", "tigger", "killer", "ninja", "mustang",
        "computer", "internet", "starwars", "pokemon", "cheese", "cookie",
        "flower", "summer", "winter", "spring", "autumn", "love", "lovely",
        "money", "andrew", "joshua", "daniel", "thomas", "robert", "george",
        "taylor", "matthew", "samsung", "google", "facebook", "jennifer",
        "pepper", "ginger", "biteme", "access", "mother", "father", "family",
    }
)

COMMON_WORDS = frozenset(
    {
        "admin", "welcome", "login", "dragon", "monkey", "master", "shadow",
        "sunshine", "princess", "football", "baseball", "soccer", "hockey",
        "batman", "superman", "michael", "jessica", "ashley", "charlie",
        "jordan", "hunter", "buster", "killer", "tigger", "summer", "winter",
        "spring", "autumn", "love", "freedom", "whatever", "secret", "hello",
        "mustang", "ninja", "flower", "cookie", "computer", "internet",
        "starwars", "pokemon", "cheese", "banana", "orange", "purple",
        "yankees", "google", "access", "guest", "default", "changeme",
        "letmein", "iloveyou", "password", "passcode", "qwerty", "monday",
        "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday",
        "january", "february", "march", "april", "june", "july", "august",
        "september", "october", "november", "december", "family", "friend",
        "school", "house", "happy", "lucky", "angel", "tiger", "eagle",
        "stella", "bailey", "maggie", "ranger", "thunder", "silver", "golden",
        "diamond", "rainbow", "chocolate", "butterfly", "starlight", "cricket",
        "chennai", "mumbai", "delhi", "india", "test", "user", "root",
    }
)

# Words used for "contains a common word" detection (letters only, 4+ chars).
WORD_LIST = frozenset(
    w
    for w in (COMMON_WORDS | COMMON_PASSWORDS)
    if w.isascii() and w.isalpha() and len(w) >= 4
)

# Rows and paths on a QWERTY (and AZERTY/QWERTZ) keyboard, plus reversed copies.
_KEYBOARD_BASE = (
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    "azertyuiop",
    "qwertzuiop",
    "qazwsxedcrfvtgbyhnujmikolp",
    "1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik9ol",
    "1q2w3e4r5t6y7u8i9o0p",
    "qweasdzxc",
    "!@#$%^&*()_+",
)
KEYBOARD_PATTERNS = tuple(_KEYBOARD_BASE) + tuple(p[::-1] for p in _KEYBOARD_BASE)

# Characters that people commonly use as look-alike substitutions.
_LEET_BASE = {
    "@": "a", "4": "a", "3": "e", "0": "o", "$": "s", "5": "s", "7": "t", "+": "t",
}

# Minimum sizes before something counts as a pattern.
MIN_RUN = 3        # aaa
MIN_SEQUENCE = 3   # abc / 123 / cba
MIN_KEYBOARD = 4   # qwer
MAX_AFFIX = 6      # digits/symbols allowed around a common word

_ASCII_DIGITS = set(string.digits)
_ASCII_LETTERS = set(string.ascii_lowercase)


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Span:
    """A region [start, end) of the password that is predictable.

    ``kind`` and ``detail`` are generic descriptions (for example
    ``"sequence"`` / ``"ascending numbers"``); they never contain the
    password's characters.
    """

    start: int
    end: int
    kind: str
    detail: str = ""

    @property
    def length(self) -> int:
        return self.end - self.start


@dataclass
class PatternResult:
    """Everything the pattern detectors found in one password."""

    length: int = 0
    common_match: str | None = None  # None, "exact" or "variant"
    common_reason: str = ""          # "exact", "substitution", "affix", "word", "repeat"
    repeated_runs: list[Span] = field(default_factory=list)
    sequences: list[Span] = field(default_factory=list)
    keyboard: list[Span] = field(default_factory=list)
    repeated_blocks: list[Span] = field(default_factory=list)
    years: list[Span] = field(default_factory=list)
    words: list[Span] = field(default_factory=list)
    substitutions_used: bool = False
    predictable_structure: bool = False

    @property
    def spans(self) -> list[Span]:
        """All predictable regions, including the whole password if it is common."""
        found = (
            self.repeated_runs + self.sequences + self.keyboard
            + self.repeated_blocks + self.years + self.words
        )
        if self.common_match and self.length:
            found = found + [Span(0, self.length, "common", "common password")]
        return found

    @property
    def has_any(self) -> bool:
        return bool(
            self.common_match or self.spans or self.substitutions_used
            or self.predictable_structure
        )


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def safe_lower(text: str) -> str:
    """Lowercase a string while keeping its length (and positions) unchanged.

    Some Unicode characters lowercase to *two* characters, which would shift
    the positions of detected patterns. Those characters are left as they are.
    """
    return "".join(ch.lower() if len(ch.lower()) == 1 else ch for ch in text)


def leet_variants(low: str) -> list[str]:
    """Return look-alike-normalised versions of a lowercase string.

    ``1`` and ``!`` can stand for either ``i`` or ``l``, so two variants are
    produced. Variants keep the same length as the input.
    """
    variants: list[str] = []
    for target in ("i", "l"):
        table = str.maketrans({**_LEET_BASE, "1": target, "!": target, "|": "l"})
        variant = low.translate(table)
        if variant != low and variant not in variants:
            variants.append(variant)
    return variants


_AFFIX_RE = re.compile(r"^[^a-z]+|[^a-z]+$")


def _strip_affixes(text: str) -> str:
    """Remove leading and trailing characters that are not a-z."""
    return _AFFIX_RE.sub("", text)


def _merge_intervals(intervals: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """Merge overlapping intervals (touching intervals stay separate)."""
    merged: list[tuple[int, int]] = []
    for start, end in sorted(intervals):
        if merged and start < merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


def _is_common_base(text: str) -> bool:
    return text in COMMON_PASSWORDS or text in WORD_LIST


# ---------------------------------------------------------------------------
# Individual detectors
# ---------------------------------------------------------------------------

def find_repeated_runs(password: str) -> list[Span]:
    """Find runs of the same character three or more times in a row (aaa, 1111)."""
    low = safe_lower(password)
    pattern = re.compile(r"(.)\1{%d,}" % (MIN_RUN - 1), re.DOTALL)
    return [
        Span(m.start(), m.end(), "repeat", f"{m.end() - m.start()} identical characters in a row")
        for m in pattern.finditer(low)
    ]


def _char_kind(ch: str) -> str | None:
    if ch in _ASCII_DIGITS:
        return "numbers"
    if ch in _ASCII_LETTERS:
        return "letters"
    return None


def find_sequences(password: str) -> list[Span]:
    """Find ascending or descending runs such as 1234, 9876, abcd or dcba."""
    low = safe_lower(password)
    n = len(low)
    spans: list[Span] = []
    i = 0
    while i < n - 1:
        kind = _char_kind(low[i])
        step = ord(low[i + 1]) - ord(low[i])
        if kind and step in (1, -1) and _char_kind(low[i + 1]) == kind:
            j = i + 1
            while (
                j + 1 < n
                and _char_kind(low[j + 1]) == kind
                and ord(low[j + 1]) - ord(low[j]) == step
            ):
                j += 1
            if j - i + 1 >= MIN_SEQUENCE:
                direction = "ascending" if step == 1 else "descending"
                spans.append(Span(i, j + 1, "sequence", f"{direction} {kind}"))
            i = j
        else:
            i += 1
    return spans


def find_keyboard_patterns(password: str) -> list[Span]:
    """Find keys typed next to each other on the keyboard (qwer, asdf, zxcv ...)."""
    low = safe_lower(password)
    hits: list[tuple[int, int]] = []
    for row in KEYBOARD_PATTERNS:
        for s in range(len(row) - MIN_KEYBOARD + 1):
            chunk = row[s : s + MIN_KEYBOARD]
            pos = low.find(chunk)
            while pos != -1:
                hits.append((pos, pos + MIN_KEYBOARD))
                pos = low.find(chunk, pos + 1)
    return [Span(a, b, "keyboard", "keyboard pattern") for a, b in _merge_intervals(hits)]


_BLOCK_RE = re.compile(r"(.{2,}?)\1+", re.DOTALL)


def find_repeated_blocks(password: str) -> list[Span]:
    """Find a group of characters repeated back-to-back (abab, Xk9#Xk9#).

    The returned span covers only the *repeats*; the first copy still counts as
    new information.
    """
    low = safe_lower(password)
    spans: list[Span] = []
    for m in _BLOCK_RE.finditer(low):
        block = m.group(1)
        if len(set(block)) < 2:
            continue  # a single repeated character is handled by find_repeated_runs
        spans.append(
            Span(m.start() + len(block), m.end(), "block", "repeated group of characters")
        )
    return spans


_YEAR_RE = re.compile(r"(?<!\d)(?:19\d{2}|20\d{2})(?!\d)")


def find_years(password: str) -> list[Span]:
    """Find stand-alone four-digit years from 1900 to 2099."""
    return [
        Span(m.start(), m.end(), "year", "year-like number")
        for m in _YEAR_RE.finditer(password)
    ]


def _word_hits(text: str) -> set[tuple[int, int]]:
    hits: set[tuple[int, int]] = set()
    for word in WORD_LIST:
        pos = text.find(word)
        while pos != -1:
            hits.add((pos, pos + len(word)))
            pos = text.find(word, pos + 1)
    return hits


def find_common_words(
    password: str, exclude: list[Span] | None = None
) -> tuple[list[Span], bool]:
    """Find common words/names, also when disguised with look-alike characters.

    Returns ``(spans, substitutions_used)``. ``substitutions_used`` is True when
    at least one word was only recognisable after undoing look-alike swaps.
    Words lying completely inside an ``exclude`` span (for example a keyboard
    pattern) are ignored to avoid reporting the same thing twice.
    """
    low = safe_lower(password)
    plain_hits = _word_hits(low)
    leet_hits: set[tuple[int, int]] = set()
    for variant in leet_variants(low):
        leet_hits |= _word_hits(variant)

    excluded = [(s.start, s.end) for s in (exclude or [])]
    kept: list[tuple[int, int]] = []
    for start, end in sorted(plain_hits | leet_hits, key=lambda h: (h[0] - h[1], h[0])):
        if any(es <= start and end <= ee for es, ee in excluded):
            continue
        if any(ks <= start and end <= ke for ks, ke in kept):
            continue
        kept.append((start, end))

    kept.sort()
    substitutions = any(hit not in plain_hits for hit in kept)
    spans = [Span(a, b, "word", "common word or name") for a, b in kept]
    return spans, substitutions


def _common_candidates(low: str):
    """Yield ``(core, extra_chars, used_substitution)`` forms to compare with the lists."""
    yield low, 0, False
    for variant in leet_variants(low):
        yield variant, 0, True
    stripped = _strip_affixes(low)
    if stripped and stripped != low:
        extra = len(low) - len(stripped)
        yield stripped, extra, False
        for variant in leet_variants(stripped):
            yield variant, extra, True
    for variant in leet_variants(low):
        core = _strip_affixes(variant)
        if core and core != variant:
            yield core, len(variant) - len(core), True


def check_common_password(password: str) -> tuple[str | None, str]:
    """Check the password against the local common-password list.

    Returns ``(match, reason)`` where ``match`` is ``None``, ``"exact"`` or
    ``"variant"``. Variants are common passwords/words with look-alike
    substitutions, a few digits or symbols added, or simple repetition.
    """
    low = safe_lower(password)
    if not low:
        return None, ""

    if low in COMMON_PASSWORDS:
        return "exact", "exact"

    for variant in leet_variants(low):
        if variant in COMMON_PASSWORDS:
            return "variant", "substitution"

    for core, extra, _leet in _common_candidates(low):
        if extra <= MAX_AFFIX and core and _is_common_base(core):
            reason = "affix" if extra else ("word" if core not in COMMON_PASSWORDS else "substitution")
            return "variant", reason

    repeat = re.fullmatch(r"(.+?)\1+", low, re.DOTALL)
    if repeat:
        root = repeat.group(1)
        for core, extra, _leet in _common_candidates(root):
            if extra <= MAX_AFFIX and core and _is_common_base(core):
                return "variant", "repeat"

    return None, ""


_STRUCTURE_RE = re.compile(r"[^\W\d_]{3,}\d{1,6}[^\w\s]{0,3}")


def has_predictable_structure(password: str) -> bool:
    """True for the very common 'Word + digits (+ symbol)' shape, e.g. Hello123!"""
    return _STRUCTURE_RE.fullmatch(password) is not None


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------

def detect_patterns(password: str) -> PatternResult:
    """Run every detector and collect the results."""
    result = PatternResult(length=len(password))
    if not password:
        return result

    result.common_match, result.common_reason = check_common_password(password)
    result.repeated_runs = find_repeated_runs(password)
    result.sequences = find_sequences(password)
    result.keyboard = find_keyboard_patterns(password)
    result.repeated_blocks = find_repeated_blocks(password)
    result.years = find_years(password)
    result.words, result.substitutions_used = find_common_words(
        password, exclude=result.keyboard
    )
    result.predictable_structure = has_predictable_structure(password)
    return result

"""Automated tests for the analysis engine.

Run from the project folder with:  python -m pytest -q

Only synthetic example passwords are used here. They are not real credentials.
"""

import os
import random
import string
import sys
from dataclasses import fields
from datetime import datetime

# Make the project root importable no matter how pytest is started.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import patterns  # noqa: E402
from analyzer import (  # noqa: E402
    MAX_PASSWORD_LENGTH,
    STRENGTH_LABELS,
    AnalysisResult,
    analyze_password,
    character_stats,
    classify_score,
)
from report import generate_report, report_filename  # noqa: E402

RANDOM_LOOKING = [
    "T7#kq9Lm!2xZpW4v",
    "vR8$nB3&yH6@cJ1^",
    "Gx4!mQ9z#Lp2Wd7%Kt",
]


def codes(result):
    return {f.code for f in result.findings}


def rec_codes(result):
    return {r.code for r in result.recommendations}


# --- 1. Empty input ---------------------------------------------------------

def test_empty_input_is_handled():
    r = analyze_password("")
    assert r.score == 0
    assert r.label == "Very Weak"
    assert r.is_empty
    assert r.recommendations


def test_non_text_input_is_rejected_without_echoing_it():
    for bad in (None, 123, b"bytes"):
        try:
            analyze_password(bad)
        except TypeError as exc:
            assert "bytes" not in str(exc) and "123" not in str(exc)
        else:
            raise AssertionError("expected TypeError")


# --- 2. Very short input ----------------------------------------------------

def test_very_short_passwords_are_very_weak():
    for pw in ("a", "a1!", "Ab1!"):
        r = analyze_password(pw)
        assert r.score <= 15, pw
        assert r.label == "Very Weak"
        assert "short" in codes(r)
        assert "short" in rec_codes(r)


def test_seven_characters_never_better_than_weak():
    assert analyze_password("Xk9#mQ2").score <= 39


# --- 3. Numbers only --------------------------------------------------------

def test_numbers_only():
    r = analyze_password("839201746283")
    assert r.score <= 49
    assert r.stats.digits == 12 and not r.stats.has_lowercase
    assert "low_variety" in codes(r)
    assert analyze_password("123456").label == "Very Weak"


# --- 4. Letters only --------------------------------------------------------

def test_letters_only_is_limited():
    r = analyze_password("qkzmwpxjvbtn")
    assert r.score <= 59
    assert r.stats.types_present == 1
    assert "low_variety" in codes(r)


def test_long_letters_only_is_not_told_to_add_variety():
    r = analyze_password("qkzmwpxjvbtnrhdlcfgs")
    assert "low_variety" not in rec_codes(r)
    assert "short" not in rec_codes(r)


# --- 5. Special characters --------------------------------------------------

def test_special_characters_only_keyboard_row():
    r = analyze_password("!@#$%^&*()")
    assert r.score < 40
    assert r.stats.special == 10
    assert "keyboard" in codes(r)


def test_special_characters_count_as_a_character_type():
    r = analyze_password("Ab1!")
    assert r.stats.types_present == 4


# --- 6. Repeated characters -------------------------------------------------

def test_repeated_characters_detected_and_penalized():
    spans = patterns.find_repeated_runs("xaaay")
    assert len(spans) == 1 and spans[0].length == 3
    assert patterns.find_repeated_runs("abab") == []
    r = analyze_password("aaaaaaaaaaaaaaaaaaaaaaaa")
    assert "repeated" in codes(r)
    assert r.label == "Very Weak"
    assert "repeated" in rec_codes(r)


def test_repeated_blocks_detected():
    assert patterns.find_repeated_blocks("Xk9#Xk9#Xk9#")
    assert not patterns.find_repeated_blocks("Xk9#mQ2!")


# --- 7. Sequential patterns -------------------------------------------------

def test_sequences_detected_in_both_directions():
    asc = patterns.find_sequences("abcd")
    desc = patterns.find_sequences("9876")
    assert len(asc) == 1 and asc[0].length == 4 and "ascending" in asc[0].detail
    assert len(desc) == 1 and desc[0].length == 4 and "descending" in desc[0].detail


def test_non_sequences_not_flagged():
    for pw in ("ab", "ace135", "a1b2c3", "135797"):
        assert patterns.find_sequences(pw) == [], pw


def test_sequence_recommendation_is_relevant():
    r = analyze_password("abcdefgh")
    assert "sequence" in codes(r)
    assert "sequence" in rec_codes(r)


# --- 8. Common passwords and patterns --------------------------------------

def test_common_passwords_score_very_low():
    for pw in ("password", "qwerty123", "iloveyou", "123456", "P@ssw0rd"):
        r = analyze_password(pw)
        assert r.score <= 25, pw
        assert r.label in ("Very Weak", "Weak")
        assert codes(r) & {"common_exact", "common_variant"}


def test_common_variants_detected():
    assert patterns.check_common_password("Password1!")[0] == "variant"
    assert patterns.check_common_password("P@ssw0rd!")[0] == "variant"
    assert patterns.check_common_password("Summer2024!")[0] == "variant"
    assert patterns.check_common_password("password")[0] == "exact"
    assert patterns.check_common_password("T7#kq9Lm!2xZpW4v")[0] is None


def test_keyboard_patterns():
    for pw in ("qwerty", "asdfgh", "zxcvbn", "poiuyt"):
        assert patterns.find_keyboard_patterns(pw), pw
    assert not patterns.find_keyboard_patterns("xkcd")


def test_predictable_substitutions_detected():
    spans, used = patterns.find_common_words("Dr4gon!")
    assert spans and used
    spans, used = patterns.find_common_words("dragon")
    assert spans and not used


def test_years_and_structure():
    assert patterns.find_years("born1987x")
    assert not patterns.find_years("a120195b")
    assert patterns.has_predictable_structure("Hello123!")
    assert not patterns.has_predictable_structure("T7#kq9Lm!2xZpW4v")


# --- 9. Long predictable passwords -----------------------------------------

def test_long_but_predictable_passwords_are_not_strong():
    samples = [
        "passwordpasswordpassword",
        "abcdefghijklmnopqrstuvwxyz",
        "12345678901234567890",
        "qwertyuiopasdfghjkl",
        "Summer2024Summer2024",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    ]
    for pw in samples:
        r = analyze_password(pw)
        assert r.score < 40, (len(pw), r.score)
        assert r.label in ("Very Weak", "Weak")


def test_effective_length_ignores_predictable_parts():
    r = analyze_password("abcdefghijklmnopqrstuvwxyz")
    assert r.stats.length == 26
    assert r.effective_length <= 3


# --- 10. Random-looking synthetic passwords --------------------------------

def test_random_looking_passwords_score_high_with_no_weaknesses():
    for pw in RANDOM_LOOKING:
        r = analyze_password(pw)
        assert r.score >= 80, pw
        assert r.label == "Very Strong"
        assert r.tone == "success"
        assert not r.findings


def test_no_irrelevant_recommendations_for_strong_password():
    r = analyze_password(RANDOM_LOOKING[0])
    assert rec_codes(r) <= {"keep", "unique"}
    assert "unique" in rec_codes(r)


def test_passphrase_is_scored_well():
    r = analyze_password("correct horse battery staple")
    assert r.score >= 60
    assert "low_uniqueness" not in codes(r)


# --- 11. Unicode ------------------------------------------------------------

def test_unicode_inputs_do_not_crash():
    samples = [
        "пароль123",
        "密码密码密码密码",
        "Ünïcödé-Pässwörd-9",
        "\U0001F525\U0001F525\U0001F525\U0001F510\U0001F511\U0001F525",
        "İİİİİİİİ",  # lowercases to two characters; must not shift positions
        "ﬁﬁﬁﬁ-Straße-ΣΑΣ",
    ]
    for pw in samples:
        r = analyze_password(pw)
        assert 0 <= r.score <= 100
        assert r.stats.length == len(pw)
        for span in patterns.detect_patterns(pw).spans:
            assert 0 <= span.start < span.end <= len(pw)


def test_non_ascii_letters_are_counted_by_case():
    s = character_stats("Éé")
    assert s.uppercase == 1 and s.lowercase == 1 and s.non_ascii == 2


# --- 12. Score boundaries and invariants -----------------------------------

def test_classification_boundaries():
    expected = {
        0: "Very Weak", 19: "Very Weak",
        20: "Weak", 39: "Weak",
        40: "Moderate", 59: "Moderate",
        60: "Strong", 79: "Strong",
        80: "Very Strong", 100: "Very Strong",
    }
    for score, label in expected.items():
        assert classify_score(score) == label, score


def test_scores_stay_in_range_and_match_labels_for_random_input():
    rng = random.Random(1234)
    alphabets = [
        string.ascii_lowercase,
        string.digits,
        string.ascii_letters + string.digits,
        string.printable.strip(),
        "abc123!@",
        "aä€é😀 ",
    ]
    for _ in range(600):
        alphabet = rng.choice(alphabets)
        length = rng.randint(0, 60)
        pw = "".join(rng.choice(alphabet) for _ in range(length))
        r = analyze_password(pw)
        assert 0 <= r.score <= 100, pw
        assert r.label in STRENGTH_LABELS
        assert r.label == classify_score(r.score)
        assert r.effective_length <= max(r.stats.length, 1)


def test_very_long_input_is_truncated_and_does_not_crash():
    r = analyze_password("aB3$" * 5000)
    assert r.truncated
    assert r.stats.length == MAX_PASSWORD_LENGTH
    assert 0 <= r.score <= 100


def test_longer_random_password_never_scores_lower_than_much_shorter_one():
    short = analyze_password("T7#kq9L")
    long = analyze_password("T7#kq9Lm!2xZpW4v")
    assert long.score > short.score


# --- Reports and privacy ----------------------------------------------------

REPORT_SAMPLES = [
    "Zq7!Xv-unique-Marker",
    "Summer2024!",
    "qwertyuiop123",
    "пароль-Секрет-77",
    "Ünïcödé-Pässwörd-9",
    "T7#kq9Lm!2xZpW4v",
]


def test_report_never_contains_the_password():
    when = datetime(2026, 1, 2, 3, 4)
    for pw in REPORT_SAMPLES:
        r = analyze_password(pw)
        text = generate_report(r, generated_at=when)
        assert pw not in text
        assert pw not in repr(r)
        for f in r.findings:
            assert pw not in f.title and pw not in f.detail
        for rec in r.recommendations:
            assert pw not in rec.text


def test_result_object_has_no_password_field():
    names = {f.name.lower() for f in fields(AnalysisResult)}
    assert not names & {"password", "raw", "value", "text"}


def test_report_contains_required_sections():
    text = generate_report(analyze_password("Summer2024!"), generated_at=datetime(2026, 1, 2, 3, 4))
    for heading in (
        "OVERALL RESULT", "CHARACTER COMPOSITION", "SCORE BREAKDOWN",
        "DETECTED WEAKNESSES", "RECOMMENDATIONS", "IMPORTANT NOTE",
    ):
        assert heading in text
    assert "Score:" in text and "/ 100" in text
    assert "2026-01-02 03:04" in text


def test_report_for_empty_and_clean_results():
    assert "OVERALL RESULT" in generate_report(analyze_password(""))
    clean = generate_report(analyze_password(RANDOM_LOOKING[0]))
    assert "None of the checked weaknesses were detected." in clean


def test_report_filename_format():
    name = report_filename(datetime(2026, 12, 12, 15, 30))
    assert name == "password-security-report-20261212-1530.txt"


# --- Recommendations --------------------------------------------------------

def test_recommendations_match_findings():
    r = analyze_password("Summer2024!")
    assert {"common", "year"} <= rec_codes(r)
    assert "keyboard" not in rec_codes(r)
    assert "repeated" not in rec_codes(r)


def test_recommendation_lists_only_missing_character_types():
    r = analyze_password("alllowercase")
    text = " ".join(rec.text for rec in r.recommendations if rec.code == "low_variety")
    assert "uppercase" in text and "numbers" in text and "special" in text
    assert "lowercase" not in text


def test_every_result_ends_with_general_advice():
    for pw in ("a", "Summer2024!", RANDOM_LOOKING[1]):
        assert analyze_password(pw).recommendations[-1].code == "unique"

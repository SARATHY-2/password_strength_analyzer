"""app.py - Streamlit interface for the Password Strength Analyzer.

Privacy notes
-------------
* The password is analyzed in memory by ``analyzer.py`` and is never written to
  a file, a log, a database or an external service.
* Only the *analysis result* (scores, counts, findings) is kept in the Streamlit
  session so the results stay visible and the report can be downloaded. The
  result object does not contain the password.
* The input lives in a form with ``clear_on_submit=True`` so the field is
  emptied after every analysis.
"""

from __future__ import annotations

import base64
import html
from datetime import datetime

import streamlit as st

from analyzer import (
    MAX_PASSWORD_LENGTH,
    STRENGTH_LABELS,
    AnalysisResult,
    analyze_password,
)
from report import generate_report, report_filename

APP_NAME = "PASSGUARD"
APP_VERSION = "1.1"

RESULT_KEY = "analysis_result"
REPORT_KEY = "analysis_report"
REPORT_NAME_KEY = "analysis_report_name"

TONE_COLORS = {"danger": "#DC2626", "warning": "#D97706", "success": "#16A34A"}
TONE_TINTS = {"danger": "#FEF2F2", "warning": "#FFFBEB", "success": "#F0FDF4"}
SEVERITY_TONE = {"high": "danger", "medium": "warning", "low": "muted"}

st.set_page_config(
    page_title=APP_NAME,
    page_icon="\U0001F6E1\uFE0F",
    layout="wide",
    initial_sidebar_state="collapsed",
)


# ---------------------------------------------------------------------------
# Styling
# ---------------------------------------------------------------------------

CSS = """
<style>
:root {
  --bg: #F8FAFC; --card: #FFFFFF; --text: #172033; --muted: #64748B;
  --accent: #2563EB; --ok: #16A34A; --warn: #D97706; --bad: #DC2626; --border: #E2E8F0;
}
html, body, .stApp, [data-testid="stAppViewContainer"] {
  background: var(--bg); color: var(--text);
  font-family: "Segoe UI Variable Text", "Segoe UI", system-ui, -apple-system, "Helvetica Neue", Arial, sans-serif;
}
#MainMenu, footer, [data-testid="stToolbar"], [data-testid="stDecoration"],
[data-testid="stHeaderActionElements"] { display: none !important; }
[data-testid="stHeader"] { background: transparent; height: 0; }
.block-container, [data-testid="stMainBlockContainer"] {
  max-width: 980px; padding: 1.25rem 1.25rem 3rem 1.25rem;
}

/* Premium SaaS polish */
.stApp { background: linear-gradient(180deg, #FFFFFF 0%, #F8FAFC 360px, #F8FAFC 100%); }
.nav { border-radius: 16px; padding: 14px 20px; }
.brand { letter-spacing: -0.025em; }
.hero { padding: 48px 4px 26px; }
.hero h1 { letter-spacing: -0.045em; }
.card, .tile, [data-testid="stForm"] { box-shadow: 0 4px 16px rgba(15, 23, 42, 0.035); }
.tile { transition: transform .16s ease, box-shadow .16s ease, border-color .16s ease; }
.tile:hover { transform: translateY(-2px); border-color: #CBD5E1; box-shadow: 0 8px 22px rgba(15, 23, 42, 0.06); }
.stButton > button:hover, [data-testid="stDownloadButton"] > button:hover { transform: translateY(-1px); }
.stButton > button:focus-visible, [data-testid="stDownloadButton"] > button:focus-visible { outline: 3px solid rgba(37, 99, 235, .22); outline-offset: 2px; }

/* Navigation */
.nav { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap;
  background: var(--card); border: 1px solid var(--border); border-radius: 14px; padding: 12px 18px;
  box-shadow: 0 1px 2px rgba(23, 32, 51, 0.04); }
.brand { display: flex; align-items: center; gap: 10px; font-weight: 650; font-size: 1rem; letter-spacing: -0.01em; }
.brand img { width: 30px; height: 30px; display: block; }
.nav-status { display: inline-flex; align-items: center; gap: 8px; font-size: 0.85rem; color: var(--muted); }
.dot { width: 8px; height: 8px; border-radius: 50%; background: var(--ok); display: inline-block; }

/* Hero */
.hero { padding: 40px 4px 22px 4px; }
.hero h1 { font-size: clamp(2rem, 4.6vw, 3rem); line-height: 1.08; letter-spacing: -0.03em; font-weight: 750;
  margin: 0 0 12px 0; padding: 0; color: var(--text); }
.hero p { color: var(--muted); font-size: 1.05rem; line-height: 1.6; max-width: 62ch; margin: 0; }

/* Input form */
[data-testid="stForm"] { background: var(--card); border: 1px solid var(--border); border-radius: 16px;
  padding: 22px 22px 18px 22px; box-shadow: 0 1px 3px rgba(23, 32, 51, 0.05); }
[data-testid="stForm"] label p { font-weight: 600; color: var(--text); }
div[data-baseweb="input"], div[data-baseweb="base-input"] { border-radius: 10px !important; }
div[data-baseweb="input"] { border-color: var(--border) !important; background: #FFFFFF !important; }
div[data-baseweb="input"]:focus-within { border-color: var(--accent) !important; box-shadow: 0 0 0 3px rgba(37, 99, 235, 0.14) !important; }
.stButton > button, [data-testid="stFormSubmitButton"] > button, [data-testid="stDownloadButton"] > button {
  border-radius: 10px; font-weight: 600; padding: 0.55rem 1.4rem; transition: background-color 0.15s ease, box-shadow 0.15s ease; }
[data-testid="stFormSubmitButton"] > button[kind="primaryFormSubmit"], .stButton > button[kind="primary"] {
  background: var(--accent); border-color: var(--accent); color: #FFFFFF; }
[data-testid="stFormSubmitButton"] > button[kind="primaryFormSubmit"]:hover { background: #1D4ED8; border-color: #1D4ED8; }
.privacy-note { color: var(--muted); font-size: 0.88rem; line-height: 1.55; margin: 12px 2px 0 2px; }

/* Cards and sections */
.card { background: var(--card); border: 1px solid var(--border); border-radius: 16px; padding: 24px;
  box-shadow: 0 1px 3px rgba(23, 32, 51, 0.05); }
.section-title { font-size: 1.2rem; font-weight: 700; letter-spacing: -0.01em; margin: 34px 0 4px 0; color: var(--text); }
.section-sub { color: var(--muted); font-size: 0.95rem; margin: 0 0 14px 0; line-height: 1.5; }

/* Strength card */
.strength-head { display: flex; align-items: flex-end; justify-content: space-between; gap: 16px; flex-wrap: wrap; }
.strength-label { font-size: clamp(1.8rem, 4vw, 2.4rem); font-weight: 750; letter-spacing: -0.02em; line-height: 1.1; }
.small-muted { color: var(--muted); font-size: 0.9rem; }
.score-num { font-size: clamp(2.4rem, 6vw, 3.4rem); font-weight: 750; letter-spacing: -0.03em; line-height: 1; }
.score-max { color: var(--muted); font-size: 1.1rem; margin-left: 4px; }
.bar { height: 12px; background: #EEF2F6; border-radius: 999px; overflow: hidden; margin: 18px 0 8px 0; }
.bar-fill { height: 100%; border-radius: 999px; transition: width 0.6s ease; }
.scale { display: grid; grid-template-columns: repeat(5, 1fr); gap: 4px; font-size: 0.78rem; color: var(--muted); text-align: center; }
.scale span.active { font-weight: 700; }
.summary { margin: 16px 0 0 0; color: var(--text); line-height: 1.6; max-width: 70ch; }

/* Composition tiles */
.tiles { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; }
.tile { background: var(--card); border: 1px solid var(--border); border-radius: 14px; padding: 16px; }
.tile-label { color: var(--muted); font-size: 0.85rem; }
.tile-value { font-size: 1.25rem; font-weight: 700; margin-top: 6px; }
.tile-sub { color: var(--muted); font-size: 0.82rem; margin-top: 2px; }
.is-yes { color: var(--ok); }
.is-no { color: var(--muted); }

/* Findings and recommendations */
.finding { background: var(--card); border: 1px solid var(--border); border-left-width: 4px; border-radius: 12px;
  padding: 14px 16px; margin-bottom: 10px; }
.finding.sev-danger { border-left-color: var(--bad); }
.finding.sev-warning { border-left-color: var(--warn); }
.finding.sev-muted { border-left-color: var(--muted); }
.finding-title { font-weight: 650; margin-bottom: 2px; }
.finding-detail { color: var(--muted); font-size: 0.93rem; line-height: 1.5; }
.all-clear { background: #F0FDF4; border: 1px solid #BBF7D0; border-radius: 12px; padding: 14px 16px; color: #166534; }
.recs { margin: 0; padding: 0; list-style: none; }
.recs li { position: relative; padding: 12px 16px 12px 44px; background: var(--card); border: 1px solid var(--border);
  border-radius: 12px; margin-bottom: 10px; line-height: 1.5; }
.recs li::before { content: "\\2713"; position: absolute; left: 16px; top: 12px; width: 20px; height: 20px; border-radius: 50%;
  background: rgba(37, 99, 235, 0.1); color: var(--accent); font-size: 0.8rem; font-weight: 700;
  display: flex; align-items: center; justify-content: center; }

/* Score breakdown table */
.breakdown { width: 100%; border-collapse: collapse; font-size: 0.92rem; }
.breakdown th, .breakdown td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }
.breakdown th { color: var(--muted); font-weight: 600; }

/* Expanders */
[data-testid="stExpander"] { background: var(--card); border: 1px solid var(--border) !important; border-radius: 12px; margin-bottom: 10px; }
[data-testid="stExpander"] summary { font-weight: 600; }

/* Notices and footer */
[data-testid="stAlert"] { border-radius: 12px; }
.footer { margin-top: 48px; padding: 20px 4px 0 4px; border-top: 1px solid var(--border); color: var(--muted); font-size: 0.88rem; line-height: 1.6; }
.footer strong { color: var(--text); }

@media (max-width: 640px) {
  .hero { padding-top: 28px; }
  .scale { font-size: 0.68rem; }
  .card { padding: 18px; }
}
@media (prefers-reduced-motion: reduce) {
  .bar-fill, .stButton > button { transition: none; }
}
</style>
"""

LOGO_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">'
    '<rect width="32" height="32" rx="8" fill="#2563EB"/>'
    '<path d="M16 6l8 3v6.5c0 5-3.4 8.6-8 10.5-4.6-1.9-8-5.5-8-10.5V9z" fill="#FFFFFF"/>'
    '<rect x="12.5" y="14.5" width="7" height="5.5" rx="1.2" fill="#2563EB"/>'
    '<path d="M14 14.5v-1.6a2 2 0 014 0v1.6" fill="none" stroke="#2563EB" stroke-width="1.5"/>'
    "</svg>"
)


# ---------------------------------------------------------------------------
# HTML helpers
# ---------------------------------------------------------------------------

def _esc(value: object) -> str:
    return html.escape(str(value), quote=True)


def _flat(markup: str) -> str:
    """Remove newlines and indentation so Markdown never treats the HTML as a code block."""
    return " ".join(line.strip() for line in markup.splitlines() if line.strip())


def _render(markup: str) -> None:
    st.markdown(_flat(markup), unsafe_allow_html=True)


def _logo_uri() -> str:
    return "data:image/svg+xml;base64," + base64.b64encode(LOGO_SVG.encode("utf-8")).decode("ascii")


# ---------------------------------------------------------------------------
# Page sections
# ---------------------------------------------------------------------------

def render_nav() -> None:
    _render(
        f"""
        <div class="nav">
          <div class="brand"><img src="{_logo_uri()}" alt=""><span>{_esc(APP_NAME)}</span></div>
          <div class="nav-status"><span class="dot"></span>Analysis runs on this computer only</div>
        </div>
        """
    )


def render_hero() -> None:
    _render(
        f"""
        <div class="hero">
          <h1>{_esc(APP_NAME)}</h1>
          <p>Understand your password strength with clear analysis, practical recommendations, and privacy-first local processing.</p>
        </div>
        """
    )


def render_input_form() -> tuple[bool, str]:
    """Show the password form. Returns ``(submitted, password)``."""
    with st.form("analyzer_form", clear_on_submit=True):
        password = st.text_input(
            "Password to analyze",
            type="password",
            max_chars=MAX_PASSWORD_LENGTH,
            placeholder="Type or paste a password to test",
            help="The field is masked. Use the eye icon in the field to show or hide what you typed.",
        )
        submitted = st.form_submit_button("Analyze Password", type="primary")
    _render(
        """
        <p class="privacy-note">Your password is analyzed in memory on this computer. It is not stored,
        logged or sent anywhere, and it never appears in the results or the downloaded report.
        For learning, test example passwords instead of ones you use for real accounts.</p>
        """
    )
    return submitted, password


def render_strength(result: AnalysisResult) -> None:
    color = TONE_COLORS[result.tone]
    steps = "".join(
        f'<span class="active" style="color:{color}">{_esc(label)}</span>'
        if label == result.label
        else f"<span>{_esc(label)}</span>"
        for label in STRENGTH_LABELS
    )
    _render(
        f"""
        <div class="section-title">Overall strength</div>
        <div class="card">
          <div class="strength-head">
            <div>
              <div class="small-muted">Strength rating</div>
              <div class="strength-label" style="color:{color}">{_esc(result.label)}</div>
            </div>
            <div>
              <span class="score-num" style="color:{color}">{result.score}</span><span class="score-max">/ 100</span>
            </div>
          </div>
          <div class="bar" role="progressbar" aria-label="Password strength score"
               aria-valuemin="0" aria-valuemax="100" aria-valuenow="{result.score}">
            <div class="bar-fill" style="width:{result.score}%;background:{color}"></div>
          </div>
          <div class="scale">{steps}</div>
          <p class="summary">{_esc(result.explanation)}</p>
        </div>
        """
    )
    if result.truncated:
        st.info(f"Only the first {MAX_PASSWORD_LENGTH} characters were analyzed.")


def _tile(label: str, value: str, sub: str, css: str = "") -> str:
    return (
        f'<div class="tile"><div class="tile-label">{_esc(label)}</div>'
        f'<div class="tile-value {css}">{_esc(value)}</div>'
        f'<div class="tile-sub">{_esc(sub)}</div></div>'
    )


def _presence_tile(label: str, present: bool, count: int) -> str:
    if present:
        return _tile(label, "Present", f"{count} character{'s' if count != 1 else ''}", "is-yes")
    return _tile(label, "Missing", "none used", "is-no")


def render_composition(result: AnalysisResult) -> None:
    s = result.stats
    diversity = round(100 * s.unique_ratio)
    tiles = "".join(
        [
            _tile("Total characters", str(s.length), "length of the password"),
            _presence_tile("Uppercase letters", s.has_uppercase, s.uppercase),
            _presence_tile("Lowercase letters", s.has_lowercase, s.lowercase),
            _presence_tile("Numbers", s.has_digits, s.digits),
            _presence_tile("Special characters", s.has_special, s.special),
            _tile("Character diversity", f"{diversity}%", f"{s.unique} of {s.length} are different"),
        ]
    )
    _render(
        f"""
        <div class="section-title">Password composition</div>
        <p class="section-sub">What the password is made of. Individual characters are never shown.</p>
        <div class="tiles">{tiles}</div>
        """
    )


def render_findings(result: AnalysisResult) -> None:
    if result.findings:
        items = "".join(
            f'<div class="finding sev-{SEVERITY_TONE[f.severity]}">'
            f'<div class="finding-title">{_esc(f.title)}</div>'
            f'<div class="finding-detail">{_esc(f.detail)}</div></div>'
            for f in result.findings
        )
    else:
        items = (
            '<div class="all-clear">No common weaknesses were detected. This tool only checks the '
            "patterns listed in the documentation, so keep using good habits.</div>"
        )
    _render(
        f"""
        <div class="section-title">Security weaknesses</div>
        <p class="section-sub">Predictable patterns and other issues found in this password.</p>
        {items}
        """
    )


def render_recommendations(result: AnalysisResult) -> None:
    items = "".join(f"<li>{_esc(r.text)}</li>" for r in result.recommendations)
    _render(
        f"""
        <div class="section-title">Recommendations</div>
        <p class="section-sub">Suggestions based on what was found in this password.</p>
        <ul class="recs">{items}</ul>
        """
    )


def render_score_details(result: AnalysisResult) -> None:
    rows = "".join(
        f"<tr><td>{_esc(c.name)}</td><td>{c.points:.1f} / {c.max_points}</td><td>{_esc(c.note)}</td></tr>"
        for c in result.components
    )
    caps = ""
    if result.caps_applied:
        caps = "<p><strong>Limits applied:</strong></p><ul>" + "".join(
            f"<li>{_esc(c)}</li>" for c in result.caps_applied
        ) + "</ul>"
    entropy = (
        f"<p>Estimated entropy: about {result.effective_entropy_bits:g} bits after removing predictable parts "
        f"({result.entropy_bits:g} bits if every character were chosen at random).</p>"
    )
    with st.expander("How this score was calculated"):
        _render(
            f"""
            <table class="breakdown">
              <thead><tr><th>Component</th><th>Points</th><th>Notes</th></tr></thead>
              <tbody>{rows}</tbody>
            </table>
            {caps}
            {entropy}
            """
        )


def render_report_download() -> None:
    report_text = st.session_state.get(REPORT_KEY)
    if not report_text:
        return
    _render(
        """
        <div class="section-title">Security report</div>
        <p class="section-sub">Download a text report with the results above. It does not contain the password.</p>
        """
    )
    st.download_button(
        "Download report",
        data=report_text,
        file_name=st.session_state.get(REPORT_NAME_KEY, "password-security-report.txt"),
        mime="text/plain",
    )


def render_results(result: AnalysisResult) -> None:
    render_strength(result)
    render_composition(result)
    render_findings(result)
    render_recommendations(result)
    render_score_details(result)
    render_report_download()
    if st.button("Clear results"):
        for key in (RESULT_KEY, REPORT_KEY, REPORT_NAME_KEY):
            st.session_state.pop(key, None)
        st.rerun()


EDUCATION = [
    (
        "What is password strength?",
        "Password strength describes how hard a password is to guess or break. It depends on the "
        "length, how unpredictable the characters are, and whether the password appears in lists that "
        "attackers already know. A strength rating shows how well a password resists guessing. It is "
        "not a promise that the password is safe.",
    ),
    (
        "Why does password length matter?",
        "Every extra character multiplies the number of possible passwords. For example, there are "
        "about 209 billion ways to write 8 lowercase letters, but about 95 quadrillion ways to write "
        "12. More possibilities mean a guessing tool needs much more time. Length only helps when the "
        "characters are not predictable, so a long password such as passwordpassword is still weak.",
    ),
    (
        "What is password entropy?",
        "Entropy measures unpredictability in bits. Each extra bit doubles the number of guesses "
        "needed on average. The number is only meaningful when characters are chosen at random. "
        "A password that looks complex but follows a pattern, such as a common word with a few symbols "
        "swapped in, has much lower real entropy than its length suggests. This tool shows an estimate "
        "that already takes predictable parts into account.",
    ),
    (
        "What are common password attacks?",
        "- **Brute force:** trying every possible combination, usually starting with short passwords.\n"
        "- **Dictionary attack:** trying common words, names and known passwords, often with simple "
        "changes like adding digits or swapping letters for symbols.\n"
        "- **Credential stuffing:** trying passwords leaked from one site on many other sites.\n"
        "- **Password spraying:** trying a few very common passwords against many accounts.\n"
        "- **Phishing:** tricking a person into typing their password into a fake page. No password "
        "strength can protect against this on its own.",
    ),
    (
        "Why are predictable passwords dangerous?",
        "Attackers do not guess randomly. They try the most likely passwords first: common passwords, "
        "keyboard patterns, years, names and the usual tricks people use to make a word look complex. "
        "A predictable password may be found very quickly even when it is long or contains symbols.",
    ),
    (
        "Why should users avoid reusing passwords?",
        "When a website is breached, the leaked passwords are tried on other services. If the same "
        "password is used in several places, one breach can open all of those accounts. A unique "
        "password for each account limits the damage. A password manager makes this practical.",
    ),
    (
        "What is multi-factor authentication?",
        "Multi-factor authentication (MFA) asks for something more than a password, such as a code "
        "from an authenticator app or a hardware security key. If someone learns your password, they "
        "still need the second factor to sign in. MFA greatly reduces risk, but it is not perfect. "
        "Security keys and passkeys resist phishing better than text-message codes.",
    ),
    (
        "What are the characteristics of a secure password?",
        "- Long: at least 12 characters, and 16 or more where possible.\n"
        "- Unpredictable: random characters or several unrelated words.\n"
        "- Free of personal details, years, names and keyboard patterns.\n"
        "- Unique: not used on any other account.\n"
        "- Stored in a password manager, and protected with multi-factor authentication.",
    ),
]


def render_education() -> None:
    _render(
        """
        <div class="section-title">Password security basics</div>
        <p class="section-sub">Short explanations of the ideas behind the analysis.</p>
        """
    )
    for question, answer in EDUCATION:
        with st.expander(question):
            st.markdown(answer)


def render_footer() -> None:
    _render(
        f"""
        <div class="footer">
          <strong>{_esc(APP_NAME)}</strong> version {APP_VERSION}. A beginner cybersecurity portfolio project built with
          Python and Streamlit. This is an educational password assessment tool. It cannot guarantee that
          a password is secure. Analysis runs locally, and there is no tracking or analytics.
          <br>&copy; {datetime.now().year} Project author. For learning and demonstration.
        </div>
        """
    )


# ---------------------------------------------------------------------------
# Main flow
# ---------------------------------------------------------------------------

def handle_submission(password: str) -> None:
    """Analyze a submitted password and keep only the (password-free) result."""
    if password == "":
        for key in (RESULT_KEY, REPORT_KEY, REPORT_NAME_KEY):
            st.session_state.pop(key, None)
        st.warning("Enter a password before selecting Analyze Password.")
        return
    try:
        result = analyze_password(password)
        st.session_state[RESULT_KEY] = result
        st.session_state[REPORT_KEY] = generate_report(result)
        st.session_state[REPORT_NAME_KEY] = report_filename()
    except Exception:  # noqa: BLE001 - never echo the exception, it must not touch the password
        st.error("The password could not be analyzed. Please try again with different input.")


def main() -> None:
    st.markdown(CSS, unsafe_allow_html=True)
    render_nav()
    render_hero()

    submitted, password = render_input_form()
    if submitted:
        handle_submission(password)
    password = ""  # drop the reference as soon as the analysis is done

    result = st.session_state.get(RESULT_KEY)
    if result is not None:
        render_results(result)

    render_education()
    render_footer()


main()

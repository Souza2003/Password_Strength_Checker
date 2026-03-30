import streamlit as st
import time
from checker import analyse_password

st.set_page_config(
    page_title="Password Strength Checker",
    page_icon="🔐",
    layout="centered",
)

st.title("Password Strength Checker")
st.caption("Analyses entropy, character variety, common patterns, and known data breaches.")

with st.sidebar:
    st.header("Settings")
    check_breach = st.toggle("Check Have I Been Pwned", value=True,
        help="Sends first 5 chars of your password's SHA-1 hash only (k-anonymity). Your password never leaves your machine.")
    show_password = st.toggle("Show password", value=False)
    st.divider()
    st.markdown("**How scoring works**")
    st.markdown("""
- **Length** — up to 30 pts
- **Entropy** — up to 25 pts  
- **Char variety** — up to 32 pts
- **Pattern penalty** — −15 per pattern
- **Breach penalty** — −40 if found
""")

password = st.text_input(
    "Enter a password to analyse",
    type="default" if show_password else "password",
    placeholder="Type a password...",
    label_visibility="collapsed",
)

if not password:
    st.info("Type a password above to see its strength analysis.")
    st.stop()

with st.spinner("Analysing..."):
    result = analyse_password(password, check_breach=check_breach)

score  = result["score"]
color  = result["color"]
label  = result["label"]

COLOR_MAP = {
    "green":  "#1D9E75",
    "blue":   "#378ADD",
    "orange": "#EF9F27",
    "red":    "#E24B4A",
}
hex_color = COLOR_MAP.get(color, "#888")

st.markdown(f"""
<div style="margin: 1.2rem 0 0.5rem;">
  <div style="display:flex; justify-content:space-between; align-items:baseline; margin-bottom:6px;">
    <span style="font-size:1.1rem; font-weight:500; color:var(--text-color);">Strength: <span style="color:{hex_color}">{label}</span></span>
    <span style="font-size:1.5rem; font-weight:500; color:{hex_color};">{score}/100</span>
  </div>
  <div style="background:#e0e0e0; border-radius:8px; height:12px; overflow:hidden;">
    <div style="width:{score}%; background:{hex_color}; height:100%; border-radius:8px; transition:width 0.4s ease;"></div>
  </div>
</div>
""", unsafe_allow_html=True)

st.divider()

col1, col2, col3 = st.columns(3)
col1.metric("Entropy", f"{result['entropy_bits']} bits")
col2.metric("Length", f"{result['length']} chars")
col3.metric("Char types", f"{result['char_types']}/4")

st.divider()

c1, c2, c3, c4 = st.columns(4)
def tick(val): return ":white_check_mark:" if val else ":x:"
c1.markdown(f"{tick(result['has_lower'])} Lowercase")
c2.markdown(f"{tick(result['has_upper'])} Uppercase")
c3.markdown(f"{tick(result['has_digit'])} Numbers")
c4.markdown(f"{tick(result['has_symbol'])} Symbols")

if result["breach_count"] is not None:
    st.divider()
    if result["breach_count"] == -1:
        st.warning("HIBP API unavailable — breach check skipped.")
    elif result["breach_count"] == 0:
        st.success("Not found in any known data breaches.")
    else:
        st.error(f"Found in **{result['breach_count']:,}** known data breaches. Change this password immediately.")

if result["feedback"]:
    st.divider()
    st.subheader("Recommendations")
    for tip in result["feedback"]:
        st.markdown(f"- {tip}")

with st.expander("Technical details"):
    st.json({
        "score": score,
        "label": label,
        "entropy_bits": result["entropy_bits"],
        "length": result["length"],
        "char_types": result["char_types"],
        "has_lowercase": result["has_lower"],
        "has_uppercase": result["has_upper"],
        "has_digits": result["has_digit"],
        "has_symbols": result["has_symbol"],
        "patterns_detected": result["patterns_found"],
        "breach_count": result["breach_count"],
    })
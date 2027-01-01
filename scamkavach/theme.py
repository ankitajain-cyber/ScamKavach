"""Visual theme for ScamKavach: a white page set like an official record.

Ink for text, teal for actions, and colour otherwise only where it carries meaning (the risk level).
Headings use Tiro Devanagari Hindi, which draws Latin and Devanagari as one family.
"""

PALETTE = {
    "ink": "#102A30",        # text, headings
    "teal": "#0B5F5F",       # actions, focus
    "line": "#CBD6D5",       # rules, borders
    "oxide": "#9B2C24",      # high risk
    "amber": "#8A5A00",      # medium risk
    "patina": "#0B6B4F",     # low risk
}

CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Sans+Devanagari:wght@400;600&family=IBM+Plex+Sans:wght@400;500;600&family=Tiro+Devanagari+Hindi&display=swap');

:root{
  --ink:#102A30; --soft:#4A5E62; --teal:#0B5F5F; --teal-deep:#084848; --tint:#EDF3F2; --line:#CBD6D5;
  --oxide:#9B2C24; --amber:#8A5A00; --patina:#0B6B4F;
  --font:'IBM Plex Sans','IBM Plex Sans Devanagari',system-ui,sans-serif;
  --head:'Tiro Devanagari Hindi',Georgia,serif;
}
html, body, .stApp, .stMarkdown, button, input, textarea { font-family: var(--font) !important; }
.stApp { background: #FFFFFF !important; color: var(--ink); }
.block-container { padding-top: 1.6rem !important; max-width: 1240px; }
#MainMenu, footer { visibility: hidden; }
header[data-testid="stHeader"] { background: transparent; }
.stApp h1, .stApp h2, .stApp h3, .stApp h4 { font-family: var(--head) !important; font-weight: 400 !important; color: var(--ink) !important; letter-spacing: 0; }
.stApp h3 { font-size: 1.75rem !important; } .stApp h4 { font-size: 1.5rem !important; }
.stApp h5 { font-family: var(--font) !important; font-weight: 600 !important; font-size: 1.05rem !important; color: var(--ink) !important; }
p, li { line-height: 1.6; }
.stApp p, .stApp li, .stApp label, .stApp td, .stApp input, .stApp textarea { font-family: var(--font); }
[data-testid="stCaptionContainer"], [data-testid="stCaptionContainer"] * { color: var(--soft) !important; opacity: 1 !important; }
:focus-visible { outline: 2px solid var(--teal) !important; outline-offset: 2px; }

/* ---------- masthead ---------- */
.mast { display:flex; align-items:flex-end; justify-content:space-between; gap: 1rem 2.5rem; flex-wrap:wrap;
  padding-bottom: 1.3rem; margin-bottom: .9rem; border-bottom: 1px solid var(--ink); }
.mast h1.mast-title { display:flex; align-items:center; gap:.7rem; margin:0; padding:0 !important;
  font-size: clamp(2.2rem, 5vw, 3.1rem); line-height: 1.1; }
.mast h1.mast-title a { display:none !important; }      /* hide Streamlit's heading anchor */
.mast .mark { width: .86em; height: 1em; flex-shrink:0; margin-right:.35em; vertical-align:-.12em; }
.mast-sub { margin:.55rem 0 0 !important; color: var(--soft); font-size:1.02rem; }
.mast-help { margin:0 !important; color: var(--ink); line-height:1.45; }
.mast-help b { font-weight:600; }

/* ---------- controls ---------- */
.stTextArea textarea, .stTextInput input, div[data-baseweb="select"] > div {
  background: #FFFFFF !important; color: var(--ink) !important; border-radius: 4px !important; }
.stTextArea textarea, .stTextInput input { font-size: 1.02rem !important; }
.stApp [data-testid="stTextAreaRootElement"], .stApp [data-testid="stTextInputRootElement"], .stApp .stSelectbox [role="group"],
.stTextArea div[data-baseweb="textarea"], .stTextInput div[data-baseweb="input"], div[data-baseweb="select"] > div {
  border: 1px solid #7E9094 !important; border-radius: 4px !important; background: #FFFFFF !important; }
.stTextArea textarea, .stTextInput input { border: 0 !important; }
.stTextArea div[data-baseweb="textarea"]:focus-within, .stTextInput div[data-baseweb="input"]:focus-within { border-color: var(--teal) !important; box-shadow: 0 0 0 1px var(--teal); }
[data-testid="stForm"] [data-testid="InputInstructions"] { display: none; }   /* covers the password box in the narrow sidebar */
div[data-testid="stFileUploaderDropzone"] { background: var(--tint); border: 1px dashed #7E9094; border-radius: 4px; }

.stApp button[kind^="primary"], .stApp button[kind^="secondary"], .stApp a[data-testid^="stBaseLinkButton"] {
  border-radius: 4px !important; font-weight: 500 !important; min-height: 44px; box-shadow: none !important; transition: background-color .15s, border-color .15s; }
.stApp button[kind="primary"] { background: var(--teal) !important; color: #FFFFFF !important; border: 1px solid var(--teal) !important; }
.stApp button[kind="primary"]:hover { background: var(--teal-deep) !important; }
.stApp button[kind="secondary"], .stApp a[data-testid="stBaseLinkButton-secondary"] { background: #FFFFFF !important; color: var(--ink) !important; border: 1px solid #7E9094 !important; }
.stApp button[kind="secondary"]:hover, .stApp a[data-testid="stBaseLinkButton-secondary"]:hover { background: var(--tint) !important; border-color: var(--teal) !important; }

/* page switcher and tabs: plain words with an underline, like a contents line */
.st-key-mode [role="radiogroup"], .st-key-mode [data-baseweb="button-group"] { gap: 0 1.9rem !important; flex-wrap: wrap; }
.st-key-mode button { background: transparent !important; border: 0 !important; border-bottom: 2px solid transparent !important; border-radius: 0 !important;
  padding: .55rem 0 !important; min-height: 44px; color: var(--soft) !important; box-shadow: none !important; }
.st-key-mode button p { font-size: 1.05rem !important; }
.st-key-mode button:hover { color: var(--ink) !important; border-bottom-color: var(--line) !important; }
.st-key-mode button[kind$="Active"], .st-key-mode button[aria-checked="true"], .st-key-mode button[aria-pressed="true"] {
  color: var(--ink) !important; border-bottom-color: var(--teal) !important; }
.st-key-mode button[kind$="Active"] p, .st-key-mode button[aria-checked="true"] p { font-weight: 600 !important; }
[data-testid="stTab"] p, button[data-baseweb="tab"] p { color: var(--soft) !important; font-size: 1rem !important; }
[data-testid="stTab"][aria-selected="true"] p, button[data-baseweb="tab"][aria-selected="true"] p { color: var(--ink) !important; font-weight: 600 !important; }
.react-aria-SelectionIndicator, div[data-baseweb="tab-highlight"] { background-color: var(--teal) !important; }

div[data-testid="stMetric"] { border-top: 1px solid var(--ink); padding: .7rem 0 .2rem; }
div[data-testid="stMetricValue"] { font-family: var(--head) !important; font-size: 2.1rem !important; }
div[data-testid="stExpander"] details { border: 1px solid var(--line) !important; border-radius: 4px !important; }
section[data-testid="stSidebar"] { background: var(--tint) !important; }

.note { color: var(--ink); line-height: 1.65; margin-bottom: .8rem; max-width: 62ch; }
div[data-testid="stCode"] pre, .stCodeBlock pre { background: var(--tint) !important; border-radius: 4px; }

/* ---------- news beside the main column ---------- */
.stApp .st-key-news h4 { font-size: 1.3rem !important; padding-top: .5rem; }
.news { padding: .1rem 0 .9rem; border-bottom: 1px solid var(--line); line-height: 1.45; }
.news a { color: var(--ink) !important; font-weight: 500; text-decoration: none; }
.news a:hover { text-decoration: underline; text-underline-offset: 3px; }
.news span { display:block; margin-top:.3rem; font-size:.88rem; color: var(--soft); }
@media (min-width: 641px) { [data-testid="stColumn"]:has(> div .st-key-news) { border-left: 1px solid var(--line); padding-left: 1.6rem; } }

/* ---------- chat analysis ---------- */
.stages { display:grid; grid-template-columns: repeat(5, 1fr); gap: 0 14px; margin: .3rem 0 .8rem; }
.stage { padding: .55rem 0; border-top: 3px solid var(--line); color: var(--soft); font-size: .92rem; line-height: 1.35; }
.stage b { display:block; font-weight: 500; }
.stage span { font-size: .84rem; }
.stage.on { color: var(--ink); border-top-color: var(--oxide); } .stage.on b { font-weight: 600; }
.alarm { margin: .5rem 0; padding: .9rem 1.1rem; border-radius: 4px; color: #FFFFFF; background: var(--oxide); line-height: 1.55; }
.chat { display:flex; flex-direction:column; gap: 10px; max-height: 640px; overflow-y: auto; padding: 6px 2px; }
.bubble { max-width: 78%; padding: .65rem .9rem; border-radius: 6px; border: 1px solid var(--line); background:#FFFFFF; }
.bubble.me { align-self: flex-end; background: var(--tint); }
.bubble.them { align-self: flex-start; }
.bubble.them.hi { border-color: var(--oxide); background: #FBF1EF; }
.bubble.them.mid { border-color: #B98A35; background: #FCF7EC; }
.bubble .meta { font-size: .82rem; color: var(--soft); margin-bottom: 2px; }
.bubble .txt { white-space: pre-wrap; word-break: break-word; color: var(--ink); }
.chips { margin-top: 6px; display:flex; flex-wrap:wrap; gap: 2px 14px; }
.chip { font-size: .82rem; color: var(--soft); }
.chip.warn { color: var(--oxide); font-weight: 600; }

/* ---------- verdict: a marked scale ---------- */
.verdict { display:grid; grid-template-columns: auto minmax(0,1fr); gap: .2rem 2rem; align-items:center;
  padding: 1.6rem 0 1.2rem; margin: 1rem 0 .6rem; border-top: 1px solid var(--ink); }
.verdict .num { font-family: var(--head); font-size: 5.2rem; line-height: 1; }
.verdict .of { display:block; font-family: var(--font); font-size: .88rem; color: var(--soft); }
.stApp .verdict h3 { margin: 0 0 .2rem; padding: 0; font-size: 1.85rem !important; line-height:1.2; }
.verdict p { margin: 0; max-width: 58ch; }
.scale { grid-column: 1 / -1; margin-top: 1.3rem; }
.scale .bar { position:relative; height: 8px; display:grid; grid-template-columns: 40fr 30fr 30fr; gap: 3px; }
.scale .bar i { background: #DCE4E3; } .scale .bar i.now { background: currentColor; }
.scale .bar u { position:absolute; top:-6px; width: 4px; height: 20px; margin-left:-2px; background: var(--ink); box-shadow: 0 0 0 2px #FFFFFF; }
.scale .ends { display:grid; grid-template-columns: 40fr 30fr 30fr; gap: 3px; margin-top: .5rem; font-size: .88rem; color: var(--soft); }
.scale .ends b { font-weight: 600; color: var(--ink); }

@media (max-width: 640px) {
  .stages { grid-template-columns: 1fr 1fr; } .bubble { max-width: 92%; }
  .verdict { grid-template-columns: 1fr; gap: .7rem; } .verdict .num { font-size: 4.2rem; }
}
@media (prefers-reduced-motion: reduce) { * { transition: none !important; animation: none !important; } }
</style>
"""

# A shield holding two linked points: protection, and connected cases.
MARK_SVG = (
    '<svg class="mark" viewBox="0 0 40 46" aria-hidden="true">'
    '<path d="M20 2 37 8v14c0 11-7.5 18.5-17 22C10.5 40.5 3 33 3 22V8Z" fill="#102A30"/>'
    '<path d="M13 27 27 17" stroke="#FFFFFF" stroke-width="2.4"/>'
    '<circle cx="13" cy="27" r="4.6" fill="#FFFFFF"/><circle cx="27" cy="17" r="4.6" fill="#FFFFFF"/></svg>'
)


def masthead_html() -> str:
    return (
        '<div class="mast"><div><h1 class="mast-title">' + MARK_SVG + 'ScamKavach</h1>'
        '<p class="mast-sub">Check a suspicious message, and keep the proof for your complaint.<br>'
        'संदिग्ध संदेश जाँचें, और शिकायत के लिए सबूत सुरक्षित रखें।</p></div>'
        '<p class="mast-help"><b>Lost money? Call 1930 now.</b><br>Then report at cybercrime.gov.in</p></div>'
    )


def verdict_html(score: int, color: str, headline: str, subtext: str) -> str:
    """The score on a 0-100 scale with the three risk bands (below 40, 40 to 69, 70 and above)."""
    score = max(0, min(100, int(score)))
    band = 2 if score >= 70 else 1 if score >= 40 else 0
    parts = "".join(f'<i{" class=now" if n == band else ""}></i>' for n in range(3))
    names = "".join(f"<b>{name}</b>" if n == band else f"<span>{name}</span>"
                    for n, name in enumerate(("Low", "Medium, from 40", "High, from 70")))
    return (
        f'<div class="verdict"><div class="num" style="color:{color}">{score}<span class="of">risk out of 100</span></div>'
        f'<div><h3 style="color:{color} !important">{headline}</h3><p>{subtext}</p></div>'
        f'<div class="scale" aria-hidden="true"><div class="bar" style="color:{color}">{parts}<u style="left:{score}%"></u></div>'
        f'<div class="ends">{names}</div></div></div>'
    )

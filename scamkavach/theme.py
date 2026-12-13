"""Visual theme for ScamKavach: machined steel plates with an antique-brass accent.

Kavach means armour, so the interface borrows from engraved metal: a brushed
graphite nameplate, a steel bezel around the risk dial, recessed input fields
and raised, bevelled controls. Everything else stays quiet so the verdict reads first.
"""

PALETTE = {
    "graphite": "#262B33",   # nameplate, headings
    "gunmetal": "#3B434E",   # secondary text on light steel
    "steel": "#9AA4AF",      # borders, rules
    "silver": "#E4E8EC",     # page
    "brass": "#A47A36",      # primary action, focus
    "oxide": "#A3392F",      # high risk
    "amber": "#B7801F",      # medium risk
    "patina": "#2F7D69",     # low risk
}

CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Archivo:wdth,wght@62..125,400..800&family=Noto+Sans+Devanagari:wght@400;600&display=swap');

:root{
  --graphite:#262B33; --gunmetal:#3B434E; --steel:#9AA4AF; --steel-lite:#C9D0D7;
  --silver:#E4E8EC; --brass:#A47A36; --brass-lite:#D4B278; --brass-deep:#6E4F1F;
  --oxide:#A3392F; --amber:#B7801F; --patina:#2F7D69;
  --font:'Archivo','Noto Sans Devanagari',system-ui,sans-serif;
}

html, body, .stApp, .stMarkdown, button, input, textarea { font-family: var(--font) !important; }
.stApp {
  background: linear-gradient(180deg, #EEF1F4 0%, var(--silver) 60%, #DCE1E6 100%) !important;
  color: var(--gunmetal);
}
.block-container { padding-top: 1.4rem !important; max-width: 1240px; }
#MainMenu, footer { visibility: hidden; }
header[data-testid="stHeader"] { background: transparent; }
h1,h2,h3,h4 { color: var(--graphite) !important; font-stretch: 112%; letter-spacing: -0.005em; }
h3 { font-weight: 700 !important; }
p, li { line-height: 1.55; }
:focus-visible { outline: 2px solid var(--brass) !important; outline-offset: 2px; }

/* ---------- nameplate (hero) ---------- */
.plate {
  position: relative; overflow: hidden;
  padding: 1.7rem 2.2rem 1.5rem; margin-bottom: 1.1rem; border-radius: 14px;
  background:
    repeating-linear-gradient(90deg, rgba(255,255,255,.035) 0 1px, rgba(0,0,0,0) 1px 4px),
    linear-gradient(160deg, #3A414B 0%, #262B33 48%, #1E2329 100%);
  border: 1px solid #14181D;
  box-shadow: inset 0 1px 0 rgba(255,255,255,.18), inset 0 -2px 6px rgba(0,0,0,.45), 0 10px 24px -14px rgba(20,24,29,.8);
}
.plate::before, .plate::after, .plate .rivets::before, .plate .rivets::after {
  content:""; position:absolute; width:10px; height:10px; border-radius:50%;
  background: radial-gradient(circle at 35% 30%, #F4F6F8 0%, #A6AFB9 45%, #4B535D 100%);
  box-shadow: 0 1px 1px rgba(0,0,0,.6);
}
.plate::before{ top:12px; left:12px; } .plate::after{ top:12px; right:12px; }
.plate .rivets::before{ bottom:12px; left:12px; } .plate .rivets::after{ bottom:12px; right:12px; }
.plate h1.plate-title {
  display:flex; align-items:center; gap:.75rem; padding:0 !important;
  margin:0; font-size: clamp(2.2rem, 4.6vw, 3.3rem); font-weight: 800; font-stretch: 125%;
  line-height: 1.05; letter-spacing: .01em; margin-bottom: .2rem !important;
  background: linear-gradient(180deg, #FFFFFF 0%, #D9DEE3 45%, #9BA5AF 55%, #E6EAEE 100%);
  -webkit-background-clip: text; background-clip: text;
  color: transparent !important; -webkit-text-fill-color: transparent !important;
  filter: drop-shadow(0 2px 0 rgba(0,0,0,.55));
}
.plate h1.plate-title a { display:none !important; }   /* hide Streamlit's heading anchor */
.plate .shield { width: .9em; height: 1.05em; flex-shrink:0; margin-right:.55rem; vertical-align:-.12em; filter: drop-shadow(0 2px 0 rgba(0,0,0,.5)); }
.plate-sub { margin:.9rem 0 0; color:#C7CED6; font-size:1.05rem; max-width: 60ch; }
.plate-sub .hi { color:#9FA9B3; font-size:.95rem; display:block; margin-top:.15rem; }

/* ---------- controls ---------- */
.stTextArea textarea, .stTextInput input {
  background: #F7F8FA !important; color: var(--graphite) !important;
  border: 1px solid var(--steel) !important; border-radius: 10px !important;
  box-shadow: inset 0 2px 4px rgba(38,43,51,.12) !important; font-size: 1.02rem !important;
}
.stTextArea textarea:focus, .stTextInput input:focus { border-color: var(--brass) !important; }
div[data-testid="stFileUploaderDropzone"] {
  background: rgba(255,255,255,.55); border: 1px dashed var(--steel); border-radius: 10px;
}

button[kind="primary"], button[data-testid="stBaseButton-primary"] {
  background: linear-gradient(180deg, #C69A52 0%, var(--brass) 52%, #8C652A 100%) !important;
  color: #FFFDF8 !important; border: 1px solid var(--brass-deep) !important; border-radius: 9px !important;
  font-weight: 700 !important; letter-spacing: .01em;
  box-shadow: inset 0 1px 0 rgba(255,255,255,.45), 0 2px 4px rgba(60,40,10,.35) !important;
  text-shadow: 0 1px 0 rgba(0,0,0,.35);
}
button[kind="primary"]:active, button[data-testid="stBaseButton-primary"]:active {
  box-shadow: inset 0 2px 4px rgba(0,0,0,.35) !important;
}
button[kind="secondary"], button[data-testid="stBaseButton-secondary"] {
  background: linear-gradient(180deg, #FBFCFD 0%, #DCE1E6 100%) !important;
  color: var(--graphite) !important; border: 1px solid var(--steel) !important; border-radius: 9px !important;
  box-shadow: inset 0 1px 0 #fff, 0 1px 2px rgba(38,43,51,.2) !important; font-weight: 600 !important;
}
button[kind="secondary"]:hover, button[data-testid="stBaseButton-secondary"]:hover { border-color: var(--brass) !important; }

/* tabs as a machined segmented control (new and older Streamlit markup) */
div[role="tablist"], div[data-baseweb="tab-list"] {
  display:inline-flex !important; gap: 4px; padding: 4px; border-radius: 11px;
  border: 1px solid var(--steel-lite) !important; border-bottom: 1px solid var(--steel-lite) !important;
  background: linear-gradient(180deg, #D3D9DF, #E3E7EB); box-shadow: inset 0 2px 4px rgba(38,43,51,.15);
  margin-bottom: .6rem;
}
div[role="tablist"]::after { display:none !important; }
[data-testid="stTab"], button[data-baseweb="tab"] {
  border-radius: 8px !important; padding: 7px 16px !important; background: transparent !important; margin: 0 !important;
}
[data-testid="stTab"] p, button[data-baseweb="tab"] p { color: var(--gunmetal) !important; font-weight: 600 !important; }
[data-testid="stTab"][aria-selected="true"], button[data-baseweb="tab"][aria-selected="true"] {
  background: linear-gradient(180deg, #FFFFFF, #EEF1F4) !important;
  box-shadow: 0 1px 2px rgba(38,43,51,.28), inset 0 1px 0 #fff;
}
[data-testid="stTab"][aria-selected="true"] p, button[data-baseweb="tab"][aria-selected="true"] p { color: var(--graphite) !important; font-weight: 700 !important; }
.react-aria-SelectionIndicator, div[data-baseweb="tab-highlight"], div[data-baseweb="tab-border"] { display: none !important; }

/* bordered containers: thin steel panels, no heavy shadow */
div[data-testid="stVerticalBlockBorderWrapper"] {
  background: rgba(255,255,255,.62); border: 1px solid var(--steel-lite) !important; border-radius: 12px !important;
}
div[data-testid="stMetric"] {
  background: linear-gradient(180deg,#FFFFFF,#F1F3F5); border: 1px solid var(--steel-lite);
  border-radius: 10px; padding: 12px 14px;
}
section[data-testid="stSidebar"] { background: linear-gradient(180deg,#2D333B,#22272E) !important; }
section[data-testid="stSidebar"] * { color: #D5DBE1 !important; }
section[data-testid="stSidebar"] h3 { color: #F1F3F5 !important; }

/* explanation panels and alerts in steel instead of default blue */
.note { padding: .9rem 1.1rem; border-radius: 10px; color: var(--graphite); line-height: 1.6;
  background: linear-gradient(180deg,#FFFFFF,#F2F4F6); border: 1px solid var(--steel-lite); border-left: 4px solid var(--brass); margin-bottom: .8rem; }
div[data-testid="stCode"] pre, .stCodeBlock pre { background: #F4F6F8 !important; border: 1px solid var(--steel-lite); border-radius: 10px; }

/* ---------- chat analysis ---------- */
.stages { display:grid; grid-template-columns: repeat(5, 1fr); gap: 6px; margin: .3rem 0 .6rem; }
.stage { padding: .55rem .6rem; border-radius: 9px; border: 1px solid var(--steel-lite);
  background: linear-gradient(180deg,#F4F6F8,#E3E7EB); color: #7A848F; font-size: .85rem; line-height: 1.3; }
.stage b { display:block; font-weight: 700; }
.stage span { font-size: .78rem; }
.stage.on { color: #FFF8F0; border-color: #6E2A24;
  background: linear-gradient(180deg, #B9483D 0%, var(--oxide) 55%, #7E2B23 100%);
  box-shadow: inset 0 1px 0 rgba(255,255,255,.3); }
.alarm { margin: .4rem 0; padding: .8rem 1rem; border-radius: 10px; color: #4A1410;
  background: linear-gradient(180deg,#FBE9E6,#F5D6D1); border: 1px solid #D9A39B; border-left: 5px solid var(--oxide); }
.chat { display:flex; flex-direction:column; gap: 8px; max-height: 640px; overflow-y: auto; padding: 6px 2px; }
.bubble { max-width: 78%; padding: .55rem .8rem; border-radius: 12px; border: 1px solid var(--steel-lite); background:#FFFFFF; }
.bubble.me { align-self: flex-end; background: #EEF1F4; }
.bubble.them { align-self: flex-start; }
.bubble.them.hi { border-left: 4px solid var(--oxide); }
.bubble.them.mid { border-left: 4px solid var(--amber); }
.bubble .meta { font-size: .75rem; color: #6B7580; margin-bottom: 2px; }
.bubble .txt { white-space: pre-wrap; word-break: break-word; color: var(--graphite); }
.chips { margin-top: 5px; display:flex; flex-wrap:wrap; gap: 4px; }
.chip { font-size: .72rem; padding: 1px 8px; border-radius: 999px; background: #E3E7EB; color: var(--gunmetal); border: 1px solid var(--steel-lite); }
.chip.warn { background: #F5D6D1; color: #6E2A24; border-color: #D9A39B; font-weight: 700; }
@media (max-width: 640px) { .stages { grid-template-columns: 1fr 1fr; } .bubble { max-width: 92%; } }

/* ---------- verdict: steel bezel dial ---------- */
.verdict { display:flex; align-items:center; gap: 26px; padding: 1.1rem 1.4rem; margin: .4rem 0 1rem;
  border-radius: 14px; background: linear-gradient(180deg,#FFFFFF,#F0F2F4); border:1px solid var(--steel-lite); }
.dial { width: 132px; height: 132px; border-radius: 50%; flex-shrink: 0; padding: 9px;
  background: conic-gradient(from 210deg, #F7F9FA, #8F99A3, #F2F4F6, #7D8791, #F7F9FA, #9BA5AF, #F7F9FA);
  box-shadow: 0 3px 8px rgba(20,24,29,.35), inset 0 1px 1px #fff; }
.dial-track { width:100%; height:100%; border-radius:50%; padding: 10px; box-shadow: inset 0 2px 5px rgba(0,0,0,.35); }
.dial-face { width:100%; height:100%; border-radius:50%; display:flex; flex-direction:column; align-items:center; justify-content:center;
  background: radial-gradient(circle at 40% 30%, #FFFFFF 0%, #E3E7EB 70%, #CBD2D9 100%);
  box-shadow: inset 0 -2px 4px rgba(0,0,0,.15), 0 1px 2px rgba(0,0,0,.3); }
.dial-num { font-size: 2.1rem; font-weight: 800; font-stretch: 112%; line-height: 1; }
.dial-of { font-size: .72rem; color: #6B7580; margin-top: 2px; }
.verdict h3 { margin: 0 0 .25rem; font-size: 1.45rem; }
.verdict p { margin: 0; max-width: 58ch; }
@media (max-width: 640px) { .verdict { flex-direction: column; align-items: flex-start; } .plate { padding: 1.4rem 1.3rem; } }
@media (prefers-reduced-motion: reduce) { * { transition: none !important; animation: none !important; } }
</style>
"""


SHIELD_SVG = (
    '<svg class="shield" viewBox="0 0 40 46" aria-hidden="true">'
    '<defs><linearGradient id="brass" x1="0" y1="0" x2="0" y2="1">'
    '<stop offset="0" stop-color="#E9CE94"/><stop offset=".5" stop-color="#B88A40"/><stop offset="1" stop-color="#7A5822"/></linearGradient></defs>'
    '<path d="M20 2 L37 8 V22 C37 33 29.5 40.5 20 44 C10.5 40.5 3 33 3 22 V8 Z" fill="url(#brass)" stroke="#5A3F15" stroke-width="1.5"/>'
    '<path d="M20 9 L31 13 V22.5 C31 29.5 26.5 34.5 20 37 Z" fill="rgba(255,255,255,.22)"/></svg>'
)


def nameplate_html() -> str:
    return (
        '<div class="plate"><span class="rivets"></span>'
        '<h1 class="plate-title">' + SHIELD_SVG + 'ScamKavach</h1>'
        '<p class="plate-sub">Check a suspicious message in seconds, and keep the proof for your complaint.'
        '<span class="hi">संदिग्ध संदेश जाँचें, और शिकायत के लिए सबूत सुरक्षित रखें।</span></p></div>'
    )


def dial_html(score: int, color: str, headline: str, subtext: str) -> str:
    deg = max(0, min(100, int(score))) * 3.6
    return (
        '<div class="verdict">'
        '<div class="dial"><div class="dial-track" '
        f'style="background: conic-gradient({color} 0deg {deg}deg, #C9D0D7 {deg}deg 360deg);">'
        f'<div class="dial-face"><span class="dial-num" style="color:{color}">{int(score)}</span>'
        '<span class="dial-of">risk out of 100</span></div></div></div>'
        f'<div><h3 style="color:{color} !important">{headline}</h3><p>{subtext}</p></div></div>'
    )

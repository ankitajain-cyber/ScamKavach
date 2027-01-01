# ScamKavach
**Scam-message triage and evidence preparation for Indian users and investigators**

ScamKavach checks a suspicious SMS, email or chat, explains the warning signs in English and Hindi, and prepares a report the user can attach to a cyber-crime complaint. It combines an AI model (Google Gemini) with transparent rule-based checks, and links new cases to earlier ones that share links, numbers, UPI IDs or the same message template.

### What it does
- **Risk check:** an AI verdict (or the built-in offline model) plus rule-based checks for urgency, OTP requests, fake authority, threats and payment demands. Strong rule evidence always counts, so a message cannot talk the AI into calling it safe.
- **Indicator extraction:** links, phone numbers (also spaced-out, in Hindi digits or with letters for digits), UPI IDs, emails, bank accounts, UTRs and IP addresses, with links shown defanged (`hxxps://bad[.]example`) so they can't be clicked by mistake.
- **English and Hindi explanations** of the manipulation tactics, with clear next steps (1930, cybercrime.gov.in, Chakshu).
- **Reports:** a PDF and an HTML report with the SHA-256 hash of the analyzed text. The hash lets anyone confirm the exact text that was analyzed; it does not prove who sent the message and does not stop a downloaded report from being edited.
- **Screenshot reading (OCR)** for Hindi and English.
- **Chat analysis:** keyword-based detection of scam stages (trust, panic, isolation, payment) in a pasted chat.
- **Case linking:** finds saved cases with the same indicators or message template. Cases are saved only when someone presses **Save as case**.
- **Networks:** groups saved cases that are connected through shared details, even when two cases have nothing in common directly. Try **Demo: find the network** in the app: 30 invented complaints from `data/demo_complaints.json`, no setup needed. Investigators can mark an innocent shared detail, such as a courier's number, as not suspicious so that it stops joining cases. Networks cover every saved case, and the app warns when cases may be the same complaint saved twice (same UTR, message or screenshot).

### Works without the Gemini API
ScamKavach does not depend on one AI service. Each check tries, in order:
1. **Google Gemini**, when `GEMINI_API_KEY` is set and quota is left.
   After a failed AI call, the app stops calling Gemini for 1 to 30 minutes, so checks stay fast.
2. **The built-in offline model**, a TF-IDF + logistic-regression classifier stored as plain JSON in `scamkavach/models/offline_model.json`. It runs in pure Python with no key, no internet and no extra packages, and shows the words it weighed most.
3. **The rules engine**, transparent Hindi/Hinglish/English patterns for digital arrest, KYC, OTP, job/task, investment, remote-access, refund and utility-disconnection scams.

The model and the rules are always combined, and strong rule evidence can never be outvoted.

**Offline model accuracy (5-fold cross-validation):** UCI SMS (English, n = 5160): accuracy 99.0%, scam recall 93.5%. Indian examples (n = 146): accuracy 88.4%, scam recall 89.0%. The Indian set is small and partly fictional, so treat its figure as indicative. Retrain with `pip install -r requirements-dev.txt && python scripts/train_offline_model.py`.

Training data: the [UCI SMS Spam Collection](https://archive.ics.uci.edu/dataset/228/sms+spam+collection) (Almeida & Hidalgo, 2011, CC BY 4.0) and ScamKavach's own fictional Hindi, Hinglish and English examples.

### Where cases are stored
- **Permanent (recommended):** set `DATABASE_URL` to a PostgreSQL database, such as a free [Supabase](https://supabase.com) or [Neon](https://neon.tech) project or a police-run server. Tables are created automatically on first use. Every station or deployment can point at the same database, and `STATION_ID` records which one saved each case.
- **Temporary (default):** without `DATABASE_URL`, cases go to a local SQLite file, `scam_cases.db`. Streamlit Community Cloud wipes it whenever the app restarts.
- If the database can't be reached, checks still work; that check just isn't saved or linked.

### Privacy and security design
- Phone, Aadhaar, card, account and PAN numbers, OTPs, CVVs and passwords are masked before any text is sent to the AI. Masking is pattern-based and can miss things.
- **The message text is never stored.** For case linking, indicators are stored only as keyed HMAC-SHA256 fingerprints with a redacted preview.
- Cases are saved and linked only when a private `CASE_LINK_KEY` (32+ characters) is set. Without one, checks still work but nothing is saved. Cases saved by earlier versions still link.
- The case database is visible only to signed-in investigators (`ADMIN_PASSWORD`). It is off when no password is set. Five wrong passwords lock sign-in for 15 minutes for everyone; the count resets if the app restarts.
- An activity log in the investigator view records sign-ins, wrong passwords, saved cases, and details marked or undone. The app can only add to it, but anyone with direct access to the database can change it. With one shared password it cannot show who did something.
- AI use is limited per session and per day across all users (`DAILY_AI_LIMIT`).
- Untrusted text (messages, AI output, news headlines) is escaped before display.

### Run it
```bash
pip install -r requirements.txt          # also install the tesseract-ocr system package for OCR
cp .streamlit/secrets.toml.example .streamlit/secrets.toml   # then fill in the values
streamlit run app.py
```
Settings (environment variables or Streamlit secrets): `GEMINI_API_KEY` (optional), `CASE_LINK_KEY`, `CASE_LINK_OLD_KEY` (only after changing the key), `DATABASE_URL`, `STATION_ID`, `ADMIN_PASSWORD`, `DAILY_AI_LIMIT`, and optionally `GEMINI_MODEL` / `GEMINI_FALLBACK_MODEL`.

### Project layout
```
app.py                  Streamlit app (entry point)
scamkavach/             core package
  analyzer.py           Gemini classification
  offline_model.py      built-in offline model (pure Python); weights in models/
  rules.py              rule-based checks
  masking.py            masks sensitive numbers before text leaves the app
  indicators.py         extracts links, phone numbers, UPI IDs, emails, bank accounts and UTRs
  ai_pause.py           stops calling the AI for a while after it fails
  network.py            groups cases connected by shared details
  chat_analysis.py      whole-chat scam-stage analysis
  login_guard.py        locks sign-in after repeated wrong passwords
  case_linker.py, db.py case recording and linking (PostgreSQL or SQLite)
  report.py, ocr.py, theme.py, examples.py
data/                   threat patterns, cached example results, labelled messages
scripts/                evaluation, model training and dataset tools
tests/                  pytest suite (runs offline, no API key needed)
```

### Development
```bash
pip install -r requirements.txt -r requirements-dev.txt
python -m pytest tests                       # unit tests
python scripts/evaluate.py                   # offline model + rules on data/labelled_messages.csv
python scripts/evaluate.py --engine gemini   # same, using Gemini (needs GEMINI_API_KEY)
```
The labelled messages are also part of the offline model's training data, so these scores show regressions rather than real-world accuracy.

### Limits
An AI-assisted prototype. Results can be wrong, especially for short or ambiguous messages and untested languages. It is not legal advice and does not replace a police complaint or a certified forensic examination.

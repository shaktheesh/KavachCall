# KavachCall

**A voice-first scam shield for elderly smartphone users in India.**
Built for *Scaler × Wispr Flow – India Runs on Voice* · Track: **Everyday Access for All**

Describe a suspicious call or message by voice (or typing). KavachCall scans it for scam patterns and answers calmly, out loud, in simple steps, in English, Hindi, Hinglish, Tamil or Tanglish.

## Problem

"Digital arrest", fake KYC, UPI/OTP and electricity-bill scams cost Indians thousands of crores, and older people are the easiest to pressure. Scammers create fear and urgency so victims never stop to think. Most protection tools are number blockers or small-print apps that seniors will not use. KavachCall asks only one thing: *tell me what happened*, in your own language and your own voice.

## Features

- **Voice-first home screen**: large `TAP AND SPEAK` button, auto-focused `#voiceInput` textarea for **Wispr Flow** dictation, manual **Analyse now** fallback, language chips, always-visible **Alert my family** button.
- **2.5 s debounce**: when you stop speaking or typing, the transcript is submitted automatically, with a visible countdown bar. Typing again resets it.
- **Detects six scam families**: Digital Arrest / fake police-CBI, UPI/OTP fraud, bank KYC phishing, electricity-bill disconnection, AnyDesk/TeamViewer remote access, fake family emergency / AI voice cloning.
- **Three-colour results**: GREEN *No obvious scam indicators detected* · YELLOW *Suspicious activity. Verify independently.* · RED *HIGH RISK – STOP. DO NOT SHARE OTP OR TRANSFER MONEY.* plus a grey "please repeat" state for unclear input.
- **High-risk extras**: red STOP banner, numbered safety steps, "why I think so" signals, spoken warning via `speechSynthesis` at rate 0.9 (Hindi/Tamil warnings when the device has that voice, otherwise English).
- **Family alert (simulated)**: say or tap "Alert my family", "Call my son", "Notify my daughter". A WhatsApp/SMS-style receipt appears, clearly labelled **SIMULATED – nothing was sent**.
- **Family safe word**: set a private word in settings (stored only as a salted SHA-256 hash in your browser). The verification prompt never shows it, and explains that a safe word is an extra check, not proof.
- **Multilingual normalisation**: Hindi/Tamil script, Hinglish and Tanglish are mapped to canonical terms before classification (e.g. `paise kat jayenge` → `money cut`).
- **Four one-tap demos** (A–D) that fill the box and run the analysis.
- **Senior-friendly design**: ≥24 px text, big touch targets, Apple-Health-style glass cards, animated shield with sound-wave rings, 3-step tracker (Speak Naturally → AI Pattern Scan → Calm Guidance), reduced-motion support.

## How honest is it?

- **Works fully offline.** The deterministic rule engine is the primary engine. No API key is needed.
- **Gemini is optional.** With `GEMINI_API_KEY` set, Gemini gives a second opinion (transcripts are then sent to Google). Rules stay a **safety floor**: Gemini can raise a risk level but can never lower a HIGH rule result. Any Gemini error, timeout, malformed or over-confident answer silently falls back to rules. The Gemini path is covered by mocked tests; it has **not** been run against the live API in this repo's test runs.
- **No fake microphone.** The big button uses the browser's own speech recognition *only if it exists and actually starts*. Otherwise it focuses the textbox and tells you to use Wispr Flow or type. (Chrome's built-in dictation sends audio to Google's servers; Wispr Flow has its own privacy terms.)
- **No real messages.** Family alerts are simulated. No WhatsApp/SMS integration is configured.
- **Never "certainly fraud".** Results say *potential* / *resemble*, show a pattern-match strength (a heuristic, **not** a probability), and unclear input gets "please say it again".
- Hindi and Tamil spoken warnings and the vocabulary lists were drafted by an AI and need native-speaker review before real-world use.

## Tech stack

| Layer | Choice |
|---|---|
| Frontend | HTML, CSS, vanilla JavaScript (no build step), Plus Jakarta Sans |
| Backend | Python 3.10+, FastAPI |
| AI | Rule engine + optional Gemini REST API |
| Voice in | Wispr Flow-compatible text input; optional browser SpeechRecognition |
| Voice out | Web Speech API (`speechSynthesis`) |
| Tests | pytest (+ Playwright browser check) |

## Install

```bash
git clone <your-repo-url> KavachCall && cd KavachCall
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r backend/requirements.txt
cp .env.example .env               # optional: add GEMINI_API_KEY
```

## Run locally

```bash
python -m uvicorn backend.main:app --port 8000
```

Open **http://127.0.0.1:8000**. (Use `python -m uvicorn`, so the venv's packages are used.) On a phone on the same Wi-Fi use `--host 0.0.0.0` and open `http://<computer-ip>:8000`. Note: browsers only allow microphone access and hashing APIs on `localhost` or HTTPS.

## Tests

```bash
pytest -q                                     # 44 backend tests, no API key or internet needed
pip install playwright && playwright install chromium
python e2e/browser_check.py                   # 62 browser checks (server must be running)
```

## API

`GET /api/health` → `{"status":"ok","gemini_configured":false,"engine":"rules","family_alerts":"simulated"}`

`GET /api/scenarios` → the four demo texts.

`POST /api/analyze`  body `{"transcript": "..."}` (max 4000 chars)
```json
{
  "risk_level": "HIGH",
  "color": "red",
  "scam_type": "Digital Arrest",
  "confidence": 0.97,
  "calm_explanation": "This appears to be a potential digital arrest scam. ...",
  "next_steps": ["Disconnect the call or stop replying. ...", "Do not transfer money. ...", "..."],
  "ask_safe_word": true,
  "signals": ["Claims to be police / CBI / a government officer", "..."],
  "detected_language": "English",
  "normalized_text": "...",
  "spoken_warning": "...", "spoken_lang": "en-IN",
  "engine": "rules", "intent": "analyze"
}
```
`risk_level` is `HIGH | MEDIUM | LOW | UNCLEAR`. If the text is a short family command ("Call my son"), the response is `{"intent":"family_alert","family_command":{"recipient":"Son","action":"call"}}` instead.

`POST /api/family-alert`  body `{"command":"Notify my daughter","contact_name":"Priya","user_name":"Dadaji","scam_type":"UPI/OTP Fraud"}`
→ `{"simulated":true,"recipient":"Daughter","message":"...","channels":[{"name":"WhatsApp","simulated":true,"status":"Simulated - not delivered"}, ...],"receipt_id":"SIM-XXXXXXXX","notice":"SIMULATED ALERT. ..."}`

Interactive docs: `/docs`.

## Project structure

```
KavachCall/
├── backend/   main.py · requirements.txt · test_main.py
├── frontend/  index.html · style.css · script.js
├── e2e/       browser_check.py
├── screenshots/
├── .env.example · .gitignore · README.md
```

## Screenshots

| Home (mobile) | HIGH risk (mobile) | HIGH risk (desktop) |
|---|---|---|
| ![home](screenshots/01-home-mobile.png) | ![red](screenshots/02-result-red-mobile.png) | ![desktop](screenshots/08-result-red-desktop.png) |

More: [yellow](screenshots/03-result-yellow-mobile.png) · [green](screenshots/04-result-green-mobile.png) · [simulated family alert](screenshots/05-family-alert-simulated-mobile.png) · [safe word](screenshots/06-safe-word-mobile.png) · [desktop home](screenshots/07-home-desktop.png)

## Future improvements

- Real WhatsApp/SMS delivery with explicit consent (e.g. WhatsApp Business API) and a verified family-contact flow.
- Native-speaker-reviewed Hindi/Tamil vocabulary, plus Telugu, Kannada, Bengali, Marathi.
- Learned classifier trained on reviewed, consented real reports, evaluated against the rule baseline.
- Android app with an on-device model and call-screen integration; offline TTS voices.
- Live check against official sources (1930 reports, bank advisories) and a "forward this message" share target.
- Caregiver dashboard and weekly summaries (privacy-preserving).

## Disclaimer

KavachCall is a hackathon prototype that gives guidance from patterns in text. It cannot verify who is calling. If you are in danger call **112**; to report cyber fraud call **1930** or visit cybercrime.gov.in.

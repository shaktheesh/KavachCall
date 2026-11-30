"""pytest suite for KavachCall. Run from the project root:  pytest -q"""
import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import main  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
client = TestClient(main.app)


@pytest.fixture(autouse=True)
def no_gemini(monkeypatch):
    """Every test starts with NO API key, proving the app works offline."""
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)


def analyze(text):
    r = client.post("/api/analyze", json={"transcript": text})
    assert r.status_code == 200, r.text
    return r.json()


# ---------------------------------------------------------------- basics
def test_health_reports_offline_rules():
    d = client.get("/api/health").json()
    assert d["status"] == "ok" and d["gemini_configured"] is False and d["engine"] == "rules"
    assert d["family_alerts"] == "simulated"


def test_frontend_is_served():
    r = client.get("/")
    assert r.status_code == 200
    assert 'id="voiceInput"' in r.text and "TAP AND SPEAK" in r.text and "Plus+Jakarta+Sans" in r.text
    assert client.get("/style.css").status_code == 200 and client.get("/script.js").status_code == 200


def test_response_schema_matches_spec():
    d = analyze(main.SCENARIOS[0]["text"])
    for key in ("risk_level", "scam_type", "confidence", "calm_explanation", "next_steps", "ask_safe_word"):
        assert key in d
    assert d["risk_level"] in ("HIGH", "MEDIUM", "LOW", "UNCLEAR")
    assert isinstance(d["next_steps"], list) and d["next_steps"] and 0 <= d["confidence"] <= 1


# ---------------------------------------------------------------- four demo scenarios
@pytest.mark.parametrize("sc", main.SCENARIOS, ids=[s["id"] for s in main.SCENARIOS])
def test_demo_scenarios_are_high_risk_and_typed_correctly(sc):
    d = analyze(sc["text"])
    assert d["risk_level"] == "HIGH" and d["color"] == "red"
    assert d["scam_type_id"] == sc["id"]
    assert d["ask_safe_word"] is True
    assert d["engine"] == "rules" and d["signals"]


def test_scenarios_endpoint_matches_ui_buttons():
    ids = [s["id"] for s in client.get("/api/scenarios").json()]
    html = (ROOT / "frontend" / "index.html").read_text(encoding="utf-8")
    assert ids == ["digital_arrest", "upi_otp", "electricity", "family_emergency"]
    for i in ids:
        assert f'data-scenario="{i}"' in html


# ---------------------------------------------------------------- the four multilingual examples from the brief
def test_english_cbi_impersonation_report_is_cautious_not_certain():
    d = analyze("Someone called pretending to be a CBI officer.")
    assert d["risk_level"] == "MEDIUM" and d["color"] == "yellow"
    assert "certainly" not in d["calm_explanation"].lower()


def test_hinglish_otp_threat():
    d = analyze("Mere account se paise kat jayenge agar OTP nahi diya.")
    assert d["risk_level"] == "HIGH" and d["scam_type_id"] == "upi_otp"
    assert d["detected_language"] == "Hinglish"
    assert "money" in d["normalized_text"] and "cut" in d["normalized_text"]


def test_tanglish_fake_police_video_call():
    d = analyze("Police-nu solli video call panni panam kekuranga.")
    assert d["risk_level"] == "HIGH" and d["scam_type_id"] == "digital_arrest"
    assert d["detected_language"] == "Tanglish"


def test_tanglish_electricity_threat_is_suspicious_verify():
    d = analyze("Electricity bill pay pannala na connection cut pannuvom.")
    assert d["scam_type_id"] == "electricity" and d["risk_level"] == "MEDIUM"


def test_devanagari_hindi_and_tamil_script():
    hi = analyze("मैं सीबीआई से बोल रहा हूं, आपके खिलाफ गिरफ्तारी वारंट है, किसी को मत बताना और पैसे ट्रांसफर करो")
    ta = analyze("நான் போலீஸ் பேசுகிறேன், உங்களை கைது செய்வோம், பணம் அனுப்புங்கள், யாரிடமும் சொல்லாதீர்கள்")
    assert hi["risk_level"] == ta["risk_level"] == "HIGH"
    assert hi["detected_language"] == "Hindi" and ta["detected_language"] == "Tamil"
    assert hi["spoken_lang"] == "hi-IN" and ta["spoken_lang"] == "ta-IN"


# ---------------------------------------------------------------- other scam families, green and unclear paths
def test_remote_access_and_kyc():
    ra = analyze("Please install AnyDesk so I can fix your refund")
    assert ra["scam_type_id"] == "remote_access" and ra["risk_level"] == "HIGH"
    kyc = analyze("Your KYC will expire today, click http://bit.ly/abc to update or account will be blocked")
    assert kyc["scam_type_id"] == "kyc_phishing" and kyc["risk_level"] == "HIGH"


def test_mention_of_anydesk_alone_is_only_suspicious():
    assert analyze("My nephew told me about the AnyDesk program on his laptop")["risk_level"] == "MEDIUM"


def test_innocent_text_is_green_with_caveat():
    d = analyze("I went to the market today and bought vegetables for dinner")
    assert d["risk_level"] == "LOW" and d["color"] == "green"
    assert "not a guarantee" in d["calm_explanation"].lower()


def test_protective_advice_is_not_flagged():
    assert analyze("Bank SMS: never share your OTP with anyone.")["risk_level"] == "LOW"


def test_secrecy_phrase_does_not_disable_otp_detection():
    d = analyze("Do not share this call with anyone. Tell me your OTP right now.")
    assert d["risk_level"] == "HIGH"


@pytest.mark.parametrize("txt", ["", "   ", "hello", "uh", "...", "ok ok"])
def test_unclear_input_asks_to_repeat(txt):
    d = analyze(txt)
    assert d["risk_level"] == "UNCLEAR" and d["color"] == "grey"
    assert "again" in d["calm_explanation"].lower()
    assert d["ask_safe_word"] is False


def test_validation_errors():
    assert client.post("/api/analyze", json={}).status_code == 422
    assert client.post("/api/analyze", json={"transcript": "x" * 4001}).status_code == 422


def test_spoken_warning_for_high_risk_matches_brief():
    d = analyze(main.SCENARIOS[1]["text"])
    assert d["spoken_warning_en"].startswith("Please stop and take a deep breath. Do not share your OTP or transfer money.")


# ---------------------------------------------------------------- family commands and simulated alert
@pytest.mark.parametrize("cmd,who,action", [
    ("Alert my family", "Family", "alert"), ("Call my son", "Son", "call"), ("Notify my daughter", "Daughter", "alert"),
    ("alert my family!", "Family", "alert"), ("beta ko call karo", "Son", "call"),
])
def test_voice_commands_detected(cmd, who, action):
    d = analyze(cmd)
    assert d["intent"] == "family_alert" and d["family_command"] == {"recipient": who, "action": action}


def test_long_scam_text_mentioning_son_is_not_a_command():
    assert analyze(main.SCENARIOS[3]["text"])["intent"] == "analyze"


def test_family_alert_is_clearly_simulated():
    r = client.post("/api/family-alert", json={"command": "Notify my daughter", "contact_name": "Priya",
                                                 "user_name": "Dadaji", "scam_type": "UPI/OTP Fraud"})
    d = r.json()
    assert r.status_code == 200 and d["simulated"] is True
    assert d["recipient"] == "Daughter" and d["contact_name"] == "Priya" and d["receipt_id"].startswith("SIM-")
    assert all(c["simulated"] for c in d["channels"]) and "SIMULATED" in d["notice"]
    assert "UPI/OTP Fraud" in d["message"] and "Dadaji" in d["message"]


def test_family_call_request_is_simulated_too():
    d = client.post("/api/family-alert", json={"recipient": "Son", "action": "call"}).json()
    assert d["action"] == "call" and d["simulated"] and "no call was placed" in d["channels"][0]["status"]


def test_family_alert_rejects_bad_action():
    assert client.post("/api/family-alert", json={"action": "wire-money"}).status_code == 422


# ---------------------------------------------------------------- Gemini layer (mocked: no real key or network used)
class FakeResp:
    def __init__(self, payload):
        self.payload = payload

    def raise_for_status(self):
        pass

    def json(self):
        return {"candidates": [{"content": {"parts": [{"text": self.payload}]}}]}


def use_gemini(monkeypatch, text_or_exc):
    monkeypatch.setenv("GEMINI_API_KEY", "unit-test-key")

    def fake_post(url, **kw):
        assert kw["headers"]["x-goog-api-key"] == "unit-test-key"  # key goes in a header, not the URL
        assert "unit-test-key" not in url
        if isinstance(text_or_exc, Exception):
            raise text_or_exc
        return FakeResp(text_or_exc)

    monkeypatch.setattr(main.httpx, "post", fake_post)


G_LOW = '{"risk_level":"LOW","scam_type":"None detected","confidence":0.9,"calm_explanation":"Looks fine.","next_steps":["Relax"],"ask_safe_word":false}'
G_MED = ('{"risk_level":"MEDIUM","scam_type":"Bank KYC Phishing","confidence":0.7,'
         '"calm_explanation":"This may be a KYC phishing attempt. Please verify with your bank.",'
         '"next_steps":["Call your bank on the number on your card"],"ask_safe_word":false}')


def test_gemini_cannot_lower_a_high_rule_result(monkeypatch):
    use_gemini(monkeypatch, G_LOW)
    d = analyze(main.SCENARIOS[0]["text"])
    assert d["risk_level"] == "HIGH" and d["engine"].startswith("gemini+rules")


def test_gemini_can_raise_risk_for_paraphrases(monkeypatch):
    use_gemini(monkeypatch, G_MED)
    d = analyze("somebody messaged me about my pension account and a form")
    assert d["risk_level"] == "MEDIUM" and d["scam_type"] == "Bank KYC Phishing" and d["engine"] == "gemini+rules"
    assert d["color"] == "yellow"


@pytest.mark.parametrize("bad", [
    RuntimeError("network down"), "not json at all", '{"risk_level":"EXTREME"}',
    '{"risk_level":"HIGH","scam_type":"Made Up","confidence":1,"calm_explanation":"x","next_steps":["a"]}',
    '{"risk_level":"HIGH","scam_type":"UPI/OTP Fraud","confidence":1,"calm_explanation":"This is definitely a scam.","next_steps":["a"]}',
])
def test_gemini_failures_fall_back_to_rules(monkeypatch, bad):
    use_gemini(monkeypatch, bad)
    d = analyze(main.SCENARIOS[1]["text"])
    assert d["engine"] == "rules" and d["risk_level"] == "HIGH"


def test_gemini_not_called_without_key(monkeypatch):
    monkeypatch.setattr(main.httpx, "post", lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not be called")))
    assert analyze(main.SCENARIOS[0]["text"])["engine"] == "rules"


# ---------------------------------------------------------------- repo hygiene
def test_no_secrets_committed_and_env_ignored():
    pat = re.compile(r"AIza[0-9A-Za-z_\-]{30,}|sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{30,}")
    skip = {".venv", ".git", "__pycache__", ".pytest_cache", "screenshots"}
    for p in ROOT.rglob("*"):
        if p.is_file() and not (set(p.relative_to(ROOT).parts) & skip) and p.suffix in {".py", ".js", ".html", ".css", ".md", ".txt", ".example", ".json", ""}:
            assert not pat.search(p.read_text(errors="ignore")), f"possible secret in {p}"
    gi = (ROOT / ".gitignore").read_text()
    assert ".env" in gi and ".venv" in gi and "__pycache__" in gi
    assert "GEMINI_API_KEY=" in (ROOT / ".env.example").read_text()
    assert re.search(r"GEMINI_API_KEY=\S", (ROOT / ".env.example").read_text()) is None  # blank value

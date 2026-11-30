import json, os, sys, time
from pathlib import Path
from playwright.sync_api import sync_playwright

"""Browser end-to-end check. Needs: pip install playwright && playwright install chromium.
Start the server first, then: python e2e/browser_check.py   (BASE_URL env var overrides the address)."""
BASE = os.environ.get("BASE_URL", "http://127.0.0.1:8000")
SHOTS = str(Path(__file__).resolve().parent.parent / "screenshots")
results, errors = [], []


def check(name, ok, detail=""):
    results.append((name, bool(ok), detail))
    print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail else ""))


INIT = """
window.__spoken = [];
if (window.speechSynthesis) {
  speechSynthesis.speak = (u) => { window.__spoken.push({text: u.text, rate: u.rate, lang: u.lang}); };
  speechSynthesis.cancel = () => {};
}
"""

FONT_AUDIT = """
() => {
  const bad = [];
  const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  while (walker.nextNode()) {
    const n = walker.currentNode;
    if (!n.textContent.trim()) continue;
    const el = n.parentElement;
    if (!el || el.closest('script,style,[hidden],.skip')) continue;
    const cs = getComputedStyle(el);
    if (cs.display === 'none' || cs.visibility === 'hidden') continue;
    const r = el.getBoundingClientRect();
    if (r.width === 0 || r.height === 0) continue;
    const fs = parseFloat(cs.fontSize);
    if (fs < 24) bad.push(el.tagName + '.' + el.className + ' ' + fs + 'px "' + n.textContent.trim().slice(0, 30) + '"');
  }
  return bad;
}
"""

with sync_playwright() as p:
    b = p.chromium.launch()

    def new_page(width=390, height=844, dsf=2, mobile=True, init=INIT):
        ctx = b.new_context(viewport={"width": width, "height": height}, device_scale_factor=dsf, is_mobile=mobile, has_touch=mobile)
        pg = ctx.new_page()
        pg.add_init_script(init)
        pg.on("pageerror", lambda e: errors.append("pageerror: " + str(e)))
        pg.on("console", lambda m: errors.append("console." + m.type + ": " + m.text) if m.type == "error" and "fonts.g" not in m.text and "ERR_" not in m.text else None)
        return ctx, pg

    # ---------- load, focus, layout ----------
    ctx, pg = new_page()
    pg.goto(BASE, wait_until="domcontentloaded")
    pg.wait_for_timeout(600)
    check("textarea #voiceInput is auto-focused", pg.evaluate("document.activeElement && document.activeElement.id") == "voiceInput")
    check("big mic button says TAP AND SPEAK", pg.inner_text("#micLabel").strip() == "TAP AND SPEAK")
    check("3-step tracker present", pg.locator("#steps li").count() == 3 and "Speak Naturally" in pg.inner_text("#steps"))
    check("4 demo buttons A-D", pg.locator("[data-scenario]").count() == 4)
    check("emergency family button visible", pg.locator("#emergencyBtn").is_visible())
    check("language indicator lists 5 languages", pg.locator(".langs li").count() == 5)
    fs = pg.evaluate(FONT_AUDIT)
    check("all visible text >= 24px", not fs, "; ".join(fs[:5]))
    ff = pg.evaluate("getComputedStyle(document.body).fontFamily")
    check("font stack starts with Plus Jakarta Sans", ff.startswith('"Plus Jakarta Sans"'), ff[:40])
    bg = pg.evaluate("getComputedStyle(document.body).backgroundColor")
    check("page loads scrolled to top (header visible)", pg.evaluate("scrollY") == 0, str(pg.evaluate("scrollY")))
    pg.screenshot(path=f"{SHOTS}/01-home-mobile.png", full_page=True)
    ctx.close()

    for w in (320, 360, 390, 768, 1280):
        ctx, pg = new_page(width=w, height=900, mobile=w < 700)
        pg.goto(BASE, wait_until="domcontentloaded"); pg.wait_for_timeout(300)
        pg.click('[data-scenario="digital_arrest"]'); pg.wait_for_selector("#resultBody:not([hidden])")
        sw = pg.evaluate("document.documentElement.scrollWidth")
        check(f"no horizontal overflow at {w}px (with result shown)", sw <= w, f"scrollWidth={sw}")
        ctx.close()

    # ---------- debounce (2.5 s) + countdown ----------
    ctx, pg = new_page()
    pg.goto(BASE, wait_until="domcontentloaded"); pg.wait_for_timeout(300)
    pg.click("#voiceInput")
    pg.keyboard.type("A man says he is from the police and wants me to transfer money to a safe account", delay=15)
    t_last = time.time()
    check("countdown shown after typing", pg.locator("#countdown").is_visible())
    pg.wait_for_timeout(1800)
    check("no result at ~1.8 s", pg.locator("#resultBody:not([hidden])").count() == 0)
    pg.keyboard.type(" now", delay=15)           # typing again must RESET the timer
    t_reset = time.time()
    pg.wait_for_timeout(1800)
    check("timer reset by new typing (no result 1.8 s after reset)", pg.locator("#resultBody:not([hidden])").count() == 0)
    pg.wait_for_selector("#resultBody:not([hidden])", timeout=5000)
    elapsed = time.time() - t_reset
    check("auto-submitted ~2.5 s after the last keystroke", 2.3 <= elapsed <= 3.4, f"{elapsed:.2f}s")
    check("countdown hidden after submit", not pg.locator("#countdown").is_visible())
    check("result is RED with STOP banner text", "HIGH RISK" in pg.inner_text("#resultHeadline") and "DO NOT SHARE OTP OR TRANSFER MONEY" in pg.inner_text("#resultHeadline").upper())
    ctx.close()

    # ---------- the four demos ----------
    ctx, pg = new_page()
    pg.goto(BASE, wait_until="domcontentloaded"); pg.wait_for_timeout(300)
    for sid, typ in [("digital_arrest", "Digital Arrest"), ("upi_otp", "UPI/OTP"), ("electricity", "Electricity"), ("family_emergency", "Family")]:
        pg.evaluate("window.__spoken.length = 0")
        pg.click(f'[data-scenario="{sid}"]')
        pg.wait_for_function("document.querySelector('#resultCard').className.includes('red') && !document.querySelector('#resultBody').hidden", timeout=5000)
        check(f"demo {sid}: filled textarea + RED + type '{typ}'", len(pg.input_value("#voiceInput")) > 50 and typ in pg.inner_text("#scamType"), pg.inner_text("#scamType"))
        n_steps = pg.locator("#steps-list li").count()
        check(f"demo {sid}: numbered safety steps", n_steps >= 4, str(n_steps))
        check(f"demo {sid}: safe-word section visible", pg.locator("#safeCard").is_visible())
        sp = pg.evaluate("window.__spoken")
        check(f"demo {sid}: TTS spoke at rate 0.9", len(sp) == 1 and abs(sp[0]["rate"] - 0.9) < 1e-3, json.dumps(sp)[:90])
        if sid == "digital_arrest":
            check("spoken text matches the brief", sp[0]["text"].startswith("Please stop and take a deep breath. Do not share your OTP or transfer money."))
            pg.wait_for_timeout(1300); pg.locator("#resultCard").screenshot(path=f"{SHOTS}/02-result-red-mobile.png")
            pg.locator("#steps li.active").first.scroll_into_view_if_needed()
            check("tracker at step 3 after result", pg.evaluate("document.querySelector('#steps li.active').dataset.step") == "3")
    ctx.close()

    # ---------- yellow / green / unclear / manual button ----------
    ctx, pg = new_page()
    pg.goto(BASE, wait_until="domcontentloaded"); pg.wait_for_timeout(300)
    for text, cls, label in [
        ("Someone called pretending to be a CBI officer.", "yellow", "Suspicious activity"),
        ("I went to the market today and bought vegetables for dinner", "green", "No obvious scam indicators detected"),
        ("hello", "grey", "repeat"),
        ("Electricity bill pay pannala na connection cut pannuvom.", "yellow", "Suspicious"),
    ]:
        pg.fill("#voiceInput", text)
        pg.click("#analyseBtn")
        pg.wait_for_function(f"document.querySelector('#resultCard').className.includes('{cls}')", timeout=5000)
        check(f"manual Analyse -> {cls.upper()} for {text[:35]!r}", label.lower() in pg.inner_text("#resultHeadline").lower(), pg.inner_text("#resultHeadline")[:60])
        if cls == "yellow" and "CBI" in text:
            pg.wait_for_timeout(900); pg.locator("#resultCard").screenshot(path=f"{SHOTS}/03-result-yellow-mobile.png")
        if cls == "green":
            pg.wait_for_timeout(900); pg.locator("#resultCard").screenshot(path=f"{SHOTS}/04-result-green-mobile.png")
    ctx.close()

    # ---------- family alert + voice commands ----------
    ctx, pg = new_page()
    pg.goto(BASE, wait_until="domcontentloaded"); pg.wait_for_timeout(300)
    pg.fill("#userName", "Dadaji"); pg.fill("#sonName", "Arun"); pg.click("#saveBtn")
    pg.click("#emergencyBtn"); pg.wait_for_selector("#receiptCard:not([hidden])")
    check("emergency button shows SIMULATED receipt", "SIMULATED" in pg.inner_text("#receiptCard") and "NOTHING WAS SENT" in pg.inner_text("#receiptCard"))
    check("receipt has id + time", pg.inner_text("#rcId").startswith("SIM-") and len(pg.inner_text("#rcTime")) > 5)
    pg.fill("#voiceInput", "Call my son"); pg.click("#analyseBtn")
    pg.wait_for_function("document.querySelector('#rcTo').textContent.includes('Arun')", timeout=5000)
    check("voice command 'Call my son' -> simulated call to Arun", "Simulated" in pg.inner_text("#rcChan") and "Arun" in pg.inner_text("#rcTo"), pg.inner_text("#rcChan"))
    check("command did not show a scam result", pg.locator("#resultCard").is_hidden())
    pg.fill("#voiceInput", "Notify my daughter"); pg.click("#analyseBtn")
    pg.wait_for_function("document.querySelector('#rcTo').textContent.includes('Daughter')", timeout=5000)
    check("voice command 'Notify my daughter' works", "WhatsApp" in pg.inner_text("#rcChan"))
    pg.fill("#voiceInput", "Alert my family"); pg.click("#analyseBtn")
    pg.wait_for_function("document.querySelector('#rcTo').textContent.includes('Family')", timeout=5000)
    pg.wait_for_timeout(900); pg.locator("#receiptCard").screenshot(path=f"{SHOTS}/05-family-alert-simulated-mobile.png")
    check("voice command 'Alert my family' works", True)
    ctx.close()

    # ---------- safe word ----------
    ctx, pg = new_page()
    pg.goto(BASE, wait_until="domcontentloaded"); pg.wait_for_timeout(300)
    pg.click('[data-scenario="family_emergency"]'); pg.wait_for_selector("#safeCard:not([hidden])")
    pg.fill("#safeCheck", "anything"); pg.click("#safeCheckBtn")
    check("no safe word set -> tells user to set one", "not set a safe word" in pg.inner_text("#safeResult"))
    pg.fill("#safeWord", "Mango Tree"); pg.click("#saveBtn")
    check("safe word field cleared after save", pg.input_value("#safeWord") == "")
    stored = pg.evaluate("JSON.stringify(Object.assign({}, localStorage))")
    check("safe word NOT stored in plain text", "mango" not in stored.lower(), stored[:100])
    prompt = pg.inner_text("#safeCard")
    check("verification prompt does not reveal the word", "mango" not in prompt.lower())
    check("safe-word input is a password field", pg.get_attribute("#safeCheck", "type") == "password")
    pg.fill("#safeCheck", "banana"); pg.click("#safeCheckBtn")
    check("wrong word -> warns, no money", "does not match" in pg.inner_text("#safeResult") and "Do not send money" in pg.inner_text("#safeResult"))
    pg.fill("#safeCheck", "  MANGO tree "); pg.click("#safeCheckBtn")
    check("right word (case/space-insensitive) -> matches but 'not proof'", "matches" in pg.inner_text("#safeResult") and "not proof" in pg.inner_text("#safeResult"))
    check("explains codeword is not guaranteed proof", "not proof" in pg.inner_text("#safeCard"))
    pg.locator("#safeCard").screenshot(path=f"{SHOTS}/06-safe-word-mobile.png")
    ctx.close()

    # ---------- mic: honest in both browsers-with and without SpeechRecognition ----------
    NO_SR = INIT + "delete window.SpeechRecognition; delete window.webkitSpeechRecognition;"
    ctx, pg = new_page(init=NO_SR)
    pg.goto(BASE, wait_until="domcontentloaded"); pg.wait_for_timeout(300)
    pg.click("#micBtn")
    st = pg.inner_text("#micStatus")
    check("no SpeechRecognition -> mic does NOT pretend to listen", "Wispr Flow" in st and "listening" not in st.lower().replace("cannot listen", "") and "LISTENING" not in pg.inner_text("#micLabel"), st[:80])
    check("mic click focuses the textarea (Wispr Flow target)", pg.evaluate("document.activeElement.id") == "voiceInput")
    ctx.close()
    ctx, pg = new_page()
    pg.goto(BASE, wait_until="domcontentloaded"); pg.wait_for_timeout(300)
    has_sr = pg.evaluate("!!(window.SpeechRecognition || window.webkitSpeechRecognition)")
    pg.click("#micBtn"); pg.wait_for_timeout(1500)
    label = pg.inner_text("#micLabel").strip()
    check("mic with SpeechRecognition API (headless, no mic): ends in honest state", label in ("TAP AND SPEAK",) or "LISTENING" in label, f"has_sr={has_sr} label={label!r} status={pg.inner_text('#micStatus')[:70]!r}")
    ctx.close()

    # ---------- failure handling + XSS ----------
    ctx, pg = new_page()
    pg.goto(BASE, wait_until="domcontentloaded"); pg.wait_for_timeout(300)
    pg.route("**/api/analyze", lambda r: r.abort())
    pg.fill("#voiceInput", "Police says send money now"); pg.click("#analyseBtn")
    pg.wait_for_selector("#resultBody:not([hidden])")
    check("server down -> friendly message, no crash", "could not reach" in pg.inner_text("#resultHeadline").lower() and "do not share" in pg.inner_text("#explanation").lower())
    pg.unroute("**/api/analyze")
    pg.fill("#voiceInput", '<img src=x onerror="window.__xss=1"> police arrest transfer money <script>window.__xss=2</script>')
    pg.click("#analyseBtn"); pg.wait_for_function("document.querySelector('#resultCard').className.includes('red')")
    pg.wait_for_timeout(300)
    check("XSS attempt is not executed and injects no elements", pg.evaluate("window.__xss") is None and pg.locator("#resultCard img, #resultCard script").count() == 0, str(pg.evaluate("window.__xss")))
    pg.click("#clearBtn")
    check("Clear resets the screen", pg.input_value("#voiceInput") == "" and pg.locator("#resultCard").is_hidden())
    ctx.close()

    # ---------- desktop screenshots ----------
    ctx, pg = new_page(width=1280, height=900, dsf=1, mobile=False)
    pg.goto(BASE, wait_until="domcontentloaded"); pg.wait_for_timeout(500)
    pg.screenshot(path=f"{SHOTS}/07-home-desktop.png", full_page=True)
    pg.click('[data-scenario="upi_otp"]'); pg.wait_for_selector("#resultBody:not([hidden])"); pg.wait_for_timeout(800)
    pg.screenshot(path=f"{SHOTS}/08-result-red-desktop.png")
    ctx.close()

    b.close()

print("\nJS errors:", errors or "none")
failed = [r for r in results if not r[1]]
print(f"\n{len(results) - len(failed)}/{len(results)} checks passed")
sys.exit(1 if failed or errors else 0)

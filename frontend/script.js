/* KavachCall frontend. Plain JS, no build step.
 * Honesty rules baked in:
 *  - The big mic button only claims to listen when the browser's own speech recognition
 *    really started. Otherwise it tells the user to use Wispr Flow (types into the box) or type.
 *  - Family alerts are SIMULATED and labelled as such.
 *  - Server text is inserted with textContent only (never innerHTML).
 */
(() => {
  "use strict";

  const DEBOUNCE_MS = 2500;
  const SPEECH_RATE = 0.9;
  const $ = (id) => document.getElementById(id);
  const els = {
    input: $("voiceInput"), micBtn: $("micBtn"), micLabel: $("micLabel"), micStatus: $("micStatus"),
    analyseBtn: $("analyseBtn"), clearBtn: $("clearBtn"), dictLang: $("dictLang"),
    countdown: $("countdown"), fill: $("countdownFill"), cdText: $("countdownText"),
    steps: document.querySelectorAll("#steps li"),
    resultCard: $("resultCard"), scanning: $("scanning"), resultBody: $("resultBody"),
    banner: $("banner"), bannerIcon: $("bannerIcon"), headline: $("resultHeadline"),
    scamType: $("scamType"), confidence: $("confidence"), explanation: $("explanation"),
    stepsList: $("steps-list"), signalsBox: $("signalsBox"), signals: $("signals"),
    detLang: $("detLang"), normText: $("normText"), disclaimer: $("disclaimer"),
    resultFamilyBtn: $("resultFamilyBtn"), speakAgainBtn: $("speakAgainBtn"), emergencyBtn: $("emergencyBtn"),
    safeCard: $("safeCard"), safeCheck: $("safeCheck"), safeCheckBtn: $("safeCheckBtn"), safeResult: $("safeResult"),
    receiptCard: $("receiptCard"), receiptMsg: $("receiptMsg"), rcTo: $("rcTo"), rcChan: $("rcChan"),
    rcId: $("rcId"), rcTime: $("rcTime"), rcNotice: $("rcNotice"),
    userName: $("userName"), sonName: $("sonName"), daughterName: $("daughterName"), safeWord: $("safeWord"),
    saveBtn: $("saveBtn"), saveStatus: $("saveStatus"), voiceToggle: $("voiceToggle"),
  };

  const state = { timer: null, raf: null, deadline: 0, reqId: 0, last: null, lastText: "", scenarios: null };
  const reduceMotion = window.matchMedia && matchMedia("(prefers-reduced-motion: reduce)").matches;

  /* ---------------- storage (wrapped: private mode can throw) ---------------- */
  const store = {
    get(k, d = "") { try { return localStorage.getItem(k) ?? d; } catch { return d; } },
    set(k, v) { try { localStorage.setItem(k, v); return true; } catch { return false; } },
  };

  /* ---------------- progress tracker ---------------- */
  function setStep(n) {
    els.steps.forEach((li) => {
      const s = Number(li.dataset.step);
      li.classList.toggle("active", s === n);
      li.classList.toggle("done", s < n);
      if (s === n) li.setAttribute("aria-current", "step"); else li.removeAttribute("aria-current");
    });
  }

  /* ---------------- debounce + countdown ---------------- */
  function cancelCountdown() {
    clearTimeout(state.timer); cancelAnimationFrame(state.raf);
    state.timer = state.raf = null; els.countdown.hidden = true; els.fill.style.width = "0";
  }
  function startCountdown() {
    cancelCountdown();
    if (!els.input.value.trim()) return;
    state.deadline = performance.now() + DEBOUNCE_MS;
    els.countdown.hidden = false;
    state.timer = setTimeout(() => { cancelCountdown(); analyse(); }, DEBOUNCE_MS);
    const tick = () => {
      const left = Math.max(0, state.deadline - performance.now());
      els.fill.style.width = (100 * (1 - left / DEBOUNCE_MS)).toFixed(1) + "%";
      els.cdText.textContent = `Checking in ${(left / 1000).toFixed(1)} s. Keep talking or typing to wait.`;
      if (left > 0 && state.timer) state.raf = requestAnimationFrame(tick);
    };
    tick();
  }
  function onUserInput() { setStep(1); startCountdown(); }

  /* ---------------- browser dictation (optional, real) ---------------- */
  const SR = window.SpeechRecognition || window.webkitSpeechRecognition;
  let rec = null, listening = false, baseText = "";
  function micStatus(msg) { els.micStatus.textContent = msg; }
  function setListening(on) {
    listening = on;
    els.micBtn.classList.toggle("listening", on);
    els.micBtn.setAttribute("aria-pressed", String(on));
    els.micLabel.textContent = on ? "LISTENING... TAP TO STOP" : "TAP AND SPEAK";
  }
  function stopListening() { try { rec && rec.stop(); } catch { /* ignore */ } setListening(false); }
  function toggleMic() {
    els.input.focus();
    if (listening) { stopListening(); micStatus("Stopped listening."); return; }
    if (!SR) {
      micStatus("This browser cannot listen by itself. The box is ready: hold your Wispr Flow key and speak, or type.");
      return;
    }
    try {
      rec = new SR();
      rec.lang = els.dictLang.value; rec.interimResults = true; rec.continuous = true;
      baseText = els.input.value.trim() ? els.input.value.trim() + " " : "";
      rec.onstart = () => { setListening(true); micStatus("I am listening. Speak now."); };
      rec.onresult = (e) => {
        let t = ""; for (let i = 0; i < e.results.length; i++) t += e.results[i][0].transcript;
        els.input.value = baseText + t; onUserInput();
      };
      rec.onerror = (e) => {
        setListening(false);
        const msgs = {
          "not-allowed": "Microphone permission was blocked. You can still use Wispr Flow in the box, or type.",
          "service-not-allowed": "Microphone permission was blocked. You can still use Wispr Flow in the box, or type.",
          "no-speech": "I did not hear anything. Tap the button and try again.",
          "audio-capture": "No microphone was found. You can type or use Wispr Flow in the box.",
          "network": "Browser dictation needs the internet here. Wispr Flow or typing still works.",
        };
        micStatus(msgs[e.error] || "Dictation stopped. You can type or use Wispr Flow in the box.");
      };
      rec.onend = () => { if (listening) { setListening(false); micStatus("Finished listening."); } };
      rec.start();
    } catch {
      setListening(false);
      micStatus("Could not start dictation. Please use Wispr Flow in the box, or type.");
    }
  }

  /* ---------------- text to speech ---------------- */
  let voices = [];
  const loadVoices = () => { try { voices = speechSynthesis.getVoices(); } catch { voices = []; } };
  if ("speechSynthesis" in window) { loadVoices(); speechSynthesis.onvoiceschanged = loadVoices; }
  function speak(text, lang, fallbackEn) {
    if (!("speechSynthesis" in window) || !els.voiceToggle.checked || !text) return;
    try {
      speechSynthesis.cancel();
      let useText = text, useLang = lang || "en-IN";
      const base = useLang.split("-")[0];
      const has = voices.some((v) => v.lang && v.lang.toLowerCase().startsWith(base));
      if (!has && base !== "en" && fallbackEn) { useText = fallbackEn; useLang = "en-IN"; }
      const u = new SpeechSynthesisUtterance(useText);
      u.lang = useLang; u.rate = SPEECH_RATE; u.pitch = 1; u.volume = 1;
      const match = voices.find((v) => v.lang === useLang) || voices.find((v) => v.lang && v.lang.startsWith(useLang.split("-")[0]));
      if (match) u.voice = match;
      speechSynthesis.speak(u);
    } catch { /* speech is a bonus, never block the UI */ }
  }

  /* ---------------- API ---------------- */
  async function api(path, body) {
    const res = await fetch(path, { method: body ? "POST" : "GET", headers: body ? { "Content-Type": "application/json" } : undefined, body: body ? JSON.stringify(body) : undefined });
    if (!res.ok) throw new Error("HTTP " + res.status);
    return res.json();
  }

  /* ---------------- analyse ---------------- */
  async function analyse() {
    cancelCountdown();
    const text = els.input.value.trim();
    if (listening) stopListening();
    if (!text) { micStatus("Please say or type something first."); els.input.focus(); return; }
    const id = ++state.reqId;
    state.lastText = text;
    setStep(2);
    els.resultCard.hidden = false; els.resultCard.className = "card result";
    els.resultBody.hidden = true; els.scanning.hidden = false; els.safeCard.hidden = true;
    els.analyseBtn.disabled = true;
    try {
      const r = await api("/api/analyze", { transcript: text });
      if (id !== state.reqId) return; // a newer request replaced this one
      if (r.intent === "family_alert") { els.resultCard.hidden = true; setStep(1); await familyAlert(r.family_command); return; }
      renderResult(r);
    } catch {
      if (id !== state.reqId) return;
      els.scanning.hidden = true; els.resultBody.hidden = false;
      els.resultCard.className = "card result grey";
      setBanner("grey", "I COULD NOT REACH THE CHECKER");
      els.scamType.textContent = "Connection problem"; els.confidence.textContent = "n/a";
      els.explanation.textContent = "The KavachCall server did not answer. If you are worried right now, do not share OTPs or send money, and call someone you trust.";
      fillList(els.stepsList, ["Check that the KavachCall server is running, then tap Analyse now again.", "Meanwhile, do not share OTPs or send money."]);
      els.signalsBox.hidden = true; state.last = null;
    } finally {
      if (id === state.reqId) els.analyseBtn.disabled = false;
    }
  }

  const ICONS = {
    red: '<polygon points="20,4 44,4 60,20 60,44 44,60 20,60 4,44 4,20" fill="#fff"/><text x="32" y="38" text-anchor="middle" font-size="17" font-weight="800" fill="#DC2626" font-family="sans-serif">STOP</text>',
    yellow: '<path d="M32 6 3 56h58z" fill="#fff"/><path d="M32 24v16" stroke="#B45309" stroke-width="6" stroke-linecap="round"/><circle cx="32" cy="48" r="3.5" fill="#B45309"/>',
    green: '<circle cx="32" cy="32" r="28" fill="#fff"/><path d="m18 33 9 9 19-20" fill="none" stroke="#047857" stroke-width="6" stroke-linecap="round" stroke-linejoin="round"/>',
    grey: '<circle cx="32" cy="32" r="28" fill="#fff"/><path d="M24 25a8 8 0 1 1 11 7c-3 1-3 4-3 6" fill="none" stroke="#475569" stroke-width="5" stroke-linecap="round"/><circle cx="32" cy="48" r="3.5" fill="#475569"/>',
  };
  const HEADLINES = {
    red: "HIGH RISK – STOP. DO NOT SHARE OTP OR TRANSFER MONEY.",
    yellow: "Suspicious activity. Verify independently.",
    green: "No obvious scam indicators detected.",
    grey: "I did not catch that. Please repeat.",
  };
  function setBanner(color, text) {
    els.bannerIcon.innerHTML = ICONS[color]; // static, trusted markup only
    els.headline.textContent = text || HEADLINES[color];
  }
  function fillList(ul, items) {
    ul.replaceChildren(...items.map((t) => { const li = document.createElement("li"); li.textContent = t; return li; }));
  }

  function renderResult(r) {
    state.last = r;
    const color = r.color || "grey";
    els.resultCard.className = "card result " + color;
    setBanner(color);
    els.scamType.textContent = r.scam_type || "";
    els.confidence.textContent = r.risk_level === "UNCLEAR" ? "n/a" : Math.round((r.confidence || 0) * 100) + "%";
    els.explanation.textContent = r.calm_explanation || "";
    fillList(els.stepsList, r.next_steps || []);
    const sig = r.signals || [];
    els.signalsBox.hidden = sig.length === 0; fillList(els.signals, sig);
    els.detLang.textContent = r.detected_language || "";
    els.normText.textContent = r.normalized_text || "";
    els.disclaimer.textContent = (r.disclaimer || "") + (r.engine ? ` Engine: ${r.engine}.` : "");
    els.resultFamilyBtn.hidden = !(r.risk_level === "HIGH" || r.risk_level === "MEDIUM");
    els.safeCard.hidden = !r.ask_safe_word; els.safeResult.textContent = ""; els.safeResult.className = "status"; els.safeCheck.value = "";
    els.scanning.hidden = true; els.resultBody.hidden = false;
    setStep(3);
    els.headline.focus({ preventScroll: true });
    els.resultCard.scrollIntoView({ behavior: reduceMotion ? "auto" : "smooth", block: "start" });
    if (r.risk_level === "HIGH" || r.risk_level === "MEDIUM") speak(r.spoken_warning, r.spoken_lang, r.spoken_warning_en);
  }

  /* ---------------- family alert (SIMULATED) ---------------- */
  async function familyAlert(cmd) {
    const recipient = (cmd && cmd.recipient) || "Family";
    const action = (cmd && cmd.action) || "alert";
    const names = { Son: els.sonName.value || store.get("kc_son"), Daughter: els.daughterName.value || store.get("kc_daughter") };
    try {
      const r = await api("/api/family-alert", {
        recipient, action, contact_name: names[recipient] || null,
        user_name: els.userName.value || store.get("kc_user") || null,
        scam_type: state.last && state.last.scam_type || null,
      });
      els.receiptMsg.textContent = r.message;
      els.rcTo.textContent = r.contact_name + (r.contact_name !== r.recipient ? ` (${r.recipient})` : "");
      els.rcChan.textContent = r.channels.map((c) => `${c.name}: ${c.status}`).join("; ");
      els.rcId.textContent = r.receipt_id;
      els.rcTime.textContent = new Date(r.timestamp).toLocaleString();
      els.rcNotice.textContent = r.notice;
      els.receiptCard.hidden = false;
      els.receiptCard.scrollIntoView({ behavior: reduceMotion ? "auto" : "smooth", block: "start" });
      speak("I have prepared a simulated alert for your family. In this demo, no real message was sent.", "en-IN", null);
    } catch {
      micStatus("I could not reach the server to prepare the alert. Please call your family directly.");
    }
  }

  /* ---------------- safe word ---------------- */
  async function hashWord(w) {
    const norm = w.trim().toLowerCase();
    if (window.crypto && crypto.subtle) {
      const salt = store.get("kc_salt") || (() => { const s = crypto.randomUUID ? crypto.randomUUID() : String(Math.random()); store.set("kc_salt", s); return s; })();
      const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(salt + "|" + norm));
      return "h:" + Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, "0")).join("");
    }
    return "p:" + norm; // insecure-context fallback (e.g. plain http on a LAN)
  }
  async function saveSettings() {
    store.set("kc_user", els.userName.value.trim()); store.set("kc_son", els.sonName.value.trim());
    store.set("kc_daughter", els.daughterName.value.trim());
    let msg = "Saved in this browser.";
    if (els.safeWord.value.trim()) {
      store.set("kc_safe", await hashWord(els.safeWord.value));
      els.safeWord.value = "";
      msg = "Saved. Your safe word is hidden and stored only in this browser.";
    }
    els.saveStatus.className = "status ok"; els.saveStatus.textContent = msg;
  }
  async function checkSafeWord() {
    const saved = store.get("kc_safe"), typed = els.safeCheck.value;
    const out = els.safeResult;
    if (!saved) { out.className = "status bad"; out.textContent = "You have not set a safe word yet. Set one in Family settings below, and agree on it with your family in person."; return; }
    if (!typed.trim()) { out.className = "status bad"; out.textContent = "Please type the word the caller said."; return; }
    const ok = (await hashWord(typed)) === saved;
    els.safeCheck.value = "";
    if (ok) { out.className = "status ok"; out.textContent = "The word matches. Stay careful: this is an extra check, not proof. Still call them back on their saved number."; }
    else { out.className = "status bad"; out.textContent = "That does not match. Do not send money. Hang up and call your family member on their saved number."; }
  }

  /* ---------------- demo scenarios ---------------- */
  async function runScenario(id) {
    try {
      if (!state.scenarios) state.scenarios = await api("/api/scenarios");
      const s = state.scenarios.find((x) => x.id === id);
      if (!s) return;
      els.input.value = s.text; cancelCountdown(); await analyse();
    } catch { micStatus("I could not load the example. Is the server running?"); }
  }

  /* ---------------- wiring ---------------- */
  els.input.addEventListener("input", onUserInput);
  els.input.addEventListener("keydown", (e) => { if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); analyse(); } });
  els.micBtn.addEventListener("click", toggleMic);
  els.analyseBtn.addEventListener("click", analyse);
  els.clearBtn.addEventListener("click", () => {
    cancelCountdown(); stopListening(); state.reqId++; els.input.value = ""; els.resultCard.hidden = true;
    els.safeCard.hidden = true; els.receiptCard.hidden = true; micStatus(""); setStep(1);
    try { speechSynthesis.cancel(); } catch { /* ignore */ } els.input.focus();
  });
  els.emergencyBtn.addEventListener("click", () => familyAlert({ recipient: "Family", action: "alert" }));
  els.resultFamilyBtn.addEventListener("click", () => familyAlert({ recipient: "Family", action: "alert" }));
  els.speakAgainBtn.addEventListener("click", () => { const r = state.last; if (r) speak(r.spoken_warning, r.spoken_lang, r.spoken_warning_en); });
  document.querySelectorAll("[data-scenario]").forEach((b) => b.addEventListener("click", () => runScenario(b.dataset.scenario)));
  document.querySelectorAll("[data-cmd]").forEach((b) => b.addEventListener("click", () => { els.input.value = b.dataset.cmd; analyse(); }));
  els.safeCheckBtn.addEventListener("click", checkSafeWord);
  els.saveBtn.addEventListener("click", saveSettings);
  els.voiceToggle.addEventListener("change", () => { store.set("kc_voice", els.voiceToggle.checked ? "1" : "0"); if (!els.voiceToggle.checked) { try { speechSynthesis.cancel(); } catch { /* ignore */ } } });

  // restore settings
  els.userName.value = store.get("kc_user"); els.sonName.value = store.get("kc_son"); els.daughterName.value = store.get("kc_daughter");
  els.voiceToggle.checked = store.get("kc_voice", "1") !== "0";
  if (!SR) micStatus("Tip: this browser has no built-in dictation. Use Wispr Flow in the box below, or type.");
  // The textarea is auto-focused (Wispr Flow target) but the browser must not scroll past the header on load.
  els.input.focus({ preventScroll: true });
  window.scrollTo(0, 0);
  requestAnimationFrame(() => window.scrollTo(0, 0));
  window.addEventListener("load", () => window.scrollTo(0, 0));
})();

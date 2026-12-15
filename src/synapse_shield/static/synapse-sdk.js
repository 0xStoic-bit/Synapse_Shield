/**
 * Synapse Shield SDK v0.12.3 - Cryptographic Behavioral & Mobile Biometric Telemetry Collector
 * Next-Gen Open-Source Behavioral Biometrics & Bot Mitigation Engine (Desktop + Mobile SDK v2.0)
 */

(function (window) {
  "use strict";

  // Safe UTF-8 Base64 Encoder (MDN standard fallback for non-Latin1 / Unicode characters)
  function safeBtoa(str) {
    try {
      return window.btoa(str);
    } catch (e) {
      return window.btoa(
        encodeURIComponent(str).replace(/%([0-9A-F]{2})/g, function (_, p1) {
          return String.fromCharCode(parseInt(p1, 16));
        })
      );
    }
  }

  // Get pristine Function.prototype.toString using a transient iframe to defeat prototype hooks
  function getCleanFunctionToString() {
    try {
      if (typeof document === "undefined" || !document.createElement) {
        return Function.prototype.toString;
      }
      const iframe = document.createElement("iframe");
      iframe.style.display = "none";
      const root = document.body || document.documentElement;
      if (!root) return Function.prototype.toString;
      root.appendChild(iframe);
      const cleanToString = iframe.contentWindow.Function.prototype.toString;
      root.removeChild(iframe);
      return cleanToString;
    } catch (e) {
      return Function.prototype.toString;
    }
  }

  // Extract WebGL unmasked renderer string once for anti-emulator hardware verification
  function getWebGLRenderer() {
    try {
      if (typeof document === "undefined" || !document.createElement) return "";
      const canvas = document.createElement("canvas");
      const gl = canvas.getContext("webgl") || canvas.getContext("experimental-webgl");
      if (!gl) return "";
      const debugInfo = gl.getExtension("WEBGL_debug_renderer_info");
      if (debugInfo) {
        return String(gl.getParameter(debugInfo.UNMASKED_RENDERER_WEBGL) || "");
      }
      return String(gl.getParameter(gl.RENDERER) || "");
    } catch (e) {
      return "";
    }
  }

  // Dynamic Proof of Work Leading Zero Hex Validator
  function checkLeadingZeroHex(hashArray, difficulty) {
    const fullBytes = Math.floor(difficulty / 2);
    for (let i = 0; i < fullBytes; i++) {
      if (hashArray[i] !== 0) return false;
    }
    if (difficulty % 2 !== 0) {
      if ((hashArray[fullBytes] >> 4) !== 0) return false;
    }
    return true;
  }

  // Checks whether a request body can be resent on an HTTP 429 PoW retry
  function canResendBody(body) {
    if (body === undefined || body === null) return true;
    if (typeof ReadableStream !== "undefined" && body instanceof ReadableStream) return false;
    if (typeof body === "object" && typeof body.getReader === "function") return false;
    if (typeof body === "object" && typeof body.pipe === "function") return false;
    if (typeof body === "string") return true;
    if (typeof URLSearchParams !== "undefined" && body instanceof URLSearchParams) return true;
    if (typeof FormData !== "undefined" && body instanceof FormData) return true;
    if (typeof Blob !== "undefined" && body instanceof Blob) return true;
    if (typeof ArrayBuffer !== "undefined" && (body instanceof ArrayBuffer || ArrayBuffer.isView(body))) return true;
    if (typeof body === "object" && (body.constructor === Object || Array.isArray(body))) return true;
    return false;
  }

  // Frequent digraphs for client-side zero-PII linguistic scoring
  const FREQUENT_DIGRAPHS = new Set([
    "th", "er", "on", "an", "re", "he", "in", "ed", "nd", "ha",
    "at", "en", "es", "of", "or", "nt", "ea", "ti", "to", "it",
    "st", "io", "le", "is", "ou", "ar", "as", "de", "rt", "ve",
    "la", "le", "ik", "ak", "el", "al", "ma", "me", "ba", "ka"
  ]);

  // Zero-PII: only keys on a closed allow-list of UI Events control keys ("Enter", "ArrowLeft",
  // "Unidentified", "F1", ...) may leave the browser by name. Anything else is printed text and is
  // masked — including values longer than one UTF-16 unit (emoji, ligature keys such as "لا",
  // combining sequences, and Turkish "İ" whose lower-case form is two code units).
  const NAMED_KEYS = new Set([
    "enter", "backspace", "tab", "shift", "control", "alt", "altgraph", "meta",
    "capslock", "escape", "arrowleft", "arrowright", "arrowup", "arrowdown", "home", "end",
    "pageup", "pagedown", "insert", "delete", "dead", "process", "unidentified", "numlock",
    "scrolllock", "contextmenu", "pause", "printscreen", "clear", "compose", "f1", "f2",
    "f3", "f4", "f5", "f6", "f7", "f8", "f9", "f10",
    "f11", "f12", "f13", "f14", "f15", "f16", "f17", "f18",
    "f19", "f20", "f21", "f22", "f23", "f24",
  ]);
  function telemetryKeyName(key, isSensitive) {
    if (!key) return "unknown";
    if (isSensitive || !NAMED_KEYS.has(key.toLowerCase())) return "masked";
    return key.toLowerCase();
  }

  // Sensitive input detection for Zero-PII keystroke protection (GDPR / HIPAA / PCI-DSS compliance)
  function isSensitiveInput(target) {
    if (!target) return false;
    try {
      const type = (target.getAttribute && target.getAttribute("type")) || target.type || "";
      const name = (target.getAttribute && target.getAttribute("name")) || target.name || "";
      const id = target.id || "";
      const autocomplete = (target.getAttribute && target.getAttribute("autocomplete")) || target.autocomplete || "";
      const sensitiveRegex = /password|passcode|secret|pin|cvv|cvc|card|credit|security_code|token/i;
      const tLower = String(type).toLowerCase();
      const aLower = String(autocomplete).toLowerCase();
      if (
        tLower === "password" ||
        aLower === "current-password" ||
        aLower === "new-password" ||
        aLower === "cc-number" ||
        aLower === "cc-csc"
      ) {
        return true;
      }
      if (sensitiveRegex.test(String(name)) || sensitiveRegex.test(String(id))) {
        return true;
      }
    } catch (e) {}
    return false;
  }

  // Server freshness contract (tokens.py verify_and_consume_token), applied with a 100 ms safety margin:
  //   token age >= 1.5 s; telemetry span <= token age + 0.5 s (Time Travel);
  //   epoch-ms timestamps: min_t >= challenge_ts - 5 s (Stale Telemetry) and max_t <= now + 2 s.
  const MIN_CHALLENGE_AGE_MS = 1600;
  const STALE_LIMIT_MS = 4900;
  const SPAN_SLACK_MS = 400;
  // Retry after a fresh challenge: wait at most this long, then send the most recent window that fits.
  const MAX_RETRY_WAIT_MS = 3000;
  // ...unless that window would leave fewer than 3 mouse points while the session had them (engine.py rejects
  // 0-2 point "teleport" sessions); then wait up to this long so the last 3 points fit.
  const MAX_MOUSE_GUARD_WAIT_MS = 8000;
  const EVENT_TIME_FIELDS = ["t", "down", "up", "time"];

  function parseChallengeTs(challenge) {
    if (typeof challenge !== "string") return null;
    const parts = challenge.split(".");
    if (parts.length < 2) return null;
    const parsed = parseInt(parts[1], 10);
    return isNaN(parsed) ? null : parsed;
  }

  function eventMinTime(ev) {
    let min = Infinity;
    EVENT_TIME_FIELDS.forEach((f) => {
      if (ev && typeof ev[f] === "number" && ev[f] < min) min = ev[f];
    });
    return min;
  }

  function eventBounds(lists) {
    let min = Infinity;
    let max = -Infinity;
    lists.forEach((list) => list.forEach((ev) => {
      EVENT_TIME_FIELDS.forEach((f) => {
        const v = ev ? ev[f] : undefined;
        if (typeof v === "number") {
          if (v < min) min = v;
          if (v > max) max = v;
        }
      });
    }));
    return min === Infinity ? null : { min: min, max: max };
  }

  // Keeps only the events the server can accept with a challenge issued at `challengeTs` and `ageMs` old:
  // the most recent window of length age + 0.4 s and, for epoch timestamps, nothing older than challenge_ts - 4.9 s.
  // An event is dropped as a whole when any of its time fields (t / down / up) falls outside the window.
  function fitEventLists(lists, challengeTs, ageMs) {
    const b = eventBounds(lists);
    if (!b) return lists;
    let cutoff = b.max - Math.max(0, ageMs) - SPAN_SLACK_MS;
    if (b.min > 10000000000 && typeof challengeTs === "number") {
      cutoff = Math.max(cutoff, challengeTs - STALE_LIMIT_MS);
    }
    return lists.map((list) => list.filter((ev) => eventMinTime(ev) >= cutoff));
  }

  function shiftEventLists(lists, delta) {
    lists.forEach((list) => list.forEach((ev) => {
      EVENT_TIME_FIELDS.forEach((f) => {
        if (ev && typeof ev[f] === "number") ev[f] += delta;
      });
    }));
  }

  // Zero-PII input-path counters: only the kind of an insertion and its time, never its content.
  // Autofill and password managers commonly fire plain `input` events (no InputEvent.inputType) or
  // "insertReplacementText"; typed text arrives as "insertText"; paste / IME commits have their own events.
  function inputEventKind(e) {
    const type = e && typeof e.inputType === "string" ? e.inputType : "";
    if (!type || type === "insertReplacementText") return "autofill";
    if (type === "insertFromDrop") return "paste";
    if (type === "insertFromPaste" || type === "insertFromPasteAsQuotation") return null; // counted by `paste`
    if (type === "insertCompositionText" || type === "insertFromComposition") return null; // counted by `compositionend`
    if (type.indexOf("insert") === 0) return "insert";
    return null; // deletions, formatting, history: already covered by keystrokes or not an insertion
  }

  const SynapseShield = {
    mouseMovements: [],
    clicks: [],
    keystrokes: [],
    scrolls: [],
    inputEvents: [],
    motionSamples: [],
    lastMoveTime: 0,
    lastScrollTime: 0,
    lastMotionTime: 0,
    lastTouchStartTime: 0,
    moveThrottleMs: 30,
    scrollThrottleMs: 100,
    motionThrottleMs: 50,
    cachedWebGLRenderer: "",
    currentChallenge: null,
    challengeCreatedAt: 0,
    _refreshPromise: null,
    isInitialized: false,

    async init() {
      if (this.isInitialized) return;

      this.cachedWebGLRenderer = getWebGLRenderer();

      // Mouse movements
      window.addEventListener("mousemove", (e) => {
        const now = Date.now();
        if (now - this.lastMoveTime >= this.moveThrottleMs) {
          this.mouseMovements.push({ x: e.clientX, y: e.clientY, t: now });
          this.lastMoveTime = now;
          if (this.mouseMovements.length > 500) this.mouseMovements.shift();
        }
      }, { passive: true });

      // Mobile / Touch interactions (Capacitive ellipse, Tap hold duration & Touch source tagging)
      window.addEventListener("touchstart", (e) => {
        if (!e.touches || e.touches.length === 0) return;
        const touch = e.touches[0];
        const now = Date.now();
        this.lastTouchStartTime = now;
        const rX = touch.radiusX || touch.webkitRadiusX || 0;
        const rY = touch.radiusY || touch.webkitRadiusY || rX;
        const r = (rX + rY) * 0.5;
        const f = touch.force || touch.webkitForce || 0;
        this.mouseMovements.push({
          x: touch.clientX,
          y: touch.clientY,
          t: now,
          r: Math.round(r * 1000) / 1000,
          f: Math.round(f * 1000) / 1000,
          source: "touch",
        });
        this.lastMoveTime = now;
        if (this.mouseMovements.length > 500) this.mouseMovements.shift();
      }, { passive: true });

      window.addEventListener("touchmove", (e) => {
        if (!e.touches || e.touches.length === 0) return;
        const now = Date.now();
        if (now - this.lastMoveTime >= this.moveThrottleMs) {
          const touch = e.touches[0];
          const rX = touch.radiusX || touch.webkitRadiusX || 0;
          const rY = touch.radiusY || touch.webkitRadiusY || rX;
          const r = (rX + rY) * 0.5;
          const f = touch.force || touch.webkitForce || 0;
          this.mouseMovements.push({
            x: touch.clientX,
            y: touch.clientY,
            t: now,
            r: Math.round(r * 1000) / 1000,
            f: Math.round(f * 1000) / 1000,
            source: "touch",
          });
          this.lastMoveTime = now;
          if (this.mouseMovements.length > 500) this.mouseMovements.shift();
        }
      }, { passive: true });

      window.addEventListener("touchend", (e) => {
        if (e.changedTouches && e.changedTouches.length > 0) {
          const touch = e.changedTouches[0];
          const now = Date.now();
          const rX = touch.radiusX || touch.webkitRadiusX || 0;
          const rY = touch.radiusY || touch.webkitRadiusY || rX;
          const r = (rX + rY) * 0.5;
          const tapDuration = this.lastTouchStartTime > 0 ? Math.max(1, now - this.lastTouchStartTime) : 0;
          this.clicks.push({
            x: touch.clientX,
            y: touch.clientY,
            t: now,
            r: Math.round(r * 1000) / 1000,
            tap_duration_ms: tapDuration,
            source: "touch",
          });
          if (this.clicks.length > 50) this.clicks.shift();
        }
      }, { passive: true });

      // Handheld Mobile Micro-Motion / Gyroscope Biometrics
      window.addEventListener("devicemotion", (e) => {
        const now = Date.now();
        if (now - this.lastMotionTime < this.motionThrottleMs) return;
        const acc = e.accelerationIncludingGravity || e.acceleration;
        const rot = e.rotationRate;
        let mag = 0;
        if (acc && (acc.x !== null || acc.y !== null || acc.z !== null)) {
          const ax = Number(acc.x) || 0;
          const ay = Number(acc.y) || 0;
          const az = Number(acc.z) || 0;
          mag += Math.sqrt(ax * ax + ay * ay + az * az);
        }
        if (rot && (rot.alpha !== null || rot.beta !== null || rot.gamma !== null)) {
          const ra = Number(rot.alpha) || 0;
          const rb = Number(rot.beta) || 0;
          const rg = Number(rot.gamma) || 0;
          mag += Math.sqrt(ra * ra + rb * rb + rg * rg) * 0.1;
        }
        if (mag > 0) {
          this.motionSamples.push(mag);
          this.lastMotionTime = now;
          if (this.motionSamples.length > 40) this.motionSamples.shift();
        }
      }, { passive: true });

      // Desktop Click interactions (Deduplicate synthetic click right after touchend)
      window.addEventListener("click", (e) => {
        const now = Date.now();
        if (this.lastTouchStartTime > 0 && now - this.lastTouchStartTime < 800) {
          return;
        }
        this.clicks.push({ x: e.clientX, y: e.clientY, t: now });
        if (this.clicks.length > 50) this.clicks.shift();
      }, { passive: true });

      // Keyboard dynamics (Dwell & Flight Time Tracking + Mobile IME Compatibility + Zero-PII Shield)
      const activeKeys = {};
      let lastRawKey = "";

      window.addEventListener("keydown", (e) => {
        const isSens = isSensitiveInput(e.target);
        const rawKey = e.key ? (e.key.length === 1 ? e.key.toLowerCase() : e.key.toLowerCase() || e.code || "unknown") : "unknown";
        const lookupId = e.code || rawKey;
        const now = Date.now();

        let isFreq = false;
        if (lastRawKey && rawKey && lastRawKey.length === 1 && rawKey.length === 1) {
          isFreq = FREQUENT_DIGRAPHS.has(lastRawKey + rawKey);
        }
        lastRawKey = rawKey;

        // Zero-PII: mask sensitive inputs and every printed character so raw text is never collected
        const keyName = telemetryKeyName(e.key, isSens);

        if (!activeKeys[lookupId]) {
          activeKeys[lookupId] = { down: now, isFreq: isFreq, keyName: keyName };
        }
        this.keystrokes.push({
          type: "down",
          key: keyName,
          t: now,
          is_freq_digraph: isFreq,
        });
        if (this.keystrokes.length > 50) this.keystrokes.shift();
      }, { passive: true });

      window.addEventListener("keyup", (e) => {
        const isSens = isSensitiveInput(e.target);
        const rawKey = e.key ? (e.key.length === 1 ? e.key.toLowerCase() : e.key.toLowerCase() || e.code || "unknown") : "unknown";
        const lookupId = e.code || rawKey;
        const keyName = telemetryKeyName(e.key, isSens);
        const now = Date.now();
        const keyState = activeKeys[lookupId];
        delete activeKeys[lookupId];
        const downTime = keyState ? keyState.down : now;
        const isFreq = keyState ? keyState.isFreq : false;
        const duration = keyState ? (now - downTime) : 0;
        this.keystrokes.push({
          type: "up",
          key: keyName,
          t: now,
          down: downTime,
          up: now,
          duration_ms: duration,
          is_freq_digraph: isFreq,
        });
        if (this.keystrokes.length > 50) this.keystrokes.shift();
      }, { passive: true });

      // Non-keyboard text entry (autofill, paste, IME): counted separately so key_count is never inflated.
      // Zero-PII: e.data, clipboardData and field values are never read.
      const pushInputEvent = (kind) => {
        this.inputEvents.push({ t: Date.now(), kind: kind });
        if (this.inputEvents.length > 50) this.inputEvents.shift();
      };
      window.addEventListener("input", (e) => {
        const kind = inputEventKind(e);
        if (kind) pushInputEvent(kind);
      }, { passive: true, capture: true });
      window.addEventListener("paste", () => pushInputEvent("paste"), { passive: true, capture: true });
      window.addEventListener("compositionend", () => pushInputEvent("ime"), { passive: true, capture: true });

      // Scroll dynamics
      window.addEventListener("scroll", () => {
        const now = Date.now();
        if (now - this.lastScrollTime >= this.scrollThrottleMs) {
          this.scrolls.push({
            y: window.scrollY || (document.documentElement ? document.documentElement.scrollTop : 0),
            t: now,
          });
          this.lastScrollTime = now;
          if (this.scrolls.length > 200) this.scrolls.shift();
        }
      }, { passive: true });

      // Fetch cryptographic one-time challenge from server
      await this.refreshChallenge();
      this.isInitialized = true;
    },

    async refreshChallenge() {
      if (this._refreshPromise) return this._refreshPromise;
      this._refreshPromise = (async () => {
        try {
          const res = await fetch("/api/challenge");
          if (res.ok) {
            const data = await res.json();
            this.currentChallenge = data.challenge;
            this.challengeCreatedAt = Date.now();
          }
        } catch (e) {
          console.warn("Could not fetch challenge, falling back to unsigned mode.");
        } finally {
          this._refreshPromise = null;
        }
      })();
      return this._refreshPromise;
    },

    reset() {
      this.mouseMovements = [];
      this.clicks = [];
      this.keystrokes = [];
      this.scrolls = [];
      this.inputEvents = [];
      this.motionSamples = [];
      this.lastTouchStartTime = 0;
    },

    _eventLists() {
      return [this.mouseMovements, this.clicks, this.keystrokes, this.scrolls, this.inputEvents];
    },

    _challengeAgeMs() {
      return Date.now() - this.challengeCreatedAt;
    },

    // The server rejects a token younger than 1.5 s ("Humanly Impossible Speed"); wait out the remainder.
    async _ensureChallengeAge() {
      const remaining = MIN_CHALLENGE_AGE_MS - this._challengeAgeMs();
      if (this.currentChallenge && remaining > 0) {
        await new Promise((resolve) => setTimeout(resolve, remaining));
      }
    },

    // Shared by both retry paths (EXPIRED and PoW): after a fresh challenge, wait briefly (<= 3 s, longer only to
    // keep the last 3 mouse points, <= 8 s), keep the most recent telemetry window the token age allows
    // (span <= age + 0.4 s) and shift it just past challenge_ts so the Stale rule holds. Intervals are preserved.
    async _alignTelemetryForRetry() {
      const challengeTs = parseChallengeTs(this.currentChallenge);
      const b = eventBounds(this._eventLists());
      const span = b ? b.max - b.min : 0;
      let targetWindow = Math.min(span, MAX_RETRY_WAIT_MS + SPAN_SLACK_MS);
      if (b && this.mouseMovements.length >= 3) {
        const thirdLast = eventMinTime(this.mouseMovements[this.mouseMovements.length - 3]);
        const needed = b.max - thirdLast;
        if (needed > targetWindow) targetWindow = Math.min(needed, MAX_MOUSE_GUARD_WAIT_MS + SPAN_SLACK_MS);
      }
      const waitMs = Math.max(MIN_CHALLENGE_AGE_MS, targetWindow - SPAN_SLACK_MS);
      const remaining = waitMs - this._challengeAgeMs();
      if (remaining > 0) {
        await new Promise((resolve) => setTimeout(resolve, remaining));
      }
      if (!b) return;
      const fitted = fitEventLists(this._eventLists(), null, this._challengeAgeMs());
      [this.mouseMovements, this.clicks, this.keystrokes, this.scrolls, this.inputEvents] = fitted;
      const nb = eventBounds(this._eventLists());
      const anchor = challengeTs !== null ? challengeTs : this.challengeCreatedAt;
      if (nb && nb.min < anchor) shiftEventLists(this._eventLists(), anchor - nb.min + 50);
    },

    getMotionVariance() {
      const n = this.motionSamples.length;
      if (n < 2) return 0;
      const mean = this.motionSamples.reduce((a, b) => a + b, 0) / n;
      const variance = this.motionSamples.reduce((acc, val) => acc + Math.pow(val - mean, 2), 0) / n;
      return Math.round(variance * 1000000) / 1000000;
    },

    getPayload() {
      const cleanToString = getCleanFunctionToString();
      // Only send what the current challenge can vouch for: events older than its window (a long SPA session,
      // a renewed challenge) would make the server reject the whole token as Stale / Time Travel.
      const fitted = fitEventLists(this._eventLists(), parseChallengeTs(this.currentChallenge), this._challengeAgeMs());
      const telemetry = {
        mouse_movements: fitted[0],
        clicks: fitted[1],
        keystrokes: fitted[2],
        scrolls: fitted[3],
        input_events: fitted[4],
        browser: {
          webdriver: Boolean(navigator.webdriver),
          screen_width: window.innerWidth || (window.screen ? window.screen.width : 0),
          screen_height: window.innerHeight || (window.screen ? window.screen.height : 0),
          device_pixel_ratio: window.devicePixelRatio || 1,
          touch_supported: ("ontouchstart" in window) || (navigator.maxTouchPoints > 0),
          max_touch_points: navigator.maxTouchPoints || 0,
          motion_variance: this.getMotionVariance(),
          webgl_renderer: this.cachedWebGLRenderer || getWebGLRenderer(),
          orientation: (window.screen && window.screen.orientation && window.screen.orientation.type) ? window.screen.orientation.type : "",
          plugins_length: navigator.plugins ? navigator.plugins.length : 0,
          languages: navigator.languages ? navigator.languages.join(",") : (navigator.language || ""),
          is_plugin_array_fake: (function () {
            try {
              return Object.prototype.toString.call(navigator.plugins) !== "[object PluginArray]";
            } catch (e) {
              return true;
            }
          })(),
          has_webdriver_own_prop: Object.prototype.hasOwnProperty.call(navigator, "webdriver"),
          is_webgl_hooked: (function () {
            try {
              if (typeof WebGLRenderingContext === "undefined") return false;
              const fnStr = cleanToString.call(WebGLRenderingContext.prototype.getParameter);
              return !fnStr.includes("[native code]");
            } catch (e) {
              return false;
            }
          })(),
          is_canvas_hooked: (function () {
            try {
              if (typeof HTMLCanvasElement === "undefined") return false;
              const fnStr = cleanToString.call(HTMLCanvasElement.prototype.toDataURL);
              return !fnStr.includes("[native code]");
            } catch (e) {
              return false;
            }
          })(),
        },
      };

      // Challenge ile birleştirip Base64 Token üretir
      if (!this.currentChallenge) {
        throw new Error("Synapse Shield: Missing challenge token. Cannot submit telemetry securely.");
      }

      const envelope = {
        challenge: this.currentChallenge,
        telemetry: telemetry,
        created_at: Date.now(),
      };

      return { token: safeBtoa(JSON.stringify(envelope)) };
    },

    async solvePoW(salt, difficulty = 4) {
      const encoder = new TextEncoder();
      let nonce = 0;
      const batchSize = 1000;
      // Difficulty 5 needs ~1M hashes on average (a tail of 10x is not rare), so leave generous headroom.
      const maxAttempts = 20000000;

      while (nonce < maxAttempts) {
        const promises = [];
        for (let i = 0; i < batchSize; i++) {
          const currentNonce = nonce + i;
          const str = salt + currentNonce;
          promises.push(
            crypto.subtle.digest("SHA-256", encoder.encode(str)).then((buffer) => {
              const hashArray = new Uint8Array(buffer);
              if (checkLeadingZeroHex(hashArray, difficulty)) {
                return currentNonce.toString();
              }
              return null;
            })
          );
        }

        const results = await Promise.all(promises);
        const found = results.find((r) => r !== null);
        if (found !== undefined) return found;

        nonce += batchSize;

        // Yield execution back to the browser event loop to prevent UI stutter
        await new Promise((resolve) => setTimeout(resolve, 0));
      }

      throw new Error("Synapse Shield: PoW solution could not be found within attempt bounds.");
    },

    async submit(url = "/api/score", retryWithPoW = false, powData = null, _retried = false) {
      if (!this.currentChallenge || (Date.now() - this.challengeCreatedAt > 45000)) {
        await this.refreshChallenge();
      }
      await this._ensureChallengeAge();
      const payload = this.getPayload();

      if (powData) {
        payload.pow_nonce = powData.nonce;
        payload.pow_salt = powData.salt;
      }

      let isOutage = false;
      try {
        const response = await fetch(url, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });

        isOutage = response.status === 503;
        const data = await response.json();

        if (isOutage) {
          await this.refreshChallenge();
          return data;
        }

        // Handle Token Expiration transparent retry (Masum yavaş kullanıcı koruması - capped at 1 retry)
        if ((data.code === "EXPIRED" || data.status === "token_expired") && !retryWithPoW && !_retried) {
          console.log("[Synapse Shield] Challenge token expired. Refreshing token and retrying seamlessly...");
          await this.refreshChallenge();
          await this._alignTelemetryForRetry();
          return await this.submit(url, false, powData, true);
        }

        const challenge = [data, data?.detail, data?.extra].find(
          (c) => c && typeof c === "object" && c.status === "challenge_required"
        );

        // Handle Smart Challenge (PoW) on Gray Area Classification
        if (challenge && !retryWithPoW) {
          console.log("[Synapse Shield] Gray area detected. Solving PoW challenge in background...");

          // 1. Concurrently fetch a fresh challenge to prevent Replay Attack rejection
          const refreshPromise = this.refreshChallenge();

          // 2. Solve PoW in background without freezing UI
          const diff = challenge.pow_difficulty || 4;
          const powNonce = await this.solvePoW(challenge.pow_salt, diff);
          console.log("[Synapse Shield] PoW solved. Preparing secure retry...");

          // 3. Ensure fresh challenge is fetched
          await refreshPromise;

          // 4. Age the fresh challenge briefly and fit the telemetry into its window (shared with the EXPIRED path)
          await this._alignTelemetryForRetry();

          // Retry with fresh challenge token and valid PoW data
          return await this.submit(url, true, { nonce: powNonce, salt: challenge.pow_salt });
        }

        // Reset telemetry after successful completion or terminal response
        this.reset();
        // Prepare next challenge proactively in background
        this.refreshChallenge();
        return data;
      } catch (error) {
        if (!isOutage) {
          this.reset();
        }
        this.refreshChallenge();
        throw error;
      }
    },

    async getToken() {
      if (!this.isInitialized) {
        await this.init();
      }
      const now = Date.now();
      if (!this.currentChallenge || (now - this.challengeCreatedAt > 45000)) {
        await this.refreshChallenge();
      }
      // A just-renewed challenge would be rejected as too fast; getPayload() then drops the events that predate
      // the challenge window (long SPA sessions), so the token is not rejected as Stale Telemetry.
      await this._ensureChallengeAge();
      const payload = this.getPayload();
      // Invalidate current challenge immediately after consumption to guarantee single-use token lifecycle
      // and prevent 403 Replay Attack in SPAs (React / Vue / Next.js)
      this.currentChallenge = null;
      // Proactively trigger background refresh for next call
      this.refreshChallenge();
      return payload.token;
    },

    protectFetch(urlPatterns) {
      if (typeof window === "undefined" || !window.fetch) return;
      const originalFetch = window.fetch;
      const patterns = Array.isArray(urlPatterns) ? urlPatterns : [urlPatterns];

      window.fetch = async (input, init = {}) => {
        let url = typeof input === "string" ? input : (input && input.url ? input.url : (input && input.href ? input.href : String(input || "")));
        const shouldProtect = patterns.some((p) => {
          if (p instanceof RegExp) return p.test(url);
          return typeof p === "string" && url.includes(p);
        });

        if (!shouldProtect) {
          return originalFetch(input, init);
        }

        let fetchInit = init ? { ...init } : {};
        let headers = fetchInit.headers
          ? new Headers(fetchInit.headers)
          : (typeof input === "object" && input && input.headers ? new Headers(input.headers) : new Headers());

        let tokenAttached = false;
        try {
          const token = await this.getToken();
          tokenAttached = true;
          if (!headers.has("X-Synapse-Token")) {
            headers.set("X-Synapse-Token", token);
          }
          fetchInit.headers = headers;
        } catch (err) {
          console.warn("[Synapse Shield] Failed to auto-attach X-Synapse-Token to fetch:", err);
        }

        let requestBody = fetchInit.body;
        if (requestBody === undefined && typeof Request !== "undefined" && input instanceof Request) {
          requestBody = input.body;
        }

        const response = await originalFetch(input, fetchInit);

        if (response.status === 503) {
          if (this._refreshPromise) {
            await this._refreshPromise;
          } else if (!tokenAttached && !this.currentChallenge) {
            await this.refreshChallenge();
          }
          return response;
        }

        if (response.status !== 429) {
          if (response.ok) {
            this.reset();
            this.refreshChallenge();
          }
          return response;
        }

        // 429 challenge_required handling
        if (!canResendBody(requestBody)) {
          return response;
        }

        let data = null;
        try {
          const clone = response.clone();
          data = await clone.json();
        } catch (_) {}

        const challenge = [data, data?.detail, data?.extra].find(
          (c) => c && typeof c === "object" && c.status === "challenge_required"
        );

        if (!challenge || typeof challenge.pow_salt !== "string" || !challenge.pow_salt) {
          return response;
        }

        // 1. Concurrently fetch a fresh challenge to prevent Replay Attack rejection
        const refreshPromise = this.refreshChallenge();

        // 2. Solve PoW in background without freezing UI
        const diff = challenge.pow_difficulty || 4;
        const powNonce = await this.solvePoW(challenge.pow_salt, diff);

        // 3. Ensure fresh challenge is fetched
        await refreshPromise;

        // 4. Age the fresh challenge briefly and fit the telemetry into its window
        await this._alignTelemetryForRetry();

        // 5. Generate fresh single-use token
        const payload = this.getPayload();
        this.currentChallenge = null;
        this.refreshChallenge();
        const freshToken = payload.token;

        // Prepare retry headers
        const retryHeaders = new Headers(headers);
        retryHeaders.set("X-Synapse-Token", freshToken);
        retryHeaders.set("X-Synapse-Pow-Nonce", String(powNonce));
        retryHeaders.set("X-Synapse-Pow-Salt", challenge.pow_salt);

        const retryInit = { ...fetchInit, headers: retryHeaders };
        const retryResponse = await originalFetch(input, retryInit);

        if (retryResponse.status === 503) {
          if (this._refreshPromise) {
            await this._refreshPromise;
          }
          return retryResponse;
        }

        if (retryResponse.ok) {
          this.reset();
          this.refreshChallenge();
        }

        return retryResponse;
      };
    },

    protectAxios(axiosInstance, urlPatterns) {
      if (!axiosInstance || !axiosInstance.interceptors) return;
      const patterns = Array.isArray(urlPatterns) ? urlPatterns : [urlPatterns];

      axiosInstance.interceptors.request.use(async (config) => {
        const url = config.url || "";
        const shouldProtect = patterns.some((p) => {
          if (p instanceof RegExp) return p.test(url);
          return typeof p === "string" && url.includes(p);
        });

        if (shouldProtect) {
          config._synapseProtected = true;
          try {
            const token = await this.getToken();
            config._synapseTokenAttached = true;
            config.headers = config.headers || {};
            if (typeof config.headers.set === "function") {
              config.headers.set("X-Synapse-Token", token);
            } else {
              config.headers["X-Synapse-Token"] = token;
            }
          } catch (err) {
            console.warn("[Synapse Shield] Failed to auto-attach X-Synapse-Token to Axios:", err);
          }
        }
        return config;
      });

      const handle429Retry = async (status, data, config) => {
        if (!config || !config._synapseProtected || config._synapseRetried) {
          return null;
        }
        if (!canResendBody(config.data)) {
          return null;
        }
        const challenge = [data, data?.detail, data?.extra].find(
          (c) => c && typeof c === "object" && c.status === "challenge_required"
        );
        if (!challenge || typeof challenge.pow_salt !== "string" || !challenge.pow_salt) {
          return null;
        }

        // 1. Concurrently fetch fresh challenge
        const refreshPromise = this.refreshChallenge();

        // 2. Solve PoW in background
        const diff = challenge.pow_difficulty || 4;
        const powNonce = await this.solvePoW(challenge.pow_salt, diff);

        // 3. Ensure fresh challenge is fetched
        await refreshPromise;

        // 4. Align telemetry for retry
        await this._alignTelemetryForRetry();

        // 5. Generate fresh single-use token
        const payload = this.getPayload();
        this.currentChallenge = null;
        this.refreshChallenge();
        const freshToken = payload.token;

        const retryConfig = {
          ...config,
          _synapseRetried: true,
          headers: typeof config.headers?.set === "function" ? config.headers : { ...(config.headers || {}) },
        };
        if (typeof retryConfig.headers.set === "function") {
          retryConfig.headers.set("X-Synapse-Token", freshToken);
          retryConfig.headers.set("X-Synapse-Pow-Nonce", String(powNonce));
          retryConfig.headers.set("X-Synapse-Pow-Salt", challenge.pow_salt);
        } else {
          retryConfig.headers["X-Synapse-Token"] = freshToken;
          retryConfig.headers["X-Synapse-Pow-Nonce"] = String(powNonce);
          retryConfig.headers["X-Synapse-Pow-Salt"] = challenge.pow_salt;
        }

        const retryFn = axiosInstance.request || axiosInstance;
        const retryRes = await retryFn(retryConfig);
        if (retryRes && retryRes.status >= 200 && retryRes.status < 300) {
          this.reset();
          this.refreshChallenge();
        }
        return retryRes;
      };

      axiosInstance.interceptors.response.use(
        async (response) => {
          if (response.status === 503) {
            if (this._refreshPromise) {
              await this._refreshPromise;
            } else if (
              response.config &&
              response.config._synapseProtected &&
              !response.config._synapseTokenAttached &&
              !this.currentChallenge
            ) {
              await this.refreshChallenge();
            }
            return response;
          }
          if (response.status === 429) {
            const retried = await handle429Retry(response.status, response.data, response.config);
            if (retried) return retried;
          }
          if (response.config && response.config._synapseProtected && response.status >= 200 && response.status < 300) {
            this.reset();
            this.refreshChallenge();
          }
          return response;
        },
        async (error) => {
          if (error && error.response && error.response.status === 503) {
            const config = error.config || error.response.config;
            if (this._refreshPromise) {
              await this._refreshPromise;
            } else if (config && config._synapseProtected && !config._synapseTokenAttached && !this.currentChallenge) {
              await this.refreshChallenge();
            }
            return Promise.reject(error);
          }
          if (error && error.response && error.response.status === 429) {
            const config = error.config || error.response.config;
            const retried = await handle429Retry(error.response.status, error.response.data, config);
            if (retried) return retried;
          }
          return Promise.reject(error);
        }
      );
    },
  };

  // Prevent prototype and property tampering
  try {
    Object.defineProperty(window, "SynapseShield", {
      value: SynapseShield,
      writable: false,
      configurable: false,
      enumerable: true,
    });
  } catch (e) {
    window.SynapseShield = SynapseShield;
  }
})(typeof window !== "undefined" ? window : globalThis);

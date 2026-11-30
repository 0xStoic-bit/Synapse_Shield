// All 3 SDKs (Vanilla JS, React, Vue): HTTP 503 NONCE_STORE_UNAVAILABLE outage handling.
// Verifies telemetry is preserved across 503 (both token-step and PoW-step), at most one challenge
// refresh occurs per outage response, no PoW is started, no infinite retry occurs, and 200/403/429
// behaviour remains unchanged.
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { act } from "react";
import { adapters } from "./adapters.js";
import { decodeToken, pressKey } from "./helpers.js";

const SIGNED_SALT = "0123456789abcdef.1800000000000.2.deadbeef";

let seq = 0;
const makeChallenge = () => `c${++seq}.${Date.now()}.bind.sig`;

const jsonResponse = (status, body, extraHeaders = {}) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", ...extraHeaders },
  });

const OUTAGE_CODE_BODY = {
  status: "error",
  decision: "error",
  code: "NONCE_STORE_UNAVAILABLE",
  error: "Nonce storage temporarily unavailable, please retry.",
};

const OUTAGE_REASONS_BODY = {
  error: "[Synapse Shield] Nonce storage temporarily unavailable.",
  classification: "Unknown",
  bot_score: "0.0%",
  reasons: ["NONCE_STORE_UNAVAILABLE"],
};

function installScriptedFetch(responses) {
  const submits = [];
  let challengeCalls = 0;
  const fetchMock = vi.fn(async (input, init = {}) => {
    const url = typeof input === "string" ? input : input?.url || "";
    if (url.startsWith("/api/challenge")) {
      challengeCalls++;
      return jsonResponse(200, { challenge: makeChallenge() });
    }
    const headers = {};
    if (init.headers) {
      const h = new Headers(init.headers);
      for (const [k, v] of h.entries()) headers[k.toLowerCase()] = v;
    }
    const parsedBody = typeof init.body === "string" ? JSON.parse(init.body) : null;
    submits.push({ url, headers, body: parsedBody });
    const next = responses.shift();
    if (!next) throw new Error(`Unexpected extra fetch to ${url}`);
    return jsonResponse(next.status, next.body, next.headers || {});
  });
  vi.stubGlobal("fetch", fetchMock);
  window.fetch = fetchMock;
  return {
    submits,
    getChallengeCalls: () => challengeCalls,
    resetChallengeCalls: () => { challengeCalls = 0; },
    fetchMock,
  };
}

beforeAll(() => {
  HTMLCanvasElement.prototype.getContext = () => null;
});

describe("Vanilla JS SDK — 503 NONCE_STORE_UNAVAILABLE handling", () => {
  let driver;
  let sdk;
  let origFetch;

  beforeAll(async () => {
    driver = await adapters.vanilla.create();
    await driver.start();
    sdk = driver.sdk;
    origFetch = window.fetch;
  });

  afterEach(async () => {
    window.fetch = origFetch;
    vi.stubGlobal("fetch", origFetch);
    sdk.reset();
    sdk.currentChallenge = null;
    sdk.challengeCreatedAt = 0;
    vi.restoreAllMocks();
  });

  it("submit(): keeps telemetry, refreshes challenge once, does not start PoW or retry on 503", async () => {
    const server = installScriptedFetch([
      { status: 503, body: OUTAGE_CODE_BODY, headers: { "Retry-After": "1" } },
      { status: 200, body: { status: "allowed" } },
    ]);
    await sdk.refreshChallenge();
    server.resetChallengeCalls();
    const powSpy = vi.spyOn(sdk, "solvePoW");

    // Age initial challenge past 1.5s
    sdk.challengeCreatedAt = Date.now() - 2000;
    pressKey(window, "a", "KeyA");
    pressKey(window, "b", "KeyB");
    const initialCount = sdk.keystrokes.length;
    expect(initialCount).toBeGreaterThan(0);

    const firstTokenBefore = decodeToken(sdk.getPayload().token).challenge;
    const res1 = await sdk.submit("/api/score");
    expect(res1.code).toBe("NONCE_STORE_UNAVAILABLE");
    expect(server.submits).toHaveLength(1);
    expect(powSpy).not.toHaveBeenCalled();
    expect(server.getChallengeCalls()).toBe(1);
    expect(sdk.keystrokes.length).toBe(initialCount);

    // Wait a tick for background refreshChallenge to settle
    await new Promise((r) => setTimeout(r, 10));
    const nextEnv = decodeToken(sdk.getPayload().token);
    expect(nextEnv.challenge).not.toBe(firstTokenBefore);
    expect(nextEnv.telemetry.keystrokes.length).toBe(initialCount);

    // App retry succeeds and sends the preserved events
    sdk.challengeCreatedAt = Date.now() - 2000;
    const res2 = await sdk.submit("/api/score");
    expect(res2.status).toBe("allowed");
    expect(server.submits).toHaveLength(2);
    const retriedEnv = decodeToken(server.submits[1].body.token);
    expect(retriedEnv.telemetry.keystrokes.length).toBe(initialCount);
    expect(sdk.keystrokes.length).toBe(0); // cleared after 200
  });

  it("submit(): keeps telemetry when 503 happens on PoW retry", async () => {
    const server = installScriptedFetch([
      { status: 429, body: { status: "challenge_required", action: "challenge", pow_difficulty: 1, pow_salt: SIGNED_SALT } },
      { status: 503, body: OUTAGE_REASONS_BODY, headers: { "Retry-After": "1" } },
    ]);
    await sdk.refreshChallenge();
    server.resetChallengeCalls();

    sdk.challengeCreatedAt = Date.now() - 2000;
    pressKey(window, "a", "KeyA");
    pressKey(window, "b", "KeyB");
    const initialCount = sdk.keystrokes.length;

    const res = await sdk.submit("/api/score");
    expect(res.reasons).toEqual(["NONCE_STORE_UNAVAILABLE"]);
    expect(server.submits).toHaveLength(2);
    expect(sdk.keystrokes.length).toBe(initialCount);
    await new Promise((r) => setTimeout(r, 10));
    const nextEnv = decodeToken(sdk.getPayload().token);
    expect(nextEnv.telemetry.keystrokes.length).toBe(initialCount);
  }, 15000);

  it("protectFetch(): keeps telemetry, returns 503 unchanged, refreshes challenge at most once, no PoW/retry", async () => {
    const server = installScriptedFetch([
      { status: 503, body: OUTAGE_REASONS_BODY, headers: { "Retry-After": "1" } },
      { status: 200, body: { status: "allowed" } },
    ]);
    await sdk.refreshChallenge();
    server.resetChallengeCalls();
    const powSpy = vi.spyOn(sdk, "solvePoW");
    sdk.protectFetch(["/api/login"]);

    sdk.challengeCreatedAt = Date.now() - 2000;
    pressKey(window, "x", "KeyX");
    pressKey(window, "y", "KeyY");
    const initialCount = sdk.keystrokes.length;

    const res = await window.fetch("/api/login", { method: "POST", body: JSON.stringify({ u: "a" }) });
    expect(res.status).toBe(503);
    expect(res.headers.get("Retry-After")).toBe("1");
    expect((await res.json()).reasons).toEqual(["NONCE_STORE_UNAVAILABLE"]);
    expect(server.submits).toHaveLength(1);
    expect(powSpy).not.toHaveBeenCalled();
    expect(server.getChallengeCalls()).toBe(1);
    expect(sdk.keystrokes.length).toBe(initialCount);

    // Next request carries preserved telemetry and a fresh challenge token
    sdk.challengeCreatedAt = Date.now() - 2000;
    const res2 = await window.fetch("/api/login", { method: "POST", body: JSON.stringify({ u: "a" }) });
    expect(res2.status).toBe(200);
    expect(server.submits).toHaveLength(2);
    const tok1 = decodeToken(server.submits[0].headers["x-synapse-token"]);
    const tok2 = decodeToken(server.submits[1].headers["x-synapse-token"]);
    expect(tok2.challenge).not.toBe(tok1.challenge);
    expect(tok2.telemetry.keystrokes.length).toBe(initialCount);
    expect(sdk.keystrokes.length).toBe(0);
  });

  it("protectAxios(): keeps telemetry on 503, no PoW, no retry, at most one challenge refresh", async () => {
    const server = installScriptedFetch([]);
    await sdk.refreshChallenge();
    server.resetChallengeCalls();
    const powSpy = vi.spyOn(sdk, "solvePoW");

    const reqInterceptors = [];
    const resInterceptors = [];
    const axiosSent = [];
    const axiosResponses = [
      { status: 503, body: OUTAGE_CODE_BODY },
      { status: 200, body: { status: "allowed" } },
    ];
    const axiosInstance = async (config) => {
      let cfg = { ...config, headers: { ...(config.headers || {}) } };
      for (const { fulfilled } of reqInterceptors) {
        if (fulfilled) cfg = await fulfilled(cfg);
      }
      axiosSent.push({ headers: { ...cfg.headers } });
      const next = axiosResponses.shift();
      if (next.status >= 200 && next.status < 300) {
        let resp = { status: next.status, data: next.body, config: cfg };
        for (const { fulfilled } of resInterceptors) {
          if (fulfilled) resp = await fulfilled(resp);
        }
        return resp;
      }
      const err = new Error(`HTTP ${next.status}`);
      err.config = cfg;
      err.response = { status: next.status, data: next.body, headers: { "retry-after": "1" }, config: cfg };
      for (const { rejected } of resInterceptors) {
        if (rejected) return await rejected(err);
      }
      throw err;
    };
    axiosInstance.request = axiosInstance;
    axiosInstance.interceptors = {
      request: { use: (f) => reqInterceptors.push({ fulfilled: f }) },
      response: { use: (f, r) => resInterceptors.push({ fulfilled: f, rejected: r }) },
    };

    sdk.protectAxios(axiosInstance, ["/api/login"]);
    sdk.challengeCreatedAt = Date.now() - 2000;
    pressKey(window, "a", "KeyA");
    const initialCount = sdk.keystrokes.length;

    await expect(axiosInstance({ url: "/api/login", method: "POST", data: {} })).rejects.toThrow("HTTP 503");
    expect(axiosSent).toHaveLength(1);
    expect(powSpy).not.toHaveBeenCalled();
    expect(server.getChallengeCalls()).toBe(1);
    expect(sdk.keystrokes.length).toBe(initialCount);

    sdk.challengeCreatedAt = Date.now() - 2000;
    const ok = await axiosInstance({ url: "/api/login", method: "POST", data: {} });
    expect(ok.status).toBe(200);
    expect(axiosSent).toHaveLength(2);
    const tok1 = decodeToken(axiosSent[0].headers["X-Synapse-Token"]);
    const tok2 = decodeToken(axiosSent[1].headers["X-Synapse-Token"]);
    expect(tok2.challenge).not.toBe(tok1.challenge);
    expect(tok2.telemetry.keystrokes.length).toBe(initialCount);
    expect(sdk.keystrokes.length).toBe(0);
  });

  it("submit(): 200 and 403 still reset telemetry as before", async () => {
    installScriptedFetch([
      { status: 403, body: { error: "Access Denied", reasons: ["BOT"] } },
      { status: 200, body: { status: "allowed" } },
    ]);
    await sdk.refreshChallenge();

    sdk.challengeCreatedAt = Date.now() - 2000;
    pressKey(window, "a", "KeyA");
    await sdk.submit("/api/score");
    expect(sdk.keystrokes.length).toBe(0);

    sdk.challengeCreatedAt = Date.now() - 2000;
    pressKey(window, "b", "KeyB");
    await sdk.submit("/api/score");
    expect(sdk.keystrokes.length).toBe(0);
  });
});

describe.each(["react", "vue"])("%s SDK — 503 NONCE_STORE_UNAVAILABLE handling", (flavor) => {
  let driver;

  afterEach(async () => {
    if (driver) await driver.stop();
    driver = null;
    vi.restoreAllMocks();
  });

  const submitWith = async (api, bodyFn) => {
    let res;
    if (flavor === "react") {
      await act(async () => {
        res = await api.submitProtected("/api/login", bodyFn);
      });
    } else {
      res = await api.submitProtected("/api/login", bodyFn);
    }
    return res;
  };

  const buildBody = (p) => ({ synapse_token: p.token, pow_salt: p.pow_salt, pow_nonce: p.pow_nonce });

  it("token-step 503 (code): keeps telemetry, returns 503 unchanged, refreshes challenge at most once, no PoW/retry", async () => {
    driver = await adapters[flavor].create();
    const server = installScriptedFetch([
      { status: 503, body: OUTAGE_CODE_BODY, headers: { "Retry-After": "1" } },
      { status: 200, body: { status: "allowed" } },
    ]);
    await driver.start();
    server.resetChallengeCalls();

    const digestSpy = vi.spyOn(crypto.subtle, "digest");
    pressKey(window, "a", "KeyA");
    pressKey(window, "b", "KeyB");

    const res1 = await submitWith(driver.api(), buildBody);
    expect(res1.status).toBe(503);
    expect(res1.headers.get("Retry-After")).toBe("1");
    expect((await res1.json()).code).toBe("NONCE_STORE_UNAVAILABLE");
    expect(server.submits).toHaveLength(1);
    expect(digestSpy).not.toHaveBeenCalled();
    expect(server.getChallengeCalls()).toBeLessThanOrEqual(1);

    // Next payload must still have the collected keystrokes and a fresh challenge
    const nextEnv = driver.envelope();
    const firstEnv = decodeToken(server.submits[0].body.synapse_token);
    expect(firstEnv.telemetry.keystrokes.length).toBe(4);
    expect(nextEnv.challenge).not.toBe(firstEnv.challenge);
    expect(nextEnv.telemetry.keystrokes.length).toBe(4);
  }, 15000);

  it("token-step 503 (reasons): keeps telemetry and succeeds on app retry", async () => {
    driver = await adapters[flavor].create();
    const server = installScriptedFetch([
      { status: 503, body: OUTAGE_REASONS_BODY, headers: { "Retry-After": "1" } },
      { status: 200, body: { status: "allowed" } },
    ]);
    await driver.start();
    server.resetChallengeCalls();

    pressKey(window, "a", "KeyA");
    pressKey(window, "b", "KeyB");

    const res1 = await submitWith(driver.api(), buildBody);
    expect(res1.status).toBe(503);
    expect(server.submits).toHaveLength(1);
    expect(server.getChallengeCalls()).toBeLessThanOrEqual(1);

    const res2 = await submitWith(driver.api(), buildBody);
    expect(res2.status).toBe(200);
    expect(server.submits).toHaveLength(2);
    const retryEnv = decodeToken(server.submits[1].body.synapse_token);
    expect(retryEnv.telemetry.keystrokes.length).toBe(4);
    expect(driver.keystrokes().length).toBe(0);
  }, 15000);

  it("PoW-step 503 (429 -> PoW -> 503): keeps telemetry, refreshes challenge at most once, no further retry", async () => {
    driver = await adapters[flavor].create();
    const server = installScriptedFetch([
      { status: 429, body: { status: "challenge_required", action: "challenge", pow_difficulty: 2, pow_salt: SIGNED_SALT } },
      { status: 503, body: OUTAGE_REASONS_BODY, headers: { "Retry-After": "1" } },
    ]);
    await driver.start();
    server.resetChallengeCalls();

    pressKey(window, "a", "KeyA");
    pressKey(window, "b", "KeyB");

    const res = await submitWith(driver.api(), buildBody);
    expect(res.status).toBe(503);
    expect(server.submits).toHaveLength(2);
    // 1 background refresh from first submit, 1 PoW challenge fetch, 1 background refresh from second submit;
    // the 503 itself must trigger zero extra refreshes.
    expect(server.getChallengeCalls()).toBeLessThanOrEqual(3);

    const nextEnv = driver.envelope();
    const powEnv = decodeToken(server.submits[1].body.synapse_token);
    expect(powEnv.telemetry.keystrokes.length).toBe(4);
    expect(nextEnv.challenge).not.toBe(powEnv.challenge);
    expect(nextEnv.telemetry.keystrokes.length).toBe(4);
  }, 15000);

  it("200, 403 and non-challenge 429 still reset telemetry as before", async () => {
    driver = await adapters[flavor].create();
    installScriptedFetch([
      { status: 200, body: { status: "allowed" } },
      { status: 403, body: { error: "Access Denied" } },
      { status: 429, body: { error: "rate limited" } },
    ]);
    await driver.start();

    for (const expectedStatus of [200, 403, 429]) {
      pressKey(window, "k", "KeyK");
      const res = await submitWith(driver.api(), buildBody);
      expect(res.status).toBe(expectedStatus);
      expect(driver.keystrokes().length).toBe(0);
    }
  }, 15000);
});

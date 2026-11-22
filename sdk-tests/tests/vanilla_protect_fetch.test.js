import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { spawnSync } from "node:child_process";
import { createHmac, randomBytes } from "node:crypto";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { decodeToken, pressKey } from "./helpers.js";

const here = path.dirname(fileURLToPath(import.meta.url));

function findPython() {
  for (const cmd of [["py", "-3.10"], ["python3"], ["python"]]) {
    const r = spawnSync(cmd[0], [...cmd.slice(1), "-c", "import synapse_shield"], { encoding: "utf8" });
    if (r.status === 0) return cmd;
  }
  return null;
}
const PY = findPython();
const pyEnv = {
  ...process.env,
  SYNAPSE_SECRET_KEY: "ab".repeat(32),
  SYNAPSE_DB_PATH: path.join(mkdtempSync(path.join(tmpdir(), "synapse-protect-fetch-")), "nonces.db"),
};
function py(args, input = "") {
  const r = spawnSync(PY[0], [...PY.slice(1), path.join(here, "py_contract.py"), ...args], {
    encoding: "utf8",
    env: pyEnv,
    input,
  });
  if (r.status !== 0) throw new Error(r.stderr);
  return JSON.parse(r.stdout.trim().split("\n").pop());
}
const pyVerify = (token, pow) => py(["verify", ...(pow ? [pow.salt, String(pow.nonce)] : [])], token);
const getSalt = (diff = 2) => py(["salt", String(diff)]).salt;

function signedChallenge(ts = Date.now()) {
  const nonce = randomBytes(16).toString("hex");
  const sig = createHmac("sha256", Buffer.from(pyEnv.SYNAPSE_SECRET_KEY, "hex"))
    .update(`${nonce}:${ts}`)
    .digest("hex");
  return `${nonce}.${ts}.${sig}`;
}

const jsonResponse = (status, body) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });

let sdk;
let origWindowFetch;

beforeAll(async () => {
  HTMLCanvasElement.prototype.getContext = () => null;
  origWindowFetch = window.fetch;
  const initialFetch = async (url) => {
    if (String(url).startsWith("/api/challenge")) {
      return jsonResponse(200, { challenge: signedChallenge() });
    }
    return jsonResponse(200, { challenge: signedChallenge() });
  };
  vi.stubGlobal("fetch", initialFetch);
  window.fetch = initialFetch;
  await import("../../src/synapse_shield/static/synapse-sdk.js");
  sdk = window.SynapseShield;
  await sdk.init();
});

describe("Vanilla protectFetch HTTP 429 PoW retry", () => {
  let originalFetch;
  let sentRequests;

  beforeEach(() => {
    sdk.reset();
    sdk.currentChallenge = null;
    sdk.challengeCreatedAt = 0;
    sentRequests = [];
    originalFetch = window.fetch;
  });

  afterEach(() => {
    window.fetch = originalFetch;
  });

  function setupFetchMock(responses) {
    const mock = vi.fn(async (input, init = {}) => {
      const url = typeof input === "string" ? input : (input && input.url ? input.url : "");
      if (url.startsWith("/api/challenge")) {
        return jsonResponse(200, { challenge: signedChallenge() });
      }
      const headersObj = {};
      if (init.headers) {
        const h = new Headers(init.headers);
        for (const [k, v] of h.entries()) headersObj[k.toLowerCase()] = v;
      }
      sentRequests.push({ url, init, headers: headersObj });
      const next = responses.shift();
      return jsonResponse(next.status, next.body);
    });
    window.fetch = mock;
    sdk.protectFetch(["/api/login", /\/api\/checkout/]);
  }

  it("no 429 -> one request sent, returns 200, resets telemetry", async () => {
    setupFetchMock([{ status: 200, body: { status: "allowed" } }]);
    pressKey(window, "a", "KeyA");
    expect(sdk.keystrokes.length).toBeGreaterThan(0);

    const res = await window.fetch("/api/login", {
      method: "POST",
      body: JSON.stringify({ user: "test" }),
    });

    expect(res.status).toBe(200);
    expect(sentRequests).toHaveLength(1);
    expect(sentRequests[0].headers["x-synapse-token"]).toBeDefined();
    expect(sentRequests[0].headers["x-synapse-pow-nonce"]).toBeUndefined();
    expect(sdk.keystrokes.length).toBe(0); // telemetry reset after success
  });

  it.skipIf(!PY)("429 top-level challenge_required -> one PoW + exactly one retry with fresh token and PoW headers, verified by Python", async () => {
    const salt = getSalt(2);
    setupFetchMock([
      {
        status: 429,
        body: {
          status: "challenge_required",
          action: "challenge",
          pow_difficulty: 2,
          pow_salt: salt,
        },
      },
      { status: 200, body: { status: "allowed" } },
    ]);

    pressKey(window, "b", "KeyB");
    const res = await window.fetch("/api/login", {
      method: "POST",
      body: JSON.stringify({ user: "alice" }),
    });

    expect(res.status).toBe(200);
    expect(sentRequests).toHaveLength(2);

    const first = sentRequests[0];
    const second = sentRequests[1];

    expect(first.headers["x-synapse-token"]).toBeDefined();
    expect(first.headers["x-synapse-pow-nonce"]).toBeUndefined();

    expect(second.headers["x-synapse-token"]).toBeDefined();
    expect(second.headers["x-synapse-token"]).not.toBe(first.headers["x-synapse-token"]);
    expect(second.headers["x-synapse-pow-salt"]).toBe(salt);
    expect(second.headers["x-synapse-pow-nonce"]).toBeDefined();

    // Verify with real server Python verifier
    const verdict = pyVerify(second.headers["x-synapse-token"], {
      salt: second.headers["x-synapse-pow-salt"],
      nonce: second.headers["x-synapse-pow-nonce"],
    });
    expect(verdict.ok).toBe(true);
    expect(verdict.pow).toBe(true);
    expect(sdk.keystrokes.length).toBe(0); // reset after success
  }, 30000);

  it.skipIf(!PY)("429 under detail -> one PoW + exactly one retry with fresh token and PoW headers, verified by Python", async () => {
    const salt = getSalt(2);
    setupFetchMock([
      {
        status: 429,
        body: {
          status_code: 429,
          detail: {
            status: "challenge_required",
            action: "challenge",
            pow_difficulty: 2,
            pow_salt: salt,
          },
        },
      },
      { status: 200, body: { status: "allowed" } },
    ]);

    const res = await window.fetch("/api/login", {
      method: "POST",
      body: JSON.stringify({ user: "bob" }),
    });

    expect(res.status).toBe(200);
    expect(sentRequests).toHaveLength(2);

    const second = sentRequests[1];
    expect(second.headers["x-synapse-pow-salt"]).toBe(salt);
    expect(second.headers["x-synapse-pow-nonce"]).toBeDefined();

    const verdict = pyVerify(second.headers["x-synapse-token"], {
      salt: second.headers["x-synapse-pow-salt"],
      nonce: second.headers["x-synapse-pow-nonce"],
    });
    expect(verdict.ok).toBe(true);
    expect(verdict.pow).toBe(true);
  }, 30000);

  it("second 429 is returned to caller, not retried (never retries more than once)", async () => {
    const salt = "aa.1800000000001.1.bb";
    setupFetchMock([
      {
        status: 429,
        body: {
          status: "challenge_required",
          action: "challenge",
          pow_difficulty: 1,
          pow_salt: salt,
        },
      },
      {
        status: 429,
        body: {
          status: "challenge_required",
          error: "still_blocked",
        },
      },
    ]);

    const res = await window.fetch("/api/login", {
      method: "POST",
      body: JSON.stringify({ test: 1 }),
    });

    expect(res.status).toBe(429);
    expect(sentRequests).toHaveLength(2);
    const data = await res.json();
    expect(data.error).toBe("still_blocked");
  });

  it("stream body (ReadableStream) is returned 429 unchanged without retry", async () => {
    const salt = "aa.1800000000001.1.bb";
    setupFetchMock([
      {
        status: 429,
        body: {
          status: "challenge_required",
          action: "challenge",
          pow_difficulty: 1,
          pow_salt: salt,
        },
      },
    ]);

    const stream = new ReadableStream({
      start(controller) {
        controller.enqueue(new TextEncoder().encode("streaming"));
        controller.close();
      },
    });

    const res = await window.fetch("/api/login", {
      method: "POST",
      body: stream,
      duplex: "half",
    });

    expect(res.status).toBe(429);
    expect(sentRequests).toHaveLength(1);
    // Body is untouched clone so caller can read it
    const data = await res.json();
    expect(data.status).toBe("challenge_required");
  });

  it("untouched response when no retry happens (clone contract)", async () => {
    setupFetchMock([
      {
        status: 429,
        body: { status: "rate_limited", error: "Too many requests" },
      },
    ]);

    const res = await window.fetch("/api/login", {
      method: "POST",
      body: "plain-data",
    });

    expect(res.status).toBe(429);
    expect(sentRequests).toHaveLength(1);
    const data = await res.json();
    expect(data.error).toBe("Too many requests");
  });
});

describe("Vanilla protectAxios HTTP 429 PoW retry", () => {
  let savedFetch;

  beforeEach(() => {
    sdk.reset();
    sdk.currentChallenge = null;
    sdk.challengeCreatedAt = 0;
    savedFetch = window.fetch;
    window.fetch = async (url) => {
      if (String(url).startsWith("/api/challenge")) {
        return jsonResponse(200, { challenge: signedChallenge() });
      }
      return jsonResponse(200, { challenge: signedChallenge() });
    };
  });

  afterEach(() => {
    window.fetch = savedFetch;
  });

  function createAxiosMock(responses) {
    const requestInterceptors = [];
    const responseInterceptors = [];
    const sentRequests = [];

    const axiosInstance = async (config) => {
      // 1. Run request interceptors
      let currConfig = { ...config, headers: { ...(config.headers || {}) } };
      for (const { fulfilled } of requestInterceptors) {
        if (fulfilled) currConfig = await fulfilled(currConfig);
      }

      // Record snapshot of headers sent
      sentRequests.push({
        url: currConfig.url,
        method: currConfig.method,
        data: currConfig.data,
        headers: { ...(currConfig.headers || {}) },
      });
      const next = responses.shift();

      if (next.status >= 200 && next.status < 300) {
        let resp = { status: next.status, data: next.body, config: currConfig };
        for (const { fulfilled } of responseInterceptors) {
          if (fulfilled) resp = await fulfilled(resp);
        }
        return resp;
      } else {
        const err = new Error(`Request failed with status code ${next.status}`);
        err.config = currConfig;
        err.response = { status: next.status, data: next.body, config: currConfig };
        for (const { rejected } of responseInterceptors) {
          if (rejected) {
            return await rejected(err);
          }
        }
        throw err;
      }
    };

    axiosInstance.request = axiosInstance;
    axiosInstance.interceptors = {
      request: {
        use(fulfilled, rejected) {
          requestInterceptors.push({ fulfilled, rejected });
        },
      },
      response: {
        use(fulfilled, rejected) {
          responseInterceptors.push({ fulfilled, rejected });
        },
      },
    };

    return { axiosInstance, sentRequests };
  }

  it("no 429 -> one request, returns 200, resets telemetry", async () => {
    const { axiosInstance, sentRequests } = createAxiosMock([
      { status: 200, body: { status: "allowed" } },
    ]);
    sdk.protectAxios(axiosInstance, ["/api/login"]);

    pressKey(window, "c", "KeyC");
    expect(sdk.keystrokes.length).toBeGreaterThan(0);

    const res = await axiosInstance({ url: "/api/login", method: "post", data: { a: 1 } });
    expect(res.status).toBe(200);
    expect(sentRequests).toHaveLength(1);
    expect(sentRequests[0].headers["X-Synapse-Token"]).toBeDefined();
    expect(sdk.keystrokes.length).toBe(0);
  });

  it.skipIf(!PY)("429 top-level and detail -> solves PoW and retries once with PoW headers, verified by Python", async () => {
    const salt = getSalt(2);
    const { axiosInstance, sentRequests } = createAxiosMock([
      {
        status: 429,
        body: {
          status: "challenge_required",
          action: "challenge",
          pow_difficulty: 2,
          pow_salt: salt,
        },
      },
      { status: 200, body: { status: "allowed" } },
    ]);
    sdk.protectAxios(axiosInstance, ["/api/login"]);

    const res = await axiosInstance({ url: "/api/login", method: "post", data: { user: "axios-user" } });
    expect(res.status).toBe(200);
    expect(sentRequests).toHaveLength(2);

    const first = sentRequests[0];
    const second = sentRequests[1];
    expect(first.headers["X-Synapse-Token"]).toBeDefined();
    expect(first.headers["X-Synapse-Pow-Nonce"]).toBeUndefined();

    expect(second.headers["X-Synapse-Token"]).toBeDefined();
    expect(second.headers["X-Synapse-Token"]).not.toBe(first.headers["X-Synapse-Token"]);
    expect(second.headers["X-Synapse-Pow-Salt"]).toBe(salt);
    expect(second.headers["X-Synapse-Pow-Nonce"]).toBeDefined();

    const verdict = pyVerify(second.headers["X-Synapse-Token"], {
      salt: second.headers["X-Synapse-Pow-Salt"],
      nonce: second.headers["X-Synapse-Pow-Nonce"],
    });
    expect(verdict.ok).toBe(true);
    expect(verdict.pow).toBe(true);
  }, 30000);

  it.skipIf(!PY)("429 under detail -> solves PoW and retries once, verified by Python", async () => {
    const salt = getSalt(2);
    const { axiosInstance, sentRequests } = createAxiosMock([
      {
        status: 429,
        body: {
          status_code: 429,
          detail: {
            status: "challenge_required",
            action: "challenge",
            pow_difficulty: 2,
            pow_salt: salt,
          },
        },
      },
      { status: 200, body: { status: "allowed" } },
    ]);
    sdk.protectAxios(axiosInstance, ["/api/login"]);

    const res = await axiosInstance({ url: "/api/login", method: "post", data: { user: "axios-user" } });
    expect(res.status).toBe(200);
    expect(sentRequests).toHaveLength(2);

    const second = sentRequests[1];
    expect(second.headers["X-Synapse-Pow-Salt"]).toBe(salt);
    expect(second.headers["X-Synapse-Pow-Nonce"]).toBeDefined();

    const verdict = pyVerify(second.headers["X-Synapse-Token"], {
      salt: second.headers["X-Synapse-Pow-Salt"],
      nonce: second.headers["X-Synapse-Pow-Nonce"],
    });
    expect(verdict.ok).toBe(true);
    expect(verdict.pow).toBe(true);
  }, 30000);

  it("second 429 is rejected, not retried", async () => {
    const salt = "aa.1800000000001.1.bb";
    const { axiosInstance, sentRequests } = createAxiosMock([
      {
        status: 429,
        body: {
          status: "challenge_required",
          action: "challenge",
          pow_difficulty: 1,
          pow_salt: salt,
        },
      },
      {
        status: 429,
        body: {
          status: "challenge_required",
          error: "still_blocked_axios",
        },
      },
    ]);
    sdk.protectAxios(axiosInstance, ["/api/login"]);

    await expect(
      axiosInstance({ url: "/api/login", method: "post", data: { a: 1 } })
    ).rejects.toThrow();

    expect(sentRequests).toHaveLength(2);
  });

  it("stream body is rejected 429 without retry", async () => {
    const salt = "aa.1800000000001.1.bb";
    const { axiosInstance, sentRequests } = createAxiosMock([
      {
        status: 429,
        body: {
          status: "challenge_required",
          action: "challenge",
          pow_difficulty: 1,
          pow_salt: salt,
        },
      },
    ]);
    sdk.protectAxios(axiosInstance, ["/api/login"]);

    const stream = new ReadableStream({
      start(c) {
        c.enqueue(new TextEncoder().encode("stream"));
        c.close();
      },
    });

    await expect(
      axiosInstance({ url: "/api/login", method: "post", data: stream })
    ).rejects.toThrow();

    expect(sentRequests).toHaveLength(1);
  });
});

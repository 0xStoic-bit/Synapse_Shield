// Vue composable: automatic proof-of-work retry on HTTP 429 `challenge_required`.
// Mirrors sdk-tests/tests/react_pow_retry.test.js.
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { spawnSync } from "node:child_process";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { createApp, defineComponent, nextTick } from "vue";
import { decodeToken, pressKey } from "./helpers.js";

const flush = () => new Promise((resolve) => setTimeout(resolve, 0));
const sha256hex = async (s) => {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, "0")).join("");
};
const SIGNED_SALT = "0123456789abcdef.1800000000000.3.deadbeef";

let challengeCounter = 0;
const newChallenge = () => `n${++challengeCounter}.${Date.now()}.bind.sig`;

const jsonResponse = (status, body) =>
  new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });

function installServer(submitResponses) {
  const submits = [];
  const fetchMock = vi.fn(async (url, init) => {
    if (String(url).startsWith("/api/challenge")) return jsonResponse(200, { challenge: newChallenge() });
    const body = JSON.parse(init.body);
    submits.push({ url, body, at: Date.now() });
    const next = submitResponses.shift();
    return jsonResponse(next.status, next.body);
  });
  vi.stubGlobal("fetch", fetchMock);
  window.fetch = fetchMock;
  return { submits, fetchMock };
}

async function mountComposable() {
  const { useSynapseShield } = await import("../../synapse-shield-vue/src/useSynapseShield.ts");
  let api = null;
  const Harness = defineComponent({
    setup() {
      api = useSynapseShield();
      return () => null;
    },
  });
  const container = document.createElement("div");
  document.body.appendChild(container);
  const app = createApp(Harness);
  app.mount(container);
  for (let i = 0; i < 5 && !api.isReady.value; i++) {
    await flush();
    await nextTick();
  }
  if (!api.isReady.value) throw new Error("Vue SDK never became ready");
  return { api: () => api, unmount: () => { app.unmount(); container.remove(); } };
}

const buildBody = (p) => ({ user: "u", synapse_token: p.token, pow_salt: p.pow_salt, pow_nonce: p.pow_nonce });

beforeAll(() => {
  HTMLCanvasElement.prototype.getContext = () => null;
});

describe("Vue solvePow", () => {
  let mounted;
  beforeEach(() => {
    document.body.innerHTML = "";
  });
  afterEach(() => {
    if (mounted) mounted.unmount();
    mounted = null;
  });

  it("returns a nonce whose sha256(salt + nonce) has the required zero hex prefix, at every difficulty", async () => {
    installServer([]);
    mounted = await mountComposable();
    const { solvePow } = mounted.api();
    for (const difficulty of [1, 2, 3, 4]) {
      const result = await solvePow(SIGNED_SALT, difficulty);
      expect(result).not.toBeNull();
      expect(result.salt).toBe(SIGNED_SALT);
      expect((await sha256hex(SIGNED_SALT + result.nonce)).startsWith("0".repeat(difficulty))).toBe(true);
    }
  });
});

describe("Vue submitProtected - PoW retry", () => {
  let mounted;
  beforeEach(() => {
    document.body.innerHTML = "";
  });
  afterEach(() => {
    if (mounted) mounted.unmount();
    mounted = null;
  });

  it("429 challenge_required -> solves -> second request carries valid pow fields and a fresh token -> 200", async () => {
    const server = installServer([
      { status: 429, body: { status: "challenge_required", action: "challenge", pow_difficulty: 3, pow_salt: SIGNED_SALT } },
      { status: 200, body: { status: "allowed" } },
    ]);
    mounted = await mountComposable();
    const api = mounted.api();
    pressKey(window, "a", "KeyA");

    const res = await api.submitProtected("/api/login", buildBody);
    expect(res.status).toBe(200);
    expect((await res.json()).status).toBe("allowed");

    expect(server.submits).toHaveLength(2);
    const [first, second] = server.submits.map((s) => s.body);
    expect(first.pow_nonce).toBeUndefined();
    expect(second.pow_salt).toBe(SIGNED_SALT);
    expect(typeof second.pow_nonce).toBe("number");
    expect((await sha256hex(SIGNED_SALT + second.pow_nonce)).startsWith("000")).toBe(true);

    const env1 = decodeToken(first.synapse_token);
    const env2 = decodeToken(second.synapse_token);
    expect(env2.challenge).not.toBe(env1.challenge);
    const ts2 = parseInt(env2.challenge.split(".")[1], 10);
    expect(server.submits[1].at - ts2).toBeGreaterThanOrEqual(1500);
    const times = env2.telemetry.keystrokes.map((k) => k.t);
    expect(times.length).toBeGreaterThan(0);
    expect(Math.min(...times)).toBeGreaterThanOrEqual(ts2 - 5000);
  }, 20000);

  it("does not loop: a second 429 is returned to the caller after exactly two requests", async () => {
    const challenge = { status: "challenge_required", action: "challenge", pow_difficulty: 3, pow_salt: SIGNED_SALT };
    const server = installServer([
      { status: 429, body: challenge },
      { status: 429, body: { ...challenge, pow_salt: "aa.1800000000001.3.bb" } },
      { status: 200, body: { status: "allowed" } },
    ]);
    mounted = await mountComposable();
    const res = await mounted.api().submitProtected("/api/login", buildBody);
    expect(res.status).toBe(429);
    expect(server.submits).toHaveLength(2);
  }, 20000);

  it("returns non-PoW responses untouched without retrying (200 and non-challenge 429)", async () => {
    const server = installServer([
      { status: 200, body: { status: "allowed" } },
      { status: 429, body: { error: "rate limited" } },
    ]);
    mounted = await mountComposable();
    const ok = await mounted.api().submitProtected("/api/login", buildBody);
    expect(ok.status).toBe(200);
    const limited = await mounted.api().submitProtected("/api/login", buildBody);
    expect(limited.status).toBe(429);
    expect(server.submits).toHaveLength(2);
  }, 20000);

  it("solves and retries once when 429 challenge fields are nested under detail (defence in depth)", async () => {
    const detailChallenge = {
      status_code: 429,
      detail: {
        status: "challenge_required",
        action: "challenge",
        pow_difficulty: 2,
        pow_salt: SIGNED_SALT,
      },
    };
    const { submits } = installServer([
      { status: 429, body: detailChallenge },
      { status: 200, body: { status: "allowed" } },
    ]);
    mounted = await mountComposable();
    const res = await mounted.api().submitProtected("/api/login", buildBody);
    expect(res.status).toBe(200);
    expect(submits).toHaveLength(2);
    expect(submits[0].body.pow_nonce).toBeUndefined();
    expect(submits[1].body.pow_salt).toBe(SIGNED_SALT);
    expect(submits[1].body.pow_nonce).toBeDefined();
  }, 20000);
});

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
  SYNAPSE_DB_PATH: path.join(mkdtempSync(path.join(tmpdir(), "synapse-vue-pow-")), "nonces.db"),
};
const runPy = (code, args = []) => {
  const r = spawnSync(PY[0], [...PY.slice(1), "-c", code, ...args], { encoding: "utf8", env: pyEnv });
  if (r.status !== 0) throw new Error(r.stderr);
  return r.stdout.trim();
};

describe.skipIf(!PY)("Vue solvePow vs Python verify_and_consume_pow", () => {
  let mounted;
  afterEach(() => {
    if (mounted) mounted.unmount();
    mounted = null;
  });

  it("server accepts the Vue nonce once and rejects its replay", async () => {
    installServer([]);
    mounted = await mountComposable();
    const salt = runPy(
      "from synapse_shield.tokens import generate_pow_salt; print(generate_pow_salt(client_ip='203.0.113.7', difficulty=4))",
    );
    const solved = await mounted.api().solvePow(salt, 4);
    expect(solved).not.toBeNull();
    const verify =
      "import sys; from synapse_shield.tokens import verify_and_consume_pow as v; print(v(sys.argv[1], sys.argv[2], client_ip='203.0.113.7'))";
    expect(runPy(verify, [salt, String(solved.nonce)])).toBe("True");
    expect(runPy(verify, [salt, String(solved.nonce)])).toBe("False");
  }, 60000);
});

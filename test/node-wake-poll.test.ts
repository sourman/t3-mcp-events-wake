import assert from "node:assert/strict";
import { mkdtemp, readFile, rm, stat, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";

import { SdkErrorCode, SdkHttpError, UnauthorizedError } from "@modelcontextprotocol/client";

import { iso, type Clock } from "../src/clock.ts";
import { assertAuthConfig, assertRuntimeConfig, loadConfig, redactionSecrets, type Config } from "../src/config.ts";
import { EVENTS_EXTENSION, type Registration } from "../src/domain.ts";
import { parsePrUrl } from "../src/notice.ts";
import { createWakeCooldown, runCycles } from "../src/loop.ts";
import { FileOAuthClientProvider } from "../src/oauth-file.ts";
import { pollParams } from "../src/protocol.ts";
import { redact, createLogger } from "../src/redact.ts";
import { assertEventsReady, mapSdkError, withEventNameHeader, withRequestTimeout } from "../src/sdk-session.ts";
import { ReauthRequiredError, StaleCursorError, TransientError } from "../src/session.ts";
import { Store, emptyRegistration } from "../src/store.ts";
import { postWake } from "../src/webhook.ts";
import { JsonRpcEventsSession, listenRpc, type RpcCall, type RpcResult } from "./json-rpc-session.ts";

const ENV_ID = "00000000-0000-4000-8000-000000000001";
const THREAD_ID = "00000000-0000-4000-8000-000000000002";
const RUN_ID = "00000000-0000-4000-8000-000000000003";
const RUN_TWO = "00000000-0000-4000-8000-000000000013";
const PROJECT_ID = "00000000-0000-4000-8000-000000000004";
const OTHER_THREAD = "00000000-0000-4000-8000-000000000099";
const SECRET = "fixture-bearer-secret-9f3c";
const WHEN = "2026-11-01T00:00:00.000Z";

type HookHit = { body: unknown; authorization: string | null };

type Fixture = {
  dir: string;
  config: Config;
  store: Store;
  session: JsonRpcEventsSession;
  clock: Clock;
  lines: string[];
  hits: HookHit[];
  calls: RpcCall[];
};

function clockAt(start: number): Clock {
  let now = start;
  return {
    now: () => now,
    sleep: async (ms: number) => {
      now += ms;
    },
  };
}

function settledData(runId: string, threadId = THREAD_ID, child = false) {
  return {
    id: `milestone-${runId}`,
    occurredAt: WHEN,
    projectId: PROJECT_ID,
    threadId,
    parentThreadId: null,
    actor: { kind: "user" },
    isSubagentChild: child,
    runId,
    outcome: "completed",
  };
}

function inputData(requestId: string, runId: string = RUN_ID) {
  return {
    id: `milestone-${requestId}`,
    occurredAt: WHEN,
    projectId: PROJECT_ID,
    threadId: THREAD_ID,
    parentThreadId: null,
    actor: { kind: "user" },
    isSubagentChild: false,
    runId,
    requestId,
    kind: "approval",
  };
}

function pollEvent(eventId: string, data: unknown) {
  return { eventId, timestamp: WHEN, data };
}

function emptyPage(cursor: string) {
  return { events: [], cursor, hasMore: false, truncated: false };
}

function listedTypes(): RpcResult {
  return {
    result: {
      events: [
        { name: "thread.run_settled", delivery: ["poll"] },
        { name: "thread.needs_input", delivery: ["poll"] },
      ],
    },
  };
}

function threadPayload(status: string, runId = RUN_ID, pending = 0) {
  return {
    thread: {
      projectId: PROJECT_ID,
      title: "fixture",
      link: "https://example.invalid/threads/fixture",
      status: pending > 0 ? "waiting" : "idle",
      latestRunId: runId,
      activeRunId: null,
      pendingRequestCount: pending,
    },
    recentRuns: [{ runId, status, completedAt: WHEN }],
  };
}

async function listenWebhook(
  decide: (index: number) => { status: number; body: string },
): Promise<{ url: string; hits: HookHit[]; close: () => Promise<void> }> {
  const hits: HookHit[] = [];
  const server = createServer(async (request, response) => {
    const chunks: Buffer[] = [];
    for await (const chunk of request) chunks.push(Buffer.from(chunk));
    const raw = Buffer.concat(chunks).toString("utf8");
    let body: unknown = raw;
    try {
      body = JSON.parse(raw) as unknown;
    } catch {
      body = raw;
    }
    const header = request.headers.authorization;
    hits.push({ body, authorization: typeof header === "string" ? header : null });
    const outcome = decide(hits.length);
    const encoded = outcome.body;
    response.writeHead(outcome.status, {
      "content-type": "application/json",
      "content-length": Buffer.byteLength(encoded),
    });
    response.end(encoded);
  });
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });
  const address = server.address();
  if (address === null || typeof address === "string") throw new Error("webhook mock has no port");
  return {
    url: `http://127.0.0.1:${address.port}/hooks/routine`,
    hits,
    close: () =>
      new Promise((resolve, reject) => {
        server.close((error) => (error ? reject(error) : resolve()));
      }),
  };
}

async function withFixture(
  handle: (call: RpcCall) => RpcResult | Promise<RpcResult>,
  run: (ctx: Fixture) => Promise<void>,
  options?: {
    config?: Partial<Config>;
    hook?: (index: number) => { status: number; body: string };
  },
): Promise<void> {
  const dir = await mkdtemp(join(tmpdir(), "t3-wake-"));
  const calls: RpcCall[] = [];
  let store: Store | undefined;
  let closeRpc = async () => {};
  let closeHook = async () => {};
  try {
    const rpc = await listenRpc(async (call) => {
      calls.push(call);
      return handle(call);
    });
    closeRpc = rpc.close;
    const hook = await listenWebhook(
      options?.hook ?? (() => ({ status: 200, body: '{"ok":true}' })),
    );
    closeHook = hook.close;
    const config: Config = {
      t3McpUrl: rpc.url,
      oauthTokenPath: join(dir, "oauth-tokens.json"),
      oauthCallbackPort: 9,
      oauthRedirectUrl: "http://127.0.0.1:9/callback",
      oauthTimeoutMs: 1000,
      webhookUrl: hook.url,
      webhookSecret: SECRET,
      databasePath: join(dir, "wake.sqlite"),
      registryPath: join(dir, "registry.json"),
      environmentId: ENV_ID,
      whitelist: { environmentIds: [], threadIds: [], runIds: [] },
      workflowRunIds: [],
      pollIntervalMs: 0,
      pollMinIntervalMs: 0,
      pollMaxEvents: 50,
      pollMaxAgeMs: null,
      includeSubagentChildren: false,
      maxSendsPerHour: 60,
      mcpRequestTimeoutMs: 30_000,
      webhookTimeoutMs: 15_000,
      webhookTargets: {},
      webhookTargetByProject: {},
      webhookTargetByEnvironment: {},
      enrollment: { projectIds: [], titlePrefixes: [], environmentIds: [] },
      autoUnregister: false,
      autoEnrollIntervalMs: 30_000,
      outboxMaxAttempts: 5,
      startupReconnectMaxAttempts: 5,
      reauthAlertEnabled: false,
      retentionDays: 30,
      ...options?.config,
    };
    store = new Store(config.databasePath);
    const lines: string[] = [];
    await run({
      dir,
      config,
      store,
      session: new JsonRpcEventsSession(rpc.url),
      clock: clockAt(Date.parse(WHEN)),
      lines,
      hits: hook.hits,
      calls,
    });
    assert.equal(lines.join("\n").includes(SECRET), false);
    const database = await readFile(config.databasePath);
    assert.equal(database.includes(Buffer.from(SECRET)), false);
    assert.equal(database.includes(Buffer.from(hook.url)), false);
    const registry = await readFile(config.registryPath, "utf8").catch(() => "");
    assert.equal(registry.includes(SECRET), false);
    assert.equal(registry.includes(hook.url), false);
  } finally {
    store?.close();
    await closeRpc();
    await closeHook();
    await rm(dir, { recursive: true, force: true });
  }
}

function register(store: Store, overrides?: Partial<Registration>): void {
  const base = emptyRegistration({
    environmentId: ENV_ID,
    threadId: THREAD_ID,
    runId: RUN_ID,
    projectId: PROJECT_ID,
    title: "fixture",
    link: "https://example.invalid/threads/fixture",
    registeredAt: WHEN,
  });
  store.upsertRegistration({ ...base, ...overrides });
}

function arm(store: Store, clock: Clock, overrides?: Partial<Registration>): void {
  const now = iso(clock);
  store.setBootstrapped(now);
  store.saveCursor("thread.run_settled", "cursor-kept", now);
  store.saveCursor("thread.needs_input", "cursor-kept", now);
  register(store, { snapshotted: true, ...overrides });
}

async function cycle(
  ctx: Fixture,
  maxCycles = 1,
  extra?: { signal?: AbortSignal; reconnect?: () => Promise<JsonRpcEventsSession> },
): Promise<void> {
  await runCycles({
    config: ctx.config,
    session: ctx.session,
    store: ctx.store,
    clock: ctx.clock,
    log: createLogger(redactionSecrets(ctx.config), (line) => ctx.lines.push(line)),
    fetchImpl: globalThis.fetch,
    maxCycles,
    signal: extra?.signal,
    reconnect: extra?.reconnect,
  });
}

function polls(ctx: Fixture): RpcCall[] {
  return ctx.calls.filter((call) => call.method === "events/poll");
}

test("poll params keep a null cursor and omit subagent children", () => {
  const params = pollParams({
    name: "thread.run_settled",
    arguments: { threadIds: [THREAD_ID], includeSubagentChildren: false },
    cursor: null,
    maxEvents: 50,
  });
  assert.equal(params.cursor, null);
  assert.equal("includeSubagentChildren" in (params.arguments as object), false);
  const included = pollParams({
    name: "thread.needs_input",
    arguments: { includeSubagentChildren: true },
    cursor: "abc",
  });
  assert.equal(
    (included.arguments as { includeSubagentChildren?: boolean }).includeSubagentChildren,
    true,
  );
});

test("events readiness requires the extension and both watched types", async () => {
  const ready = {
    getProtocolEra: () => "modern" as const,
    getServerCapabilities: () => ({ extensions: { [EVENTS_EXTENSION]: {} } }),
    async request() {
      return {
        events: [
          { name: "thread.run_settled", delivery: ["poll"] },
          { name: "thread.needs_input", delivery: ["poll"] },
        ],
      };
    },
    async listTools() {
      return { tools: [] };
    },
    async callTool() {
      return {};
    },
    async close() {},
  };
  const selection = await assertEventsReady(ready);
  assert.deepEqual(selection.pollTypes, ["thread.run_settled", "thread.needs_input"]);
  assert.equal(selection.watch, "absent");
  await assert.rejects(
    () => assertEventsReady({ ...ready, getServerCapabilities: () => ({ extensions: {} }) }),
    /does not advertise/,
  );
  await assert.rejects(
    () => assertEventsReady({ ...ready, getProtocolEra: () => "legacy" as const }),
    /older than 2026-07-28/,
  );
});

test("sdk 401 and 403 map to re-authorization", () => {
  const forbidden = mapSdkError(
    new SdkHttpError(SdkErrorCode.ClientHttpForbidden, "forbidden", { status: 403 }),
  );
  assert.ok(forbidden instanceof ReauthRequiredError);
  assert.equal(forbidden.status, 403);
  const unauthorized = mapSdkError(new UnauthorizedError("unauthorized"));
  assert.ok(unauthorized instanceof ReauthRequiredError);
  assert.equal(unauthorized.status, 401);
  assert.ok(mapSdkError(new Error("cursor expired")) instanceof StaleCursorError);
  const timedOut = mapSdkError(new DOMException("The operation was aborted due to timeout", "TimeoutError"));
  assert.ok(timedOut instanceof TransientError);
  assert.equal(timedOut instanceof ReauthRequiredError, false);
  const aborted = mapSdkError(new DOMException("The operation was aborted", "AbortError"));
  assert.ok(aborted instanceof TransientError);
  assert.equal(aborted instanceof ReauthRequiredError, false);
});

test("event name header is set for events/poll", async () => {
  let seen: string | null = null;
  const wrapped = withEventNameHeader(async (_input, init) => {
    seen = new Headers(init?.headers).get("mcp-name");
    return new Response("{}", { status: 200 });
  });
  await wrapped("https://example.invalid/mcp", {
    method: "POST",
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "events/poll",
      params: { name: "thread.needs_input" },
    }),
  });
  assert.equal(seen, "thread.needs_input");
});

test("oauth token file is mode 0600 under the fixture directory", async () => {
  const dir = await mkdtemp(join(tmpdir(), "t3-wake-oauth-"));
  try {
    const path = join(dir, "oauth-tokens.json");
    const provider = new FileOAuthClientProvider(
      path,
      {
        redirect_uris: ["http://127.0.0.1:9/callback"],
        grant_types: ["authorization_code", "refresh_token"],
        response_types: ["code"],
        token_endpoint_auth_method: "none",
      },
      () => undefined,
    );
    provider.saveTokens({ access_token: "fixture-access-token", token_type: "Bearer" });
    const mode = (await stat(path)).mode & 0o777;
    assert.equal(mode, 0o600);
    const saved = await readFile(path, "utf8");
    assert.equal(saved.includes("fixture-access-token"), true);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("config paths stay under the fixture cwd", async () => {
  const dir = await mkdtemp(join(tmpdir(), "t3-wake-config-"));
  try {
    await writeFile(join(dir, "secret.txt"), "file-secret\n");
    const config = loadConfig(
      {
        HOME: "/home/SHOULD_NOT_APPEAR",
        USERPROFILE: "C:\\Users\\SHOULD_NOT_APPEAR",
        T3_MCP_URL: "https://example.invalid/mcp",
        GROK_BOT_WEBHOOK_URL: "https://example.invalid/hooks/routine",
        GROK_BOT_WEBHOOK_SECRET_FILE: "./secret.txt",
        ENVIRONMENT_ID: ENV_ID,
        DATABASE_PATH: "./data/wake.sqlite",
        REGISTRY_PATH: "./data/registry.json",
        OAUTH_TOKEN_PATH: "./data/oauth-tokens.json",
      },
      { cwd: dir },
    );
    assert.equal(config.databasePath, join(dir, "data", "wake.sqlite"));
    assert.equal(config.registryPath, join(dir, "data", "registry.json"));
    assert.equal(config.oauthTokenPath, join(dir, "data", "oauth-tokens.json"));
    assert.equal(config.webhookSecret, "file-secret");
    const rendered = JSON.stringify(config);
    assert.equal(rendered.includes("SHOULD_NOT_APPEAR"), false);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("config.example.json loads the inline webhook secret", () => {
  const root = fileURLToPath(new URL("..", import.meta.url));
  const config = loadConfig({ CONFIG_PATH: "config.example.json" }, { cwd: root });
  assert.equal(config.webhookSecret, "replace-with-fake-secret");
  assert.equal(config.t3McpUrl, "https://example.invalid/mcp");
  assert.equal(config.oauthTimeoutMs, 600_000);
  assert.equal(config.mcpRequestTimeoutMs, 30_000);
  assert.equal(config.webhookTimeoutMs, 15_000);
});

test("null and empty webhookSecretFile do not read a secret file", async () => {
  const dir = await mkdtemp(join(tmpdir(), "t3-wake-secret-file-"));
  try {
    for (const webhookSecretFile of [null, ""]) {
      await writeFile(
        join(dir, "local.json"),
        JSON.stringify({
          t3McpUrl: "https://example.invalid/mcp",
          webhookSecret: "inline-secret",
          webhookSecretFile,
        }),
      );
      const config = loadConfig({ CONFIG_PATH: "local.json" }, { cwd: dir });
      assert.equal(config.webhookSecret, "inline-secret");
    }
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("auth config requires only the MCP URL", () => {
  const config = loadConfig({ T3_MCP_URL: "https://example.invalid/mcp" });
  assert.doesNotThrow(() => assertAuthConfig(config));
  assert.throws(() => assertRuntimeConfig(config), /GROK_BOT_WEBHOOK_URL is required/);
  assert.throws(() => assertAuthConfig(loadConfig({})), /T3_MCP_URL is required/);
});

test("redact removes the bearer secret", () => {
  const line = redact(`Authorization: Bearer ${SECRET} token ${SECRET}`, [SECRET]);
  assert.equal(line.includes(SECRET), false);
  assert.match(line, /Bearer \[redacted\]/);
});

test("first start uses cursor null and wakes an already settled run", async () => {
  await withFixture(
    (call) => {
      if (call.method === "events/list") return listedTypes();
      if (call.method === "tools/list") return { result: { tools: [{ name: "t3_thread_read" }] } };
      if (call.method === "tools/call") {
        return { result: { structuredContent: threadPayload("completed") } };
      }
      if (call.method === "events/poll") {
        if (call.params.cursor !== null) {
          return {
            result: {
              events: [pollEvent("evt_history", settledData(RUN_ID))],
              cursor: "history",
              hasMore: false,
              truncated: false,
            },
          };
        }
        return { result: emptyPage("from-now") };
      }
      return { error: { code: -32601, message: "method not found" } };
    },
    async (ctx) => {
      register(ctx.store);
      await cycle(ctx);
      assert.equal(ctx.hits.length, 1);
      assert.deepEqual(ctx.hits[0]?.body, {
        schemaVersion: 1,
        source: "snapshot",
        eventType: "thread.run_settled",
        eventId: null,
        occurredAt: WHEN,
        environmentId: ENV_ID,
        projectId: PROJECT_ID,
        threadId: THREAD_ID,
        runId: RUN_ID,
        requestId: null,
        outcome: "completed",
        kind: null,
        untrusted: true,
        notice: { class: "coding_round_completed" },
        title: "fixture",
        link: "https://example.invalid/threads/fixture",
      });
      assert.equal(ctx.hits[0]?.authorization === `Bearer ${SECRET}`, true);
      assert.equal(JSON.stringify(ctx.hits).includes("evt_history"), false);
      assert.equal(polls(ctx).every((call) => call.params.cursor === null), true);
      assert.equal(polls(ctx).length, 2);
      assert.deepEqual(
        polls(ctx).map((call) => call.params.name),
        ["thread.run_settled", "thread.needs_input"],
      );
      const first = polls(ctx)[0];
      assert.equal(first?.mcpName, "thread.run_settled");
      const args = first?.params.arguments as { threadIds?: string[]; includeSubagentChildren?: boolean };
      assert.deepEqual(args.threadIds, [THREAD_ID]);
      assert.equal(args.includeSubagentChildren, undefined);
      const registry = JSON.parse(await readFile(ctx.config.registryPath, "utf8")) as {
        destinationHint: string;
        registrations: Array<{ lastKnownStatus: string; lastEventId: string | null }>;
      };
      assert.equal(
        registry.destinationHint,
        "configured in the Grok Bot routine prompt, not in this file",
      );
      assert.equal(registry.registrations[0]?.lastKnownStatus, "turn_ended");
      assert.equal(registry.registrations[0]?.lastEventId, null);
    },
  );
});

test("missing t3_thread_read skips the snapshot and still polls from null", async () => {
  await withFixture(
    (call) => {
      if (call.method === "events/list") return listedTypes();
      if (call.method === "tools/list") return { result: { tools: [] } };
      if (call.method === "events/poll") {
        if (call.params.cursor !== null) {
          return { result: { events: [pollEvent("evt_history", settledData(RUN_ID))], cursor: "h", hasMore: false, truncated: false } };
        }
        return { result: emptyPage("from-now") };
      }
      return { error: { code: -32601, message: "method not found" } };
    },
    async (ctx) => {
      register(ctx.store);
      await cycle(ctx);
      assert.equal(ctx.hits.length, 0);
      assert.equal(polls(ctx).every((call) => call.params.cursor === null), true);
    },
  );
});

test("event id and settled retries collapse, and a new request id is delivered", async () => {
  await withFixture(
    (call) => {
      if (call.method === "events/list") return listedTypes();
      if (call.method === "events/poll" && call.params.name === "thread.run_settled") {
        return {
          result: {
            events: [
              pollEvent("evt_child", settledData(RUN_ID, THREAD_ID, true)),
              pollEvent("evt_a", settledData(RUN_ID)),
              pollEvent("evt_a", settledData(RUN_ID)),
              pollEvent("evt_b", settledData(RUN_ID)),
              pollEvent("evt_other_run", settledData(RUN_TWO)),
              pollEvent("evt_stranger", settledData("00000000-0000-4000-8000-000000000088", OTHER_THREAD)),
            ],
            cursor: "page-settled",
            hasMore: false,
            truncated: false,
          },
        };
      }
      if (call.method === "events/poll" && call.params.name === "thread.needs_input") {
        return {
          result: {
            events: [
              pollEvent("evt_in1", inputData("req-1")),
              pollEvent("evt_in2", inputData("req-2")),
            ],
            cursor: "page-input",
            hasMore: false,
            truncated: false,
          },
        };
      }
      return { error: { code: -32601, message: "method not found" } };
    },
    async (ctx) => {
      arm(ctx.store, ctx.clock);
      await cycle(ctx);
      const ids = ctx.hits.map((hit) => (hit.body as { eventId: string }).eventId);
      assert.deepEqual(ids, ["evt_a", "evt_in1", "evt_in2"]);
      const second = ctx.hits[2]?.body as { requestId: string; source: string; kind: string };
      assert.equal(second.requestId, "req-2");
      assert.equal(second.source, "events");
      assert.equal(second.kind, "approval");
      assert.equal(ctx.store.counts().accepted, 3);
    },
  );
});

test("snapshot catch-up does not block a later run or a later request", async () => {
  let pollIndex = 0;
  await withFixture(
    (call) => {
      if (call.method === "events/list") return listedTypes();
      if (call.method === "tools/list") return { result: { tools: [{ name: "t3_thread_read" }] } };
      if (call.method === "tools/call") {
        return { result: { structuredContent: threadPayload("waiting", RUN_ID, 1) } };
      }
      if (call.method === "events/poll") {
        pollIndex += 1;
        if (pollIndex <= 2) {
          if (call.params.cursor !== null) {
            return { result: { events: [pollEvent("evt_history", settledData(RUN_ID))], cursor: "h", hasMore: false, truncated: false } };
          }
          return { result: emptyPage("from-now") };
        }
        if (call.params.name === "thread.run_settled") {
          return {
            result: {
              events: [pollEvent("evt_run2", settledData(RUN_TWO))],
              cursor: "live-settled",
              hasMore: false,
              truncated: false,
            },
          };
        }
        return {
          result: {
            events: [pollEvent("evt_req9", inputData("req-9", RUN_TWO))],
            cursor: "live-input",
            hasMore: false,
            truncated: false,
          },
        };
      }
      return { error: { code: -32601, message: "method not found" } };
    },
    async (ctx) => {
      register(ctx.store, { runId: null });
      await cycle(ctx, 2);
      const sources = ctx.hits.map((hit) => (hit.body as { source: string; eventType: string; eventId: string | null; runId: string | null; requestId: string | null }));
      assert.equal(sources.some((item) => item.source === "snapshot" && item.eventType === "thread.needs_input" && item.eventId === null), true);
      assert.equal(sources.some((item) => item.eventId === "evt_run2" && item.runId === RUN_TWO), true);
      assert.equal(sources.some((item) => item.eventId === "evt_req9" && item.requestId === "req-9"), true);
      assert.equal(JSON.stringify(ctx.hits).includes("evt_history"), false);
    },
  );
});

test("truncated cursor compensates from the thread read", async () => {
  await withFixture(
    (call) => {
      if (call.method === "events/list") return listedTypes();
      if (call.method === "tools/list") return { result: { tools: [{ name: "t3_thread_read" }] } };
      if (call.method === "tools/call") {
        return { result: { structuredContent: threadPayload("failed") } };
      }
      if (call.method === "events/poll") {
        return {
          result: {
            events: [],
            cursor: "after-gap",
            hasMore: false,
            truncated: true,
          },
        };
      }
      return { error: { code: -32601, message: "method not found" } };
    },
    async (ctx) => {
      arm(ctx.store, ctx.clock);
      await cycle(ctx);
      assert.equal(ctx.hits.length, 1);
      const body = ctx.hits[0]?.body as { source: string; outcome: string; eventId: null };
      assert.equal(body.source, "snapshot");
      assert.equal(body.outcome, "failed");
      assert.equal(body.eventId, null);
      assert.equal(ctx.store.getCursor("thread.run_settled"), "after-gap");
      assert.equal(ctx.store.getCursor("thread.needs_input"), "after-gap");
    },
  );
});

test("stale cursor compensates and continues from cursor null", async () => {
  await withFixture(
    (call) => {
      if (call.method === "events/list") return listedTypes();
      if (call.method === "tools/list") return { result: { tools: [{ name: "t3_thread_read" }] } };
      if (call.method === "tools/call") {
        return { result: { structuredContent: threadPayload("cancelled") } };
      }
      if (call.method === "events/poll" && call.params.cursor !== null) {
        return { status: 200, error: { code: -32000, message: "cursor expired" } };
      }
      if (call.method === "events/poll") return { result: emptyPage("resumed") };
      return { error: { code: -32601, message: "method not found" } };
    },
    async (ctx) => {
      arm(ctx.store, ctx.clock);
      await cycle(ctx);
      assert.equal(ctx.hits.length, 1);
      assert.equal((ctx.hits[0].body as { source: string }).source, "snapshot");
      assert.equal((ctx.hits[0].body as { outcome: string }).outcome, "cancelled");
      const nullPolls = polls(ctx).filter((call) => call.params.cursor === null);
      assert.equal(nullPolls.length, 2);
      assert.equal(ctx.store.getCursor("thread.run_settled"), "resumed");
    },
  );
});

test("webhook 500 is retried once and 200 is accepted", async () => {
  await withFixture(
    (call) => {
      if (call.method === "events/list") return listedTypes();
      if (call.method === "events/poll" && call.params.name === "thread.needs_input") {
        return {
          result: {
            events: [pollEvent("evt_in1", inputData("req-1"))],
            cursor: "ok",
            hasMore: false,
            truncated: false,
          },
        };
      }
      if (call.method === "events/poll") return { result: emptyPage("ok") };
      return { error: { code: -32601, message: "method not found" } };
    },
    async (ctx) => {
      arm(ctx.store, ctx.clock);
      await cycle(ctx);
      assert.equal(ctx.hits.length, 2);
      assert.equal(ctx.store.counts().accepted, 1);
      assert.equal(ctx.store.counts().failed, 0);
      assert.equal(ctx.store.counts().pending, 0);
      assert.equal(ctx.lines.some((line) => line.includes("webhook status=500")), true);
      assert.equal(ctx.lines.some((line) => line.includes("webhook accepted status=200")), true);
    },
    {
      hook: (index) => ({ status: index === 1 ? 500 : 200, body: `{"leak":"${SECRET}"}` }),
    },
  );
});

test("an empty poll page does not post", async () => {
  await withFixture(
    (call) => {
      if (call.method === "events/list") return listedTypes();
      if (call.method === "events/poll") return { result: emptyPage("quiet") };
      return { error: { code: -32601, message: "method not found" } };
    },
    async (ctx) => {
      arm(ctx.store, ctx.clock);
      await cycle(ctx);
      assert.equal(ctx.hits.length, 0);
      assert.equal(ctx.store.counts().pending, 0);
    },
  );
});

test("401 and 403 stop without another poll", async () => {
  for (const status of [401, 403] as const) {
    await withFixture(
      (call) => {
        if (call.method === "events/list") return listedTypes();
        if (call.method === "events/poll") {
          return { status, error: { code: -32001, message: "denied" } };
        }
        return { error: { code: -32601, message: "method not found" } };
      },
      async (ctx) => {
        arm(ctx.store, ctx.clock);
        await assert.rejects(() => cycle(ctx), (error: unknown) => {
          return error instanceof ReauthRequiredError && error.status === status;
        });
        assert.equal(polls(ctx).length, 1);
        assert.equal(ctx.hits.length, 0);
      },
    );
  }
});

test("rate limit leaves the rest of a burst pending", async () => {
  await withFixture(
    (call) => {
      if (call.method === "events/list") return listedTypes();
      if (call.method === "events/poll" && call.params.name === "thread.needs_input") {
        return {
          result: {
            events: [1, 2, 3, 4, 5].map((index) => pollEvent(`evt_${index}`, inputData(`req-${index}`))),
            cursor: "burst",
            hasMore: false,
            truncated: false,
          },
        };
      }
      if (call.method === "events/poll") return { result: emptyPage("burst") };
      return { error: { code: -32601, message: "method not found" } };
    },
    async (ctx) => {
      arm(ctx.store, ctx.clock);
      await cycle(ctx);
      assert.equal(ctx.hits.length, 2);
      assert.equal(ctx.store.counts().accepted, 2);
      assert.equal(ctx.store.counts().pending, 3);
      assert.equal(ctx.lines.some((line) => line.includes("rate limit reached")), true);
    },
    { config: { maxSendsPerHour: 2 } },
  );
});

function listedWith(
  extra: Array<{ name: string; delivery: string[] }> = [],
): RpcResult {
  return {
    result: {
      events: [
        { name: "thread.run_settled", delivery: ["poll"] },
        { name: "thread.needs_input", delivery: ["poll"] },
        ...extra,
      ],
    },
  };
}

function watchData(
  summary: string,
  outcome = "updated",
  threadId = THREAD_ID,
) {
  return {
    occurredAt: WHEN,
    projectId: PROJECT_ID,
    threadId,
    isSubagentChild: false,
    pullRequests: [{ host: "github.com", repository: "acme/app", number: 12 }],
    outcome,
    summary,
    watchEnded: summary.includes("stopped watching"),
  };
}

function pollNames(ctx: Fixture): string[] {
  return polls(ctx).map((call) => String(call.params.name));
}

test("parsePrUrl keeps an https pull request and rejects dirty input", () => {
  assert.equal(
    parsePrUrl("https://github.com/acme/app/pull/12?diff=1#files"),
    "https://github.com/acme/app/pull/12",
  );
  assert.equal(
    parsePrUrl("https://gitlab.com/group/proj/-/merge_requests/3"),
    "https://gitlab.com/group/proj/-/merge_requests/3",
  );
  assert.equal(parsePrUrl("http://github.com/acme/app/pull/12"), undefined);
  assert.equal(parsePrUrl("https://example.invalid/threads/fixture"), undefined);
  assert.equal(parsePrUrl("https://github.com/acme/app/pull/0"), undefined);
});

test("a non-pollable watch and an unknown listed name are not polled", async () => {
  await withFixture(
    (call) => {
      if (call.method === "events/list") {
        return listedWith([
          { name: "pr.watch_wake", delivery: ["webhook"] },
          { name: "widget.unknown", delivery: ["poll"] },
        ]);
      }
      if (call.method === "events/poll") return { result: emptyPage("quiet") };
      return { error: { code: -32601, message: "method not found" } };
    },
    async (ctx) => {
      arm(ctx.store, ctx.clock);
      await cycle(ctx);
      assert.deepEqual(pollNames(ctx), ["thread.run_settled", "thread.needs_input"]);
      assert.equal(ctx.hits.length, 0);
      const mentions = ctx.lines.filter((line) => line.includes("unknown event type=widget.unknown"));
      assert.equal(mentions.length, 1);
      assert.equal(ctx.lines.some((line) => line.includes("unknown event type=pr.watch_wake")), false);
    },
  );
});

test("a run-scoped registration receives checks passed as ci_succeeded", async () => {
  await withFixture(
    (call) => {
      if (call.method === "events/list") {
        return listedWith([{ name: "pr.watch_wake", delivery: [] }]);
      }
      if (call.method === "events/poll" && call.params.name === "pr.watch_wake") {
        return {
          result: {
            events: [pollEvent("evt_pass", watchData("#12: checks passed", "completed"))],
            cursor: "watch",
            hasMore: false,
            truncated: false,
          },
        };
      }
      if (call.method === "events/poll") return { result: emptyPage("quiet") };
      return { error: { code: -32601, message: "method not found" } };
    },
    async (ctx) => {
      arm(ctx.store, ctx.clock, { lastKnownStatus: "running" });
      await cycle(ctx);
      assert.equal(pollNames(ctx).includes("pr.watch_wake"), true);
      assert.equal(ctx.hits.length, 1);
      const body = ctx.hits[0]?.body as {
        eventType: string;
        outcome: null;
        kind: null;
        runId: null;
        watchOutcome: string;
        notice: { class: string; prUrl: string | null };
      };
      assert.equal(body.eventType, "pr.watch_wake");
      assert.equal(body.outcome, null);
      assert.equal(body.kind, null);
      assert.equal(body.runId, null);
      assert.equal(body.watchOutcome, "completed");
      assert.equal(body.notice.class, "ci_succeeded");
      assert.equal(body.notice.prUrl, "https://github.com/acme/app/pull/12");
      const registry = JSON.parse(await readFile(ctx.config.registryPath, "utf8")) as {
        registrations: Array<{ lastKnownStatus: string; lastOutcome: string | null }>;
      };
      assert.equal(registry.registrations[0]?.lastKnownStatus, "running");
      assert.equal(registry.registrations[0]?.lastOutcome, null);
    },
  );
});

test("checks failed and checks finished become ci_failed", async () => {
  await withFixture(
    (call) => {
      if (call.method === "events/list") return listedWith([{ name: "pr.watch_wake", delivery: ["poll"] }]);
      if (call.method === "events/poll" && call.params.name === "pr.watch_wake") {
        return {
          result: {
            events: [
              pollEvent("evt_fail", watchData("#12: checks failed", "failed")),
              pollEvent("evt_finished", watchData("#12: checks finished", "failed")),
            ],
            cursor: "watch",
            hasMore: false,
            truncated: false,
          },
        };
      }
      if (call.method === "events/poll") return { result: emptyPage("quiet") };
      return { error: { code: -32601, message: "method not found" } };
    },
    async (ctx) => {
      arm(ctx.store, ctx.clock, { lastKnownStatus: "running" });
      await cycle(ctx);
      const notices = ctx.hits.map((hit) => (hit.body as { notice: { class: string } }).notice.class);
      assert.deepEqual(notices, ["ci_failed", "ci_failed"]);
      const registry = JSON.parse(await readFile(ctx.config.registryPath, "utf8")) as {
        registrations: Array<{ lastKnownStatus: string }>;
      };
      assert.equal(registry.registrations[0]?.lastKnownStatus, "running");
    },
  );
});

test("a merged watch with outcome completed is watch_noted and does not settle", async () => {
  await withFixture(
    (call) => {
      if (call.method === "events/list") return listedWith([{ name: "pr.watch_wake", delivery: ["poll"] }]);
      if (call.method === "events/poll" && call.params.name === "pr.watch_wake") {
        return {
          result: {
            events: [pollEvent("evt_merged", watchData("#12: merged, stopped watching", "completed"))],
            cursor: "watch",
            hasMore: false,
            truncated: false,
          },
        };
      }
      if (call.method === "events/poll") return { result: emptyPage("quiet") };
      return { error: { code: -32601, message: "method not found" } };
    },
    async (ctx) => {
      arm(ctx.store, ctx.clock, { lastKnownStatus: "running" });
      await cycle(ctx);
      const body = ctx.hits[0]?.body as {
        outcome: string | null;
        watchOutcome: string;
        watchEnded: boolean;
        notice: { class: string };
      };
      assert.equal(body.notice.class, "watch_noted");
      assert.equal(body.outcome, null);
      assert.equal(body.watchOutcome, "completed");
      assert.equal(body.watchEnded, true);
      const registry = JSON.parse(await readFile(ctx.config.registryPath, "utf8")) as {
        registrations: Array<{ lastKnownStatus: string; lastOutcome: string | null }>;
      };
      assert.equal(registry.registrations[0]?.lastKnownStatus, "running");
      assert.equal(registry.registrations[0]?.lastOutcome, null);
      assert.notEqual(registry.registrations[0]?.lastKnownStatus, "settled");
    },
  );
});

test("a read failure summary is watch_noted and not ci_failed", async () => {
  await withFixture(
    (call) => {
      if (call.method === "events/list") return listedWith([{ name: "pr.watch_wake", delivery: ["poll"] }]);
      if (call.method === "events/poll" && call.params.name === "pr.watch_wake") {
        return {
          result: {
            events: [pollEvent("evt_read", watchData("could not read it; checks failed", "failed"))],
            cursor: "watch",
            hasMore: false,
            truncated: false,
          },
        };
      }
      if (call.method === "events/poll") return { result: emptyPage("quiet") };
      return { error: { code: -32601, message: "method not found" } };
    },
    async (ctx) => {
      arm(ctx.store, ctx.clock, { lastKnownStatus: "running" });
      await cycle(ctx);
      const notice = (ctx.hits[0].body as { notice: { class: string } }).notice;
      assert.equal(notice.class, "watch_noted");
      assert.notEqual(notice.class, "ci_failed");
    },
  );
});

test("a registration pull request link on a turn is coding_round_finished", async () => {
  await withFixture(
    (call) => {
      if (call.method === "events/list") return listedTypes();
      if (call.method === "events/poll" && call.params.name === "thread.run_settled") {
        return {
          result: {
            events: [pollEvent("evt_turn", settledData(RUN_ID))],
            cursor: "turn",
            hasMore: false,
            truncated: false,
          },
        };
      }
      if (call.method === "events/poll") return { result: emptyPage("quiet") };
      return { error: { code: -32601, message: "method not found" } };
    },
    async (ctx) => {
      arm(ctx.store, ctx.clock, { link: "https://github.com/acme/app/pull/12" });
      await cycle(ctx);
      const body = ctx.hits[0]?.body as {
        eventType: string;
        outcome: string;
        notice: { class: string; prUrl?: string };
      };
      assert.equal(body.eventType, "thread.run_settled");
      assert.equal(body.outcome, "completed");
      assert.equal(body.notice.class, "coding_round_finished");
      assert.equal(body.notice.prUrl, "https://github.com/acme/app/pull/12");
      const registry = JSON.parse(await readFile(ctx.config.registryPath, "utf8")) as {
        registrations: Array<{ lastKnownStatus: string; lastOutcome: string | null }>;
      };
      assert.equal(registry.registrations[0]?.lastKnownStatus, "turn_ended");
      assert.equal(registry.registrations[0]?.lastOutcome, "completed");
    },
  );
});

test("approval kind is approval_reminder and user_input is user_question", async () => {
  await withFixture(
    (call) => {
      if (call.method === "events/list") return listedTypes();
      if (call.method === "events/poll" && call.params.name === "thread.needs_input") {
        return {
          result: {
            events: [
              pollEvent("evt_approve", inputData("req-approve")),
              pollEvent("evt_ask", { ...inputData("req-ask"), kind: "user_input" }),
            ],
            cursor: "input",
            hasMore: false,
            truncated: false,
          },
        };
      }
      if (call.method === "events/poll") return { result: emptyPage("quiet") };
      return { error: { code: -32601, message: "method not found" } };
    },
    async (ctx) => {
      arm(ctx.store, ctx.clock, { lastKnownStatus: "running", lastOutcome: "completed" });
      await cycle(ctx);
      const bodies = ctx.hits.map((hit) => hit.body as {
        kind: string;
        outcome: string | null;
        notice: { class: string; requestId: string | null };
      });
      assert.equal(bodies[0]?.kind, "approval");
      assert.equal(bodies[0]?.notice.class, "approval_reminder");
      assert.equal(bodies[0]?.notice.requestId, "req-approve");
      assert.equal(bodies[1]?.kind, "user_input");
      assert.equal(bodies[1]?.notice.class, "user_question");
      assert.equal(bodies[1]?.notice.requestId, "req-ask");
      const registry = JSON.parse(await readFile(ctx.config.registryPath, "utf8")) as {
        registrations: Array<{ lastKnownStatus: string; lastOutcome: string | null }>;
      };
      assert.equal(registry.registrations[0]?.lastKnownStatus, "needs_input");
      assert.equal(registry.registrations[0]?.lastOutcome, "completed");
    },
  );
});

test("checks await approval is approval_reminder and sets needs_input", async () => {
  await withFixture(
    (call) => {
      if (call.method === "events/list") return listedWith([{ name: "pr.watch_wake", delivery: ["poll"] }]);
      if (call.method === "events/poll" && call.params.name === "pr.watch_wake") {
        return {
          result: {
            events: [pollEvent("evt_await", watchData("#12: checks await approval", "updated"))],
            cursor: "watch",
            hasMore: false,
            truncated: false,
          },
        };
      }
      if (call.method === "events/poll") return { result: emptyPage("quiet") };
      return { error: { code: -32601, message: "method not found" } };
    },
    async (ctx) => {
      arm(ctx.store, ctx.clock, { lastKnownStatus: "running" });
      await cycle(ctx);
      const body = ctx.hits[0]?.body as {
        requestId: string | null;
        notice: { class: string; requestId: string | null };
      };
      assert.equal(body.notice.class, "approval_reminder");
      assert.equal(body.notice.requestId, null);
      assert.equal(body.requestId, null);
      const registry = JSON.parse(await readFile(ctx.config.registryPath, "utf8")) as {
        registrations: Array<{ lastKnownStatus: string; lastOutcome: string | null }>;
      };
      assert.equal(registry.registrations[0]?.lastKnownStatus, "needs_input");
      assert.equal(registry.registrations[0]?.lastOutcome, null);
    },
  );
});

test("an unregistered thread is not posted", async () => {
  await withFixture(
    (call) => {
      if (call.method === "events/list") return listedWith([{ name: "pr.watch_wake", delivery: ["poll"] }]);
      if (call.method === "events/poll" && call.params.name === "pr.watch_wake") {
        return {
          result: {
            events: [pollEvent("evt_other", watchData("#12: checks passed", "completed", OTHER_THREAD))],
            cursor: "watch",
            hasMore: false,
            truncated: false,
          },
        };
      }
      if (call.method === "events/poll") return { result: emptyPage("quiet") };
      return { error: { code: -32601, message: "method not found" } };
    },
    async (ctx) => {
      arm(ctx.store, ctx.clock);
      await cycle(ctx);
      assert.equal(ctx.hits.length, 0);
    },
  );
});

test("an event data.type other than the poll name is not forwarded", async () => {
  await withFixture(
    (call) => {
      if (call.method === "events/list") return listedTypes();
      if (call.method === "events/poll" && call.params.name === "thread.run_settled") {
        return {
          result: {
            events: [pollEvent("evt_odd", { ...settledData(RUN_ID), type: "widget.odd" })],
            cursor: "odd",
            hasMore: false,
            truncated: false,
          },
        };
      }
      if (call.method === "events/poll") return { result: emptyPage("quiet") };
      return { error: { code: -32601, message: "method not found" } };
    },
    async (ctx) => {
      arm(ctx.store, ctx.clock);
      await cycle(ctx);
      assert.equal(ctx.hits.length, 0);
      assert.equal(
        ctx.lines.some((line) => line.includes(`unknown event type=widget.odd thread=${THREAD_ID} not forwarded`)),
        true,
      );
    },
  );
});

test("an empty summary is forwarded as watch_noted", async () => {
  await withFixture(
    (call) => {
      if (call.method === "events/list") return listedWith([{ name: "pr.watch_wake", delivery: ["poll"] }]);
      if (call.method === "events/poll" && call.params.name === "pr.watch_wake") {
        return {
          result: {
            events: [
              pollEvent("evt_empty", watchData("", "updated")),
              pollEvent("evt_mixed", watchData("#12: checks passed but checks failed", "failed")),
            ],
            cursor: "watch",
            hasMore: false,
            truncated: false,
          },
        };
      }
      if (call.method === "events/poll") return { result: emptyPage("quiet") };
      return { error: { code: -32601, message: "method not found" } };
    },
    async (ctx) => {
      arm(ctx.store, ctx.clock, { lastKnownStatus: "running" });
      await cycle(ctx);
      const notices = ctx.hits.map((hit) => (hit.body as { notice: { class: string } }).notice.class);
      assert.deepEqual(notices, ["watch_noted", "watch_noted"]);
    },
  );
});

test("the earliest matching registration is the only row a watch updates", async () => {
  await withFixture(
    (call) => {
      if (call.method === "events/list") return listedWith([{ name: "pr.watch_wake", delivery: ["poll"] }]);
      if (call.method === "events/poll" && call.params.name === "pr.watch_wake") {
        return {
          result: {
            events: [pollEvent("evt_one", watchData("#12: checks passed", "completed"))],
            cursor: "watch",
            hasMore: false,
            truncated: false,
          },
        };
      }
      if (call.method === "events/poll") return { result: emptyPage("quiet") };
      return { error: { code: -32601, message: "method not found" } };
    },
    async (ctx) => {
      register(ctx.store, {
        runId: RUN_ID,
        registeredAt: "2026-11-01T00:00:00.000Z",
        snapshotted: true,
        lastKnownStatus: "running",
      });
      register(ctx.store, {
        runId: RUN_TWO,
        registeredAt: "2026-11-02T00:00:00.000Z",
        snapshotted: true,
        lastKnownStatus: "running",
      });
      ctx.store.setBootstrapped(iso(ctx.clock));
      ctx.store.saveCursor("thread.run_settled", "cursor-kept", iso(ctx.clock));
      ctx.store.saveCursor("thread.needs_input", "cursor-kept", iso(ctx.clock));
      await cycle(ctx);
      assert.equal(ctx.hits.length, 1);
      assert.equal((ctx.hits[0].body as { environmentId: string }).environmentId, ENV_ID);
      const registry = JSON.parse(await readFile(ctx.config.registryPath, "utf8")) as {
        registrations: Array<{ runId: string | null; lastNoticeClass: string | null; lastKnownStatus: string }>;
      };
      const earliest = registry.registrations.find((row) => row.runId === RUN_ID);
      const later = registry.registrations.find((row) => row.runId === RUN_TWO);
      assert.equal(earliest?.lastNoticeClass, "ci_succeeded");
      assert.equal(earliest?.lastKnownStatus, "running");
      assert.equal(later?.lastNoticeClass, null);
      assert.equal(later?.lastKnownStatus, "running");
    },
  );
});

test("a stored settled status is read back as turn_ended", async () => {
  const dir = await mkdtemp(join(tmpdir(), "t3-wake-legacy-"));
  const databasePath = join(dir, "wake.sqlite");
  try {
    const first = new Store(databasePath);
    first.upsertRegistration(
      emptyRegistration({
        environmentId: ENV_ID,
        threadId: THREAD_ID,
        runId: RUN_ID,
        projectId: PROJECT_ID,
        title: null,
        link: null,
        registeredAt: WHEN,
      }),
    );
    first.close();
    const db = new DatabaseSync(databasePath);
    db.prepare("UPDATE registration SET last_known_status = ?").run("settled");
    db.close();
    const second = new Store(databasePath);
    try {
      assert.equal(second.listRegistrations()[0]?.lastKnownStatus, "turn_ended");
    } finally {
      second.close();
    }
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("cooldown drops the oldest key at the cap and forgets a key after its ttl", () => {
  const cooled = createWakeCooldown(1_000, 2);
  cooled.add("a", 0);
  cooled.add("b", 0);
  cooled.add("c", 0);
  assert.equal(cooled.has("a", 0), false);
  assert.equal(cooled.has("b", 0), true);
  assert.equal(cooled.has("c", 0), true);
  assert.equal(cooled.has("b", 999), true);
  assert.equal(cooled.has("c", 1_000), false);
});

test("mcp and webhook timeouts abort the request", async () => {
  const timed = withRequestTimeout(async (_url, init) => {
    return await new Promise<Response>((_resolve, reject) => {
      init?.signal?.addEventListener("abort", () => {
        reject(init.signal?.reason ?? new DOMException("aborted", "AbortError"));
      });
    });
  }, 40);
  await assert.rejects(
    () => timed("https://example.invalid/mcp"),
    (error: unknown) => error instanceof DOMException && error.name === "TimeoutError",
  );

  const controller = new AbortController();
  const guarded = withRequestTimeout(async (_url, init) => {
    return await new Promise<Response>((_resolve, reject) => {
      init?.signal?.addEventListener("abort", () => {
        reject(init.signal?.reason ?? new DOMException("aborted", "AbortError"));
      });
    });
  }, 30_000);
  const pending = guarded("https://example.invalid/mcp", { signal: controller.signal });
  controller.abort(new DOMException("stopped", "AbortError"));
  await assert.rejects(
    pending,
    (error: unknown) => error instanceof DOMException && error.name === "AbortError",
  );

  let posts = 0;
  const result = await postWake({
    url: "https://example.invalid/hooks/routine",
    secret: SECRET,
    body: {
      schemaVersion: 1,
      source: "events",
      eventType: "thread.needs_input",
      eventId: "evt_timeout",
      occurredAt: WHEN,
      environmentId: ENV_ID,
      projectId: null,
      threadId: THREAD_ID,
      runId: null,
      requestId: "req-timeout",
      outcome: null,
      kind: "user_input",
      untrusted: true,
      notice: { class: "user_question", requestId: "req-timeout" },
    },
    fetchImpl: async (_url, init) => {
      posts += 1;
      if (posts === 1) throw new DOMException("The operation was aborted due to timeout", "TimeoutError");
      assert.ok(init?.signal);
      return new Response("{}", { status: 200 });
    },
    clock: clockAt(Date.parse(WHEN)),
    log: createLogger([SECRET], () => undefined),
    retryDelayMs: 0,
    timeoutMs: 15_000,
  });
  assert.equal(result.outcome, "accepted");
  assert.equal(posts, 2);
});

function threadReads(ctx: Fixture): string[] {
  return ctx.calls
    .filter((call) => call.method === "tools/call")
    .map((call) => {
      const args = call.params.arguments;
      if (args !== null && typeof args === "object" && "threadId" in args && typeof args.threadId === "string") {
        return args.threadId;
      }
      return "";
    });
}

test("compensate skips threads outside WHITELIST_THREAD_IDS", async () => {
  await withFixture(
    (call) => {
      if (call.method === "events/list") return listedTypes();
      if (call.method === "tools/list") return { result: { tools: [{ name: "t3_thread_read" }] } };
      if (call.method === "tools/call") {
        return { result: { structuredContent: threadPayload("completed") } };
      }
      if (call.method === "events/poll") return { result: emptyPage("now") };
      return { error: { code: -32601, message: "method not found" } };
    },
    async (ctx) => {
      register(ctx.store, { runId: null });
      register(ctx.store, { threadId: OTHER_THREAD, runId: null });
      await cycle(ctx);
      assert.deepEqual(threadReads(ctx), [THREAD_ID]);
      const bodies = ctx.hits.map((hit) => (hit.body as { threadId: string }).threadId);
      assert.deepEqual(bodies, [THREAD_ID]);
      const other = ctx.store.listRegistrations().find((row) => row.threadId === OTHER_THREAD);
      assert.equal(other?.snapshotted, false);
      assert.equal(other?.lastKnownStatus, "unknown");
    },
    { config: { whitelist: { environmentIds: [], threadIds: [THREAD_ID], runIds: [] } } },
  );
});

test("compensate skips a registration whose run is outside WHITELIST_RUN_IDS", async () => {
  await withFixture(
    (call) => {
      if (call.method === "events/list") return listedTypes();
      if (call.method === "tools/list") return { result: { tools: [{ name: "t3_thread_read" }] } };
      if (call.method === "tools/call") {
        return { result: { structuredContent: threadPayload("completed", RUN_ID) } };
      }
      if (call.method === "events/poll") return { result: emptyPage("now") };
      return { error: { code: -32601, message: "method not found" } };
    },
    async (ctx) => {
      register(ctx.store, { runId: RUN_ID });
      await cycle(ctx);
      assert.deepEqual(threadReads(ctx), []);
      assert.equal(ctx.hits.length, 0);
      assert.equal(ctx.store.listRegistrations()[0]?.snapshotted, false);
      assert.equal(ctx.store.listRegistrations()[0]?.lastKnownStatus, "unknown");
    },
    { config: { whitelist: { environmentIds: [], threadIds: [], runIds: [RUN_TWO] } } },
  );
});

test("compensate drops a snapshot wake whose run is outside WHITELIST_RUN_IDS", async () => {
  await withFixture(
    (call) => {
      if (call.method === "events/list") return listedTypes();
      if (call.method === "tools/list") return { result: { tools: [{ name: "t3_thread_read" }] } };
      if (call.method === "tools/call") {
        return { result: { structuredContent: threadPayload("completed", RUN_TWO) } };
      }
      if (call.method === "events/poll") return { result: emptyPage("now") };
      return { error: { code: -32601, message: "method not found" } };
    },
    async (ctx) => {
      register(ctx.store, { runId: null });
      await cycle(ctx);
      const reads = threadReads(ctx);
      assert.ok(reads.length >= 1);
      assert.equal(reads.every((threadId) => threadId === THREAD_ID), true);
      assert.equal(ctx.hits.length, 0);
      const row = ctx.store.listRegistrations()[0];
      assert.equal(row?.snapshotted, false);
      assert.equal(row?.lastKnownStatus, "unknown");
    },
    { config: { whitelist: { environmentIds: [], threadIds: [], runIds: [RUN_ID] } } },
  );
});

test("compensate posts a snapshot wake whose run is inside WHITELIST_RUN_IDS", async () => {
  await withFixture(
    (call) => {
      if (call.method === "events/list") return listedTypes();
      if (call.method === "tools/list") return { result: { tools: [{ name: "t3_thread_read" }] } };
      if (call.method === "tools/call") {
        return { result: { structuredContent: threadPayload("completed", RUN_ID) } };
      }
      if (call.method === "events/poll") return { result: emptyPage("now") };
      return { error: { code: -32601, message: "method not found" } };
    },
    async (ctx) => {
      register(ctx.store, { runId: null });
      await cycle(ctx);
      assert.equal(ctx.hits.length, 1);
      const body = ctx.hits[0]?.body as { source: string; runId: string };
      assert.equal(body.source, "snapshot");
      assert.equal(body.runId, RUN_ID);
      assert.equal(ctx.store.listRegistrations()[0]?.snapshotted, true);
    },
    { config: { whitelist: { environmentIds: [], threadIds: [], runIds: [RUN_ID] } } },
  );
});

test("transient poll failures reconnect and then deliver", async () => {
  let settledPolls = 0;
  await withFixture(
    (call) => {
      if (call.method === "events/list") return listedTypes();
      if (call.method === "events/poll" && call.params.name === "thread.run_settled") {
        settledPolls += 1;
        if (settledPolls <= 5) {
          return { status: 503, error: { code: -32000, message: "unavailable" } };
        }
        return {
          result: {
            events: [pollEvent("evt_ok", settledData(RUN_ID))],
            cursor: "ok",
            hasMore: false,
            truncated: false,
          },
        };
      }
      if (call.method === "events/poll") return { result: emptyPage("ok") };
      return { error: { code: -32601, message: "method not found" } };
    },
    async (ctx) => {
      let reconnects = 0;
      arm(ctx.store, ctx.clock);
      await cycle(ctx, 1, {
        reconnect: async () => {
          reconnects += 1;
          if (reconnects === 1) throw new TransientError("mcp network failure");
          return ctx.session;
        },
      });
      assert.equal(reconnects, 2);
      assert.equal(ctx.hits.length, 1);
      assert.equal((ctx.hits[0].body as { eventId: string }).eventId, "evt_ok");
      assert.equal(ctx.lines.some((line) => line.includes("reconnect transient")), true);
    },
  );
});

test("401 during polling does not reconnect", async () => {
  await withFixture(
    (call) => {
      if (call.method === "events/list") return listedTypes();
      if (call.method === "events/poll") return { status: 401, error: { code: -32001, message: "denied" } };
      return { error: { code: -32601, message: "method not found" } };
    },
    async (ctx) => {
      let reconnects = 0;
      arm(ctx.store, ctx.clock);
      await assert.rejects(
        () =>
          cycle(ctx, 1, {
            reconnect: async () => {
              reconnects += 1;
              return ctx.session;
            },
          }),
        (error: unknown) => error instanceof ReauthRequiredError && error.status === 401,
      );
      assert.equal(reconnects, 0);
      assert.equal(polls(ctx).length, 1);
      assert.equal(ctx.hits.length, 0);
    },
  );
});

test("an aborted signal stops the loop", async () => {
  await withFixture(
    (call) => {
      if (call.method === "events/list") return listedTypes();
      if (call.method === "events/poll") return { result: emptyPage("quiet") };
      return { error: { code: -32601, message: "method not found" } };
    },
    async (ctx) => {
      arm(ctx.store, ctx.clock);
      const controller = new AbortController();
      controller.abort();
      await cycle(ctx, 5, { signal: controller.signal });
      assert.equal(polls(ctx).length, 0);

      const later = new AbortController();
      let now = Date.parse(WHEN);
      await runCycles({
        config: ctx.config,
        session: ctx.session,
        store: ctx.store,
        clock: {
          now: () => now,
          sleep: async () => {
            now += 1;
            later.abort();
          },
        },
        log: createLogger([SECRET], (line) => ctx.lines.push(line)),
        fetchImpl: globalThis.fetch,
        maxCycles: 20,
        signal: later.signal,
      });
      assert.equal(polls(ctx).length, 2);
    },
  );
});

import assert from "node:assert/strict";
import { readdir, readFile } from "node:fs/promises";
import { DatabaseSync, type SQLInputValue } from "node:sqlite";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { join } from "node:path";

import {
  formatHumanWake,
  isChannelConfigured,
  isReceiverKind,
  normalizeNtfyUrl,
  normalizeT3McpUrl,
  normalizeWebhookSecret,
  postChannelWake,
  type ChannelConfig,
  type ReceiverKind,
} from "../src/cf/channels.ts";
import type { CfConfig } from "../src/cf/config.ts";
import type { CfSqlCursor, CfSqlStorage, SqlValue } from "../src/cf/cf-types.ts";
import { renderSetupHtml } from "../src/cf/setup-ui.ts";
import { WakeBridgeRuntime, type BridgeSession } from "../src/cf/worker-core.ts";
import type { Clock } from "../src/clock.ts";
import type { PollPage, Wake } from "../src/domain.ts";
import { parsePrUrl } from "../src/notice.ts";
import { threadListArguments } from "../src/protocol.ts";
import { generateWebhookSecret, signStandardWebhook } from "../src/standard-webhooks.ts";
import type { FetchLike } from "../src/webhook.ts";

const ENV = "11111111-1111-4111-8111-111111111111";
const WHEN = "2026-11-01T00:00:00.000Z";
const NOW = Date.parse(WHEN);
const ADMIN = "admin-secret-do-not-leak";
const PUBLIC = "https://my-worker.example";
const T3 = "https://mcp.example/t3";
const HOOK = "https://receiver.example/hooks/wake";
const HOOK_SECRET = "sqlite-webhook-secret-do-not-leak";
const LEAK = "LEAKSECRET-do-not-echo";

class NodeSqlStorage implements CfSqlStorage {
  private readonly db: DatabaseSync;

  constructor(db: DatabaseSync) {
    this.db = db;
  }

  exec(query: string, ...bindings: SqlValue[]): CfSqlCursor {
    const sql = query.trim();
    const stmt = this.db.prepare(sql);
    const args = bindings.map((value): SQLInputValue => {
      if (value === null || typeof value === "string" || typeof value === "number" || typeof value === "bigint") {
        return value;
      }
      if (value instanceof Uint8Array) return value;
      return new Uint8Array(value);
    });
    if (/^(select|pragma|with)\b/i.test(sql) || /\breturning\b/i.test(sql)) {
      const rows = stmt.all(...args) as Array<Record<string, unknown>>;
      return { toArray: () => rows, changes: 0, rowsWritten: rows.length, lastInsertRowid: 0 };
    }
    const result = stmt.run(...args);
    const changes = Number(result.changes ?? 0);
    return { toArray: () => [], changes, rowsWritten: changes, lastInsertRowid: Number(result.lastInsertRowid ?? 0) };
  }
}

function fixedClock(sleeps: number[] = []): Clock {
  return {
    now: () => NOW,
    sleep: async (ms) => {
      sleeps.push(ms);
    },
  };
}

function baseConfig(overrides: Partial<CfConfig> = {}): CfConfig {
  return {
    t3McpUrl: T3,
    publicBaseUrl: PUBLIC,
    adminSecret: ADMIN,
    environmentId: ENV,
    webhookUrl: "",
    webhookSecret: "",
    webhookTargets: {},
    webhookTargetByProject: {},
    webhookTargetByEnvironment: {},
    whitelist: { environmentIds: [], threadIds: [], runIds: [] },
    workflowRunIds: [],
    includeSubagentChildren: false,
    pollIntervalMs: 5000,
    pollMaxEvents: 50,
    maxSendsPerHour: 60,
    webhookTimeoutMs: 15_000,
    enrollment: { projectIds: [], titlePrefixes: [], environmentIds: [] },
    autoUnregister: false,
    ingressMode: "auto",
    subscriptionTtlMs: 3_600_000,
    outboxMaxAttempts: 5,
    reauthAlertEnabled: false,
    retentionDays: 30,
    enableMcpProxy: false,
    mcpProxySecret: "",
    mcpProxyDenyTools: [],
    ...overrides,
  };
}

type Hit = { url: string; method: string; headers: Record<string, string>; body: string };

function headerRecord(headers: HeadersInit | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  new Headers(headers).forEach((value, key) => {
    out[key.toLowerCase()] = value;
  });
  return out;
}

const emptyPage: PollPage = { events: [], cursor: null, hasMore: false, truncated: false, nextPollMs: null };

function quietSession(): BridgeSession {
  return {
    listEvents: () => Promise.resolve([]),
    subscribe: () => Promise.resolve({ id: "sub", cursor: null, truncated: false }),
    poll: () => Promise.resolve(emptyPage),
    readThread: () => Promise.resolve({ available: false as const }),
    listThreads: () => Promise.resolve({ available: false as const }),
    close: () => Promise.resolve(),
  };
}

function harness(options: {
  hits?: Hit[];
  lines?: string[];
  respond?: (hit: Hit, attempt: number) => Response | Promise<Response>;
  config?: Partial<CfConfig>;
} = {}): { runtime: WakeBridgeRuntime; hits: Hit[]; lines: string[] } {
  const hits = options.hits ?? [];
  const lines = options.lines ?? [];
  const runtime = new WakeBridgeRuntime({
    sql: new NodeSqlStorage(new DatabaseSync(":memory:")),
    config: baseConfig(options.config),
    fetchImpl: async (url, init) => {
      const hit: Hit = {
        url: String(url),
        method: init?.method ?? "GET",
        headers: headerRecord(init?.headers),
        body: typeof init?.body === "string" ? init.body : "",
      };
      hits.push(hit);
      if (options.respond) return options.respond(hit, hits.length);
      return new Response("{}", { status: 200, headers: { "content-type": "application/json" } });
    },
    clock: fixedClock(),
    sessionFactory: async () => quietSession(),
    log: { log: (line) => lines.push(line) },
  });
  return { runtime, hits, lines };
}

function postJson(url: string, body: unknown, headers: Record<string, string> = {}): Request {
  return new Request(url, {
    method: "POST",
    headers: { "content-type": "application/json", origin: PUBLIC, ...headers },
    body: JSON.stringify(body),
  });
}

async function login(runtime: WakeBridgeRuntime): Promise<string> {
  const response = await runtime.fetch(postJson(`${PUBLIC}/setup/api/login`, { secret: ADMIN }));
  assert.equal(response.status, 200);
  const pair = (response.headers.get("set-cookie") ?? "").split(";")[0] ?? "";
  assert.equal(pair.startsWith("t3_wake_session="), true);
  return pair;
}

function auth(pair: string): Record<string, string> {
  return { cookie: pair };
}

const sampleBody = {
  schemaVersion: 1 as const,
  source: "events" as const,
  eventType: "thread.run_settled" as const,
  eventId: "evt-1",
  occurredAt: WHEN,
  environmentId: ENV,
  projectId: null,
  threadId: "thread-1",
  runId: "run-1",
  requestId: null as null,
  outcome: "completed" as const,
  kind: null as null,
  untrusted: true as const,
  notice: {
    class: "coding_round_finished" as const,
    prUrl: parsePrUrl("https://github.com/acme/app/pull/5") ?? (() => {
      throw new Error("expected a canonical pull request URL");
    })(),
  },
  title: "发布 🚀 Ship",
  link: "https://github.com/acme/app/pull/5",
  chatId: "routing-chat-not-for-humans",
};

test("normalizeT3McpUrl adds /mcp, keeps a path, and rejects http and userinfo", () => {
  assert.equal(normalizeT3McpUrl("https://host.example"), "https://host.example/mcp");
  assert.equal(normalizeT3McpUrl("  https://host.example/  "), "https://host.example/mcp");
  assert.equal(normalizeT3McpUrl("https://host.example/t3"), "https://host.example/t3");
  assert.equal(normalizeT3McpUrl("https://host.example/mcp"), "https://host.example/mcp");
  assert.equal(normalizeT3McpUrl("http://host.example/mcp"), undefined);
  assert.equal(normalizeT3McpUrl("https://user:pass@host.example/t3"), undefined);
  assert.equal(normalizeT3McpUrl("not a url"), undefined);
});

test("normalizeWebhookSecret strips a leading Bearer prefix and surrounding whitespace", () => {
  assert.equal(normalizeWebhookSecret("Bearer token"), "token");
  assert.equal(normalizeWebhookSecret("bearer token"), "token");
  assert.equal(normalizeWebhookSecret("  Bearer   token\r\n"), "token");
  assert.equal(normalizeWebhookSecret("  secret  \n"), "secret");
  assert.equal(normalizeWebhookSecret("Token Bearer secret"), "Token Bearer secret");
});

test("normalizeNtfyUrl expands a bare topic and rejects http", () => {
  assert.equal(normalizeNtfyUrl("desk-alerts"), "https://ntfy.sh/desk-alerts");
  assert.equal(normalizeNtfyUrl("  My_Topic-1  "), "https://ntfy.sh/My_Topic-1");
  assert.equal(normalizeNtfyUrl("https://ntfy.example/team"), "https://ntfy.example/team");
  assert.equal(normalizeNtfyUrl("http://ntfy.sh/alerts"), undefined);
  assert.equal(normalizeNtfyUrl("https://user:pass@ntfy.example/team"), undefined);
  assert.equal(isReceiverKind("ntfy"), true);
  assert.equal(isReceiverKind("email"), false);
  assert.equal(isChannelConfigured({ kind: "discord", url: "https://discord.example/hook", secret: "" }), true);
  assert.equal(isChannelConfigured({ kind: "bearer", url: "https://hook.example", secret: "" }), false);
  assert.equal(isChannelConfigured({ kind: "telegram", url: "", secret: "token", chatId: "42" }), true);
  assert.equal(isChannelConfigured({ kind: "telegram", url: "https://ignored.example", secret: "token" }), false);
});

test("formatHumanWake is concise, keeps https links, and omits routing secrets", () => {
  const settled = formatHumanWake(sampleBody);
  assert.match(settled.text, /发布 🚀 Ship/);
  assert.match(settled.text, /Notice: coding_round_finished/);
  assert.match(settled.text, /Outcome: completed/);
  assert.equal(settled.link, "https://github.com/acme/app/pull/5");
  assert.equal(settled.text.includes("routing-chat-not-for-humans"), false);
  assert.equal(settled.tag, "white_check_mark");

  const ping = formatHumanWake({
    schemaVersion: 1,
    source: "daemon",
    eventType: "daemon.ping",
    occurredAt: WHEN,
    environmentId: ENV,
    untrusted: true,
  });
  assert.equal(ping.link, undefined);
  assert.match(ping.text, /connected/);

  const httpLink = formatHumanWake({ ...sampleBody, link: "http://files.example/secret" });
  assert.equal(httpLink.link, undefined);
  assert.equal(httpLink.text.includes("http://"), false);
});

test("postChannelWake speaks each channel and retries without logging secrets", async () => {
  const formatted = formatHumanWake(sampleBody);
  const sleeps: number[] = [];
  const clock = fixedClock(sleeps);
  const cases: Array<{ kind: ReceiverKind; channel: ChannelConfig; url: string }> = [
    {
      kind: "ntfy",
      channel: { kind: "ntfy", url: "https://ntfy.sh/desk", secret: "ntfy-token-secret" },
      url: "https://ntfy.sh/desk",
    },
    {
      kind: "discord",
      channel: { kind: "discord", url: "https://discord.com/api/webhooks/1/discord-secret", secret: "" },
      url: "https://discord.com/api/webhooks/1/discord-secret",
    },
    {
      kind: "slack",
      channel: { kind: "slack", url: "https://hooks.slack.com/services/slack-secret", secret: "" },
      url: "https://hooks.slack.com/services/slack-secret",
    },
    {
      kind: "feishu",
      channel: { kind: "feishu", url: "https://open.feishu.cn/open-apis/bot/v2/hook/feishu-secret", secret: "" },
      url: "https://open.feishu.cn/open-apis/bot/v2/hook/feishu-secret",
    },
    {
      kind: "telegram",
      channel: { kind: "telegram", url: "", secret: "12345:telegram-secret", chatId: "4242" },
      url: "https://api.telegram.org/bot12345%3Atelegram-secret/sendMessage",
    },
    {
      kind: "bearer",
      channel: { kind: "bearer", url: HOOK, secret: HOOK_SECRET },
      url: HOOK,
    },
  ];

  for (const item of cases) {
    const lines: string[] = [];
    const hits: Hit[] = [];
    let attempt = 0;
    const fetchImpl: FetchLike = async (url, init) => {
      attempt += 1;
      hits.push({
        url: String(url),
        method: init?.method ?? "GET",
        headers: headerRecord(init?.headers),
        body: typeof init?.body === "string" ? init.body : "",
      });
      if (attempt === 1) return new Response("no", { status: 500 });
      return new Response(null, { status: 204 });
    };
    const result = await postChannelWake({
      channel: item.channel,
      body: sampleBody,
      dedupKey: `settled:${item.kind}`,
      fetchImpl,
      clock,
      log: { log: (line) => lines.push(line) },
      timeoutMs: 1500,
    });
    assert.equal(result.outcome, "accepted", item.kind);
    assert.equal(hits.length, 2, item.kind);
    assert.equal(hits[0]?.method, "POST", item.kind);
    assert.equal(hits[0]?.url, item.url, item.kind);
    assert.equal(hits[1]?.url, item.url, item.kind);
    const logged = lines.join("\n");
    assert.equal(logged.includes("webhook status=500"), true, item.kind);
    assert.equal(logged.includes("webhook accepted status=204"), true, item.kind);
    for (const secret of [item.channel.secret, item.channel.url, "telegram-secret", "discord-secret", HOOK_SECRET]) {
      if (secret.length > 0) assert.equal(logged.includes(secret), false, `${item.kind} leaked ${secret}`);
    }
    if (item.kind === "bearer") {
      assert.equal(hits[0]?.headers.authorization, `Bearer ${HOOK_SECRET}`);
      assert.equal(hits[0]?.headers["idempotency-key"], `settled:${item.kind}`);
      assert.equal(hits[0]?.headers["content-type"], "application/json");
      assert.equal(hits[0]?.body, JSON.stringify(sampleBody));
    } else if (item.kind === "ntfy") {
      assert.equal(hits[0]?.headers["content-type"], "text/plain; charset=utf-8");
      assert.equal(hits[0]?.headers.authorization, "Bearer ntfy-token-secret");
      assert.equal(hits[0]?.body, formatted.text);
      assert.equal(hits[0]?.headers.tags, formatted.tag);
      assert.equal(hits[0]?.headers.click, formatted.link);
      assert.match(hits[0]?.headers.title ?? "", /^[\x20-\x7E]+$/);
      assert.equal(hits[0]?.headers.title?.includes("发布"), false);
      assert.equal(hits[0]?.body.includes("routing-chat-not-for-humans"), false);
    } else if (item.kind === "discord") {
      assert.equal(hits[0]?.headers.authorization, undefined);
      assert.equal(hits[0]?.headers["content-type"], "application/json");
      assert.deepEqual(JSON.parse(hits[0]?.body ?? "{}"), { content: formatted.text.slice(0, 1900) });
    } else if (item.kind === "slack") {
      assert.equal(hits[0]?.headers["content-type"], "application/json");
      assert.deepEqual(JSON.parse(hits[0]?.body ?? "{}"), { text: formatted.text.slice(0, 3500) });
    } else if (item.kind === "feishu") {
      assert.deepEqual(JSON.parse(hits[0]?.body ?? "{}"), {
        msg_type: "text",
        content: { text: formatted.text.slice(0, 3500) },
      });
    } else if (item.kind === "telegram") {
      assert.equal(hits[0]?.headers.authorization, undefined);
      assert.deepEqual(JSON.parse(hits[0]?.body ?? "{}"), {
        chat_id: "4242",
        text: formatted.text.slice(0, 3900),
        disable_web_page_preview: false,
      });
      assert.equal(logged.includes("12345:telegram-secret"), false);
      assert.equal(logged.includes("12345%3Atelegram-secret"), false);
    }
  }
  assert.equal(sleeps.every((ms) => ms === 200), true);

  const lines: string[] = [];
  let calls = 0;
  const retried = await postChannelWake({
    channel: { kind: "discord", url: "https://discord.com/api/webhooks/9/discord-secret", secret: "" },
    body: sampleBody,
    dedupKey: "retry-after",
    fetchImpl: async () => {
      calls += 1;
      if (calls === 1) return new Response("later", { status: 429, headers: { "retry-after": "12" } });
      return new Response(null, { status: 200 });
    },
    clock,
    log: { log: (line) => lines.push(line) },
    timeoutMs: 1000,
  });
  assert.equal(retried.outcome, "accepted");
  assert.equal(calls, 2);
  assert.equal(sleeps.at(-1), 12_000);
  assert.equal(lines.join("\n").includes("discord-secret"), false);

  calls = 0;
  const permanent = await postChannelWake({
    channel: { kind: "slack", url: "https://hooks.slack.com/services/slack-secret", secret: "" },
    body: sampleBody,
    dedupKey: "permanent",
    fetchImpl: async () => {
      calls += 1;
      return new Response("no", { status: 400 });
    },
    clock,
    log: { log: () => undefined },
    timeoutMs: 1000,
  });
  assert.equal(calls, 1);
  assert.deepEqual(permanent, { outcome: "failed", retryable: false, error: "http 400" });

  const ntfyLines: string[] = [];
  let ntfyCalls = 0;
  const open = await postChannelWake({
    channel: { kind: "ntfy", url: "https://ntfy.sh/open-topic", secret: "" },
    body: {
      schemaVersion: 1,
      source: "daemon",
      eventType: "daemon.ping",
      occurredAt: WHEN,
      environmentId: ENV,
      untrusted: true,
    },
    dedupKey: "ping-open",
    fetchImpl: async () => {
      ntfyCalls += 1;
      if (ntfyCalls === 1) throw new Error("connect failed https://ntfy.sh/open-topic ntfy-should-not-log");
      return new Response("ok", { status: 200 });
    },
    clock,
    log: { log: (line) => ntfyLines.push(line) },
    timeoutMs: 1000,
  });
  assert.equal(open.outcome, "accepted");
  assert.equal(ntfyCalls, 2);
  const ntfyLog = ntfyLines.join("\n");
  assert.equal(ntfyLog.includes("https://ntfy.sh/open-topic"), false);
  assert.equal(ntfyLog.includes("ntfy-should-not-log"), false);
  assert.match(ntfyLog, /webhook network error attempt=1/);
});

test("setup webhook saves each channel, including one-URL presets without a secret", async () => {
  const { runtime, hits, lines } = harness();
  const pair = await login(runtime);
  const headers = auth(pair);

  const t3 = await runtime.fetch(postJson(`${PUBLIC}/setup/api/t3`, { t3McpUrl: "https://host.example" }, headers));
  assert.equal(t3.status, 200);
  assert.deepEqual(await t3.json(), {
    ok: true,
    oauthStartUrl: "/oauth/start",
    t3McpUrl: "https://host.example/mcp",
  });
  assert.equal(runtime.store.getMeta("setup:t3_mcp_url"), "https://host.example/mcp");
  const kept = await runtime.fetch(postJson(`${PUBLIC}/setup/api/t3`, { t3McpUrl: "https://host.example/t3" }, headers));
  assert.deepEqual(await kept.json(), { ok: true, oauthStartUrl: "/oauth/start" });
  assert.equal(runtime.store.getMeta("setup:t3_mcp_url"), "https://host.example/t3");
  const rejected = await runtime.fetch(
    postJson(`${PUBLIC}/setup/api/t3`, { t3McpUrl: "https://user:pass@host.example/t3" }, headers),
  );
  assert.equal(rejected.status, 400);

  const presets: Array<{ kind: ReceiverKind; body: Record<string, unknown>; url: string; auth?: string }> = [
    {
      kind: "discord",
      body: { kind: "discord", webhookUrl: "https://discord.com/api/webhooks/1/abc", test: true },
      url: "https://discord.com/api/webhooks/1/abc",
    },
    {
      kind: "feishu",
      body: { kind: "feishu", webhookUrl: "https://open.feishu.cn/open-apis/bot/v2/hook/abc", test: true },
      url: "https://open.feishu.cn/open-apis/bot/v2/hook/abc",
    },
    {
      kind: "ntfy",
      body: { kind: "ntfy", webhookUrl: "desk-alerts", test: true },
      url: "https://ntfy.sh/desk-alerts",
    },
    {
      kind: "slack",
      body: { kind: "slack", webhookUrl: "https://hooks.slack.com/services/T/B/secret", test: true },
      url: "https://hooks.slack.com/services/T/B/secret",
    },
  ];
  for (const preset of presets) {
    const before = hits.length;
    const saved = await runtime.fetch(postJson(`${PUBLIC}/setup/api/webhook`, preset.body, headers));
    assert.equal(saved.status, 200, preset.kind);
    assert.deepEqual(await saved.json(), { ok: true, ping: { outcome: "accepted" } });
    assert.equal(hits[before]?.url, preset.url, preset.kind);
    assert.equal(hits[before]?.method, "POST", preset.kind);
    assert.equal(hits[before]?.headers.authorization, undefined, preset.kind);
    const stateResponse = await runtime.fetch(new Request(`${PUBLIC}/setup/api/state`, { headers }));
    const stateText = await stateResponse.text();
    const state = JSON.parse(stateText) as { webhookConfigured?: boolean; webhookKind?: string; webhookSecretSet?: boolean };
    assert.equal(state.webhookConfigured, true, preset.kind);
    assert.equal(state.webhookKind, preset.kind);
    assert.equal(state.webhookSecretSet, false, preset.kind);
    assert.equal(stateText.includes("desk-alerts") && preset.kind === "ntfy" ? stateText.includes("https://ntfy.sh/desk-alerts") : true, true);
    assert.equal("webhookUrl" in (JSON.parse(stateText) as object), false);
    assert.equal("webhookSecret" in (JSON.parse(stateText) as object), false);
  }
  assert.equal(runtime.store.getMeta("setup:webhook_url"), "https://hooks.slack.com/services/T/B/secret");

  const telegramSecret = "12345:telegram-bot-secret";
  const telegram = await runtime.fetch(
    postJson(
      `${PUBLIC}/setup/api/webhook`,
      { kind: "telegram", webhookSecret: `Bearer ${telegramSecret}\n`, chatId: " 4242 ", test: true },
      headers,
    ),
  );
  assert.equal(telegram.status, 200);
  assert.deepEqual(await telegram.json(), { ok: true, ping: { outcome: "accepted" } });
  const telegramHit = hits.at(-1);
  assert.equal(telegramHit?.url, `https://api.telegram.org/bot${encodeURIComponent(telegramSecret)}/sendMessage`);
  assert.equal(telegramHit?.headers["content-type"], "application/json");
  const telegramBody = JSON.parse(telegramHit?.body ?? "{}") as { chat_id?: string; disable_web_page_preview?: boolean };
  assert.equal(telegramBody.chat_id, "4242");
  assert.equal(telegramBody.disable_web_page_preview, false);
  assert.equal(runtime.store.getMeta("setup:webhook_secret"), telegramSecret);
  assert.equal(runtime.store.getMeta("setup:webhook_chat_id"), "4242");
  const telegramStateText = await (
    await runtime.fetch(new Request(`${PUBLIC}/setup/api/state`, { headers }))
  ).text();
  const telegramState = JSON.parse(telegramStateText) as {
    webhookConfigured?: boolean;
    webhookKind?: string;
    webhookChatIdSet?: boolean;
    webhookChatId?: string;
  };
  assert.equal(telegramState.webhookConfigured, true);
  assert.equal(telegramState.webhookKind, "telegram");
  assert.equal(telegramState.webhookChatIdSet, true);
  assert.equal(telegramState.webhookChatId, undefined);
  assert.equal(telegramStateText.includes(telegramSecret), false);
  assert.equal(telegramStateText.includes("4242"), false);
  assert.equal(lines.join("\n").includes(telegramSecret), false);

  const missingChat = await runtime.fetch(
    postJson(`${PUBLIC}/setup/api/webhook`, { kind: "telegram", webhookSecret: "token-only", chatId: "  " }, headers),
  );
  assert.equal(missingChat.status, 400);
  const badNtfy = await runtime.fetch(
    postJson(`${PUBLIC}/setup/api/webhook`, { kind: "ntfy", webhookUrl: "http://ntfy.sh/alerts" }, headers),
  );
  assert.equal(badNtfy.status, 400);

  const bearer = await runtime.fetch(
    postJson(
      `${PUBLIC}/setup/api/webhook`,
      { kind: "bearer", webhookUrl: HOOK, webhookSecret: `Bearer ${HOOK_SECRET}\r\n`, test: true },
      headers,
    ),
  );
  assert.equal(bearer.status, 200);
  assert.deepEqual(await bearer.json(), { ok: true, ping: { outcome: "accepted" } });
  assert.equal(runtime.store.getMeta("setup:webhook_secret"), HOOK_SECRET);
  assert.equal(hits.at(-1)?.headers.authorization, `Bearer ${HOOK_SECRET}`);
  assert.equal(hits.at(-1)?.headers["idempotency-key"], `ping:${NOW}`);
  assert.equal(lines.join("\n").includes(HOOK_SECRET), false);
  assert.equal(lines.join("\n").includes(HOOK), false);
});

test("setup state returns the latest 10 safe events after a real wake", async () => {
  const { runtime } = harness({ config: { webhookUrl: HOOK, webhookSecret: HOOK_SECRET } });
  const pair = await login(runtime);
  for (let index = 1; index <= 11; index += 1) {
    const leaky = index === 11;
    const wake: Wake = {
      dedupKey: `settled:filler-${index}:run-${index}`,
      body: {
        schemaVersion: 1,
        source: "events",
        eventType: "thread.run_settled",
        eventId: `evt-filler-${index}`,
        occurredAt: WHEN,
        environmentId: ENV,
        projectId: null,
        threadId: `filler-${index}`,
        runId: `run-${index}`,
        requestId: null,
        outcome: "completed",
        kind: null,
        untrusted: true,
        notice: { class: "coding_round_incomplete" },
        title: leaky ? "Leaky thread" : `Filler ${index}`,
        link: leaky ? `http://files.example/${LEAK}` : `https://github.com/acme/app/pull/${index}`,
        ...(leaky ? { chatId: LEAK } : {}),
      },
    };
    assert.equal(runtime.store.acceptWake(wake, WHEN), true);
  }
  const registered = await runtime.fetch(
    postJson(
      `${PUBLIC}/admin/register`,
      {
        threadId: "thread-live",
        environmentId: ENV,
        title: "Ship the proxy",
        link: "https://github.com/acme/app/pull/5",
      },
      { authorization: `Bearer ${ADMIN}` },
    ),
  );
  assert.equal(registered.status, 200);
  const signing = generateWebhookSecret();
  runtime.store.setSigningSecret(signing);
  const event = {
    eventId: "evt-live",
    name: "thread.run_settled",
    timestamp: WHEN,
    data: {
      threadId: "thread-live",
      runId: "run-live",
      outcome: "completed",
      occurredAt: WHEN,
    },
  };
  const raw = JSON.stringify(event);
  const timestampSec = Math.floor(NOW / 1000);
  const signature = await signStandardWebhook({ secret: signing, webhookId: "msg-live", timestampSec, rawBody: raw });
  const delivered = await runtime.fetch(
    new Request(`${PUBLIC}/webhook`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "webhook-id": "msg-live",
        "webhook-timestamp": String(timestampSec),
        "webhook-signature": signature,
      },
      body: raw,
    }),
  );
  assert.equal(delivered.status, 200);
  const pending: Wake = {
    dedupKey: "settled:pending:run",
    body: {
      schemaVersion: 1,
      source: "events",
      eventType: "thread.needs_input",
      eventId: "evt-pending",
      occurredAt: WHEN,
      environmentId: ENV,
      projectId: null,
      threadId: "thread-pending",
      runId: null,
      requestId: "req-pending",
      outcome: null,
      kind: "user_input",
      untrusted: true,
      notice: { class: "user_question", requestId: "req-pending" },
      title: "Need a decision",
      link: "https://github.com/acme/app/pull/9",
    },
  };
  assert.equal(runtime.store.acceptWake(pending, WHEN), true);
  runtime.store.markOutbox(4, "failed", WHEN, LEAK);

  const stored = runtime.store.recentOutbox();
  assert.equal(stored.length, 10);
  assert.equal(stored[0]?.id, 13);
  assert.deepEqual(
    stored.map((row) => row.id),
    [13, 12, 11, 10, 9, 8, 7, 6, 5, 4],
  );

  const response = await runtime.fetch(new Request(`${PUBLIC}/setup/api/state`, { headers: auth(pair) }));
  assert.equal(response.status, 200);
  const text = await response.text();
  const state = JSON.parse(text) as {
    webhookConfigured?: boolean;
    recentEvents?: Array<Record<string, unknown>>;
  };
  assert.equal(state.webhookConfigured, true);
  const events = state.recentEvents ?? [];
  assert.equal(events.length, 10);
  assert.deepEqual(
    events.map((row) => row.id),
    [13, 12, 11, 10, 9, 8, 7, 6, 5, 4],
  );
  const allowed = new Set([
    "id",
    "eventType",
    "status",
    "attempts",
    "target",
    "createdAt",
    "updatedAt",
    "title",
    "link",
    "noticeClass",
    "outcome",
  ]);
  for (const row of events) {
    for (const key of Object.keys(row)) assert.equal(allowed.has(key), true, key);
    assert.equal("bodyJson" in row, false);
    assert.equal("lastError" in row, false);
  }
  assert.equal(events[0]?.status, "pending");
  assert.equal(events[0]?.title, "Need a decision");
  assert.equal(events[0]?.eventType, "thread.needs_input");
  assert.equal(events[0]?.noticeClass, "user_question");
  assert.equal(events[0]?.link, "https://github.com/acme/app/pull/9");
  const live = events.find((row) => row.title === "Ship the proxy");
  assert.ok(live);
  assert.equal(live?.status, "accepted");
  assert.equal(live?.eventType, "thread.run_settled");
  assert.equal(live?.noticeClass, "coding_round_finished");
  assert.equal(live?.outcome, "completed");
  assert.equal(live?.link, "https://github.com/acme/app/pull/5");
  assert.equal(live?.target, "default");
  const leaky = events.find((row) => row.title === "Leaky thread");
  assert.ok(leaky);
  assert.equal(leaky?.link, null);
  const failed = events.find((row) => row.id === 4);
  assert.equal(failed?.status, "failed");
  assert.equal(text.includes(LEAK), false);
  assert.equal(text.includes("http://"), false);
  assert.equal(text.includes(HOOK_SECRET), false);
  assert.equal(text.includes(signing), false);
  assert.equal(text.includes("bodyJson"), false);
});

test("setup page script is bilingual, parses, and does not build HTML from strings", () => {
  const html = renderSetupHtml({ initialized: true, adminSecretConfigured: true });
  const script = html.match(/<script>([\s\S]*)<\/script>/)?.[1];
  assert.ok(script);
  new Function(script);
  assert.equal(html.includes("innerHTML"), false);
  assert.match(html, /data-setup-mode="login"/);
  assert.match(html, /data-admin-configured="true"/);
  assert.match(html, /action: "\/setup\/api\/bootstrap"/);
  assert.match(html, /action: "\/setup\/api\/login"/);
  assert.match(html, /action: "\/setup\/api\/t3"/);
  assert.match(html, /action: "\/setup\/api\/webhook"/);
  assert.match(html, /action: "\/setup\/api\/proxy"/);
  assert.match(html, /"current-password"/);
  assert.match(html, /aria-describedby/);
  assert.match(html, /type: "button"/);
  assert.match(html, /Save & Connect T3/);
  assert.match(html, /Watch all threads/);
  assert.match(html, /Save & Send Test Wake/);
  assert.match(html, /Enter your setup password \(stays signed in for 12 hours\)\./);
  assert.match(html, /ntfy\.sh — 5s mobile push, no signup/);
  assert.match(html, /ntfy\.sh — 5 秒手机推送，免注册/);
  assert.match(html, /飞书自定义机器人（仅需 1 个 URL）/);
  assert.match(html, /Discord Webhook \(1 URL\)/);
  assert.match(html, /Slack Incoming Webhook \(1 URL\)/);
  assert.match(html, /Telegram Bot \(Token \+ Chat ID\)/);
  assert.match(html, /Grok Bot \/ Cursor Automations \/ Bearer Webhook/);
  assert.match(html, /T3 Settings → MCP → Copy URL/);
  assert.match(html, /缺少 \/mcp 会自动补上/);
  assert.match(html, /id: "webhook-kind"/);
  assert.match(html, /Recent events/);
  assert.match(html, /最近事件/);
  assert.match(html, /Refresh/);
  assert.match(html, /刷新/);
  assert.match(html, /No events yet\./);
  assert.match(html, /还没有事件。/);
  assert.match(html, /noopener noreferrer/);
  assert.match(html, /target: "_blank"/);
  assert.match(html, /localStorage/);
  assert.match(script ?? "", /\/\^zh\\b\/i\.test\(navigator\.language/);
  assert.match(html, /中文 \/ EN/);
  const bootstrap = renderSetupHtml({ initialized: false, adminSecretConfigured: false });
  assert.match(bootstrap, /data-setup-mode="bootstrap"/);
  assert.match(bootstrap, /Choose a password \(at least 8 characters\) to lock this setup page\. You only set this once\./);
  new Function(bootstrap.match(/<script>([\s\S]*)<\/script>/)?.[1] ?? "");
});

test("cloudflare sources still do not import node builtins", async () => {
  const root = fileURLToPath(new URL("..", import.meta.url));
  const files: string[] = [];
  const walk = async (dir: string): Promise<void> => {
    for (const entry of await readdir(dir, { withFileTypes: true })) {
      const path = join(dir, entry.name);
      if (entry.isDirectory()) await walk(path);
      else if (entry.name.endsWith(".ts")) files.push(path);
    }
  };
  await walk(join(root, "src", "cf"));
  files.push(join(root, "src", "standard-webhooks.ts"), join(root, "src", "subscribe.ts"), join(root, "src", "registration-state.ts"));
  const pattern = /(?:from\s+|require\(\s*|import\(\s*)["']node:/;
  for (const file of files) {
    const text = await readFile(file, "utf8");
    assert.equal(pattern.test(file), false);
    assert.equal(pattern.test(text), false, file);
  }
  assert.equal(files.some((file) => file.endsWith(`${join("src", "cf", "channels.ts")}`)), true);
});

test("switching channel kind never leaks env bearer secret to ntfy or reuses old channel URL/token", async () => {
  const hits: Hit[] = [];
  const { runtime } = harness({
    hits,
    config: {
      publicBaseUrl: PUBLIC,
      environmentId: ENV,
      webhookUrl: HOOK,
      webhookSecret: HOOK_SECRET,
    },
  });
  const pair = await login(runtime);
  const headers = { cookie: pair, origin: PUBLIC };

  // Switching to discord without supplying a Discord URL must fail (not reuse old bearer URL)
  const badDiscord = await runtime.fetch(
    postJson(`${PUBLIC}/setup/api/webhook`, { kind: "discord", test: true }, headers),
  );
  assert.equal(badDiscord.status, 400);
  assert.equal(hits.length, 0);

  // Switching to telegram without supplying a Telegram token must fail (not reuse old bearer secret)
  const badTg = await runtime.fetch(
    postJson(`${PUBLIC}/setup/api/webhook`, { kind: "telegram", chatId: "12345", test: true }, headers),
  );
  assert.equal(badTg.status, 400);
  assert.equal(hits.length, 0);

  // Switching to ntfy with no token must NOT leak env GROK_BOT_WEBHOOK_SECRET in Authorization header
  const ntfy = await runtime.fetch(
    postJson(`${PUBLIC}/setup/api/webhook`, { kind: "ntfy", webhookUrl: "public-topic-test", test: true }, headers),
  );
  assert.equal(ntfy.status, 200);
  assert.equal(hits.length, 1);
  assert.equal(hits[0]?.url, "https://ntfy.sh/public-topic-test");
  assert.equal(hits[0]?.headers.authorization, undefined);

  const stateRes = await runtime.fetch(new Request(`${PUBLIC}/setup/api/state`, { headers: { cookie: pair } }));
  const state = (await stateRes.json()) as { webhookKind?: string; webhookConfigured?: boolean; webhookSecretSet?: boolean };
  assert.equal(state.webhookKind, "ntfy");
  assert.equal(state.webhookConfigured, true);
  assert.equal(state.webhookSecretSet, false);
});

test("Deploy to Cloudflare stays zero-prompt: no root .env/.dev.vars example and no empty wrangler.toml vars", async () => {
  const rootDir = fileURLToPath(new URL("..", import.meta.url));
  const rootEntries = await readdir(rootDir);
  assert.equal(rootEntries.includes(".env.example"), false);
  assert.equal(rootEntries.includes(".dev.vars.example"), false);

  const wranglerToml = await readFile(join(rootDir, "wrangler.toml"), "utf8");
  const varsSection = wranglerToml.split("[vars]")[1] ?? "";
  for (const line of varsSection.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    assert.equal(trimmed.endsWith('= ""'), false, `wrangler.toml [vars] must not contain empty value: ${trimmed}`);
  }
});

test("v0.7.1: normalizeWebhookSecret strips Authorization: Bearer prefix and threadListArguments sets allProjects", () => {
  assert.equal(normalizeWebhookSecret("Authorization: Bearer crsr_token_123\r\n"), "crsr_token_123");
  assert.equal(normalizeWebhookSecret("  authorization:   bearer  secret-xyz  "), "secret-xyz");
  assert.equal(normalizeWebhookSecret("Authorization: raw-secret"), "raw-secret");

  const schema = {
    type: "object",
    properties: {
      environmentId: { type: "string" },
      projectId: { type: "string" },
      allProjects: { type: "boolean" },
      settled: { type: "boolean" },
    },
  };
  assert.deepEqual(threadListArguments(schema, { environmentId: ENV, projectIds: [] }), {
    environmentId: ENV,
    allProjects: true,
    settled: false,
  });
  assert.deepEqual(threadListArguments(schema, { environmentId: ENV, projectIds: ["proj-1"] }), {
    environmentId: ENV,
    projectId: "proj-1",
    settled: false,
  });
});

test("v0.7.1: incoming realtime webhook auto-enrolls brand-new threads when watch-all is enabled", async () => {
  const hits: Hit[] = [];
  const { runtime } = harness({
    hits,
    config: {
      publicBaseUrl: PUBLIC,
      environmentId: ENV,
      webhookUrl: HOOK,
      webhookSecret: HOOK_SECRET,
      enrollment: { projectIds: [], titlePrefixes: [], environmentIds: [ENV] },
    },
  });
  assert.equal(runtime.store.listRegistrations().length, 0);

  const signing = generateWebhookSecret();
  runtime.store.setSigningSecret(signing);
  const event = {
    eventId: "evt-realtime-1",
    name: "thread.run_settled",
    timestamp: WHEN,
    data: {
      threadId: "thread-brand-new",
      runId: "run-brand-new",
      outcome: "completed",
      occurredAt: WHEN,
    },
  };
  const raw = JSON.stringify(event);
  const timestampSec = Math.floor(NOW / 1000);
  const signature = await signStandardWebhook({ secret: signing, webhookId: "msg-rt-1", timestampSec, rawBody: raw });
  const res = await runtime.fetch(
    new Request(`${PUBLIC}/webhook`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "webhook-id": "msg-rt-1",
        "webhook-timestamp": String(timestampSec),
        "webhook-signature": signature,
      },
      body: raw,
    }),
  );
  assert.equal(res.status, 200);
  assert.equal(runtime.store.listRegistrations().length, 1);
  assert.equal(hits.length, 1);
  assert.equal(hits[0]?.url, HOOK);
  const sent = JSON.parse(hits[0]?.body ?? "{}") as { threadId?: string; runId?: string };
  assert.equal(sent.threadId, "thread-brand-new");
  assert.equal(sent.runId, "run-brand-new");

  // When watch-all is OFF (no enrollment rules), unregistered threads stay ignored.
  const quietHits: Hit[] = [];
  const quiet = harness({
    hits: quietHits,
    config: {
      publicBaseUrl: PUBLIC,
      environmentId: ENV,
      webhookUrl: HOOK,
      webhookSecret: HOOK_SECRET,
      enrollment: { projectIds: [], titlePrefixes: [], environmentIds: [] },
    },
  });
  quiet.runtime.store.setSigningSecret(signing);
  const quietRes = await quiet.runtime.fetch(
    new Request(`${PUBLIC}/webhook`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "webhook-id": "msg-rt-2",
        "webhook-timestamp": String(timestampSec),
        "webhook-signature": await signStandardWebhook({ secret: signing, webhookId: "msg-rt-2", timestampSec, rawBody: raw }),
      },
      body: raw,
    }),
  );
  assert.equal(quietRes.status, 200);
  assert.equal(quiet.runtime.store.listRegistrations().length, 0);
  assert.equal(quietHits.length, 0);
});

test("v0.7.1: failed HTTP ping reports safe status code and setup UI renders top ready banner", async () => {
  const { runtime } = harness({
    respond: () => new Response("Unauthorized secret", { status: 401 }),
  });
  const pair = await login(runtime);
  const res = await runtime.fetch(
    postJson(
      `${PUBLIC}/setup/api/webhook`,
      { kind: "bearer", webhookUrl: HOOK, webhookSecret: "Authorization: Bearer bad-secret", test: true },
      { cookie: pair, origin: PUBLIC },
    ),
  );
  assert.equal(res.status, 200);
  assert.deepEqual(await res.json(), { ok: true, ping: { outcome: "failed", status: 401 } });

  const html = renderSetupHtml({ initialized: true, adminSecretConfigured: true });
  assert.equal(html.includes("ready-banner"), true);
  assert.equal(html.includes("readyAllDone"), true);
  assert.equal(html.includes("testFailedAuth"), true);
});

// Fork tests: register-at-launch (POST /register) and clean-completion notice class.
const VOICE_KEY = "voice-register-key-0123456789abcdef";
const CORA_KEY = "cora-register-key-0123456789abcdef";

function registerHarness(view?: Record<string, unknown>) {
  const hits: Hit[] = [];
  const reads: string[] = [];
  const runtime = new WakeBridgeRuntime({
    sql: new NodeSqlStorage(new DatabaseSync(":memory:")),
    config: baseConfig({ adminSecret: ADMIN, environmentId: ENV, publicBaseUrl: PUBLIC }),
    env: { REGISTER_KEY_VOICE: VOICE_KEY, REGISTER_KEY_CORA_QA: CORA_KEY } as never,
    fetchImpl: async (url, init) => {
      hits.push({
        url: String(url),
        method: init?.method ?? "GET",
        headers: headerRecord(init?.headers),
        body: typeof init?.body === "string" ? init.body : "",
      });
      return new Response("{}", { status: 200, headers: { "content-type": "application/json" } });
    },
    clock: fixedClock(),
    sessionFactory: async () => ({
      listEvents: () => Promise.resolve([]),
      subscribe: () => Promise.resolve({ id: "sub", cursor: null, truncated: false }),
      poll: () => Promise.resolve(emptyPage),
      readThread: (input: { environmentId: string; threadId: string }) => {
        reads.push(input.threadId);
        return Promise.resolve(view ? ({ available: true, view } as never) : ({ available: false } as const));
      },
      listThreads: () => Promise.resolve({ available: false as const }),
      close: () => Promise.resolve(),
    }),
  });
  runtime.store.setExtraChannels([
    {
      id: "c1",
      name: "voice",
      kind: "bearer",
      url: "https://receiver.example/hooks/voice",
      secret: "voice-hook-secret",
      fanOut: false,
      ownerClientId: null,
    },
    {
      id: "c2",
      name: "cora-qa",
      kind: "bearer",
      url: "https://receiver.example/hooks/cora",
      secret: "cora-hook-secret",
      fanOut: false,
      ownerClientId: null,
    },
  ]);
  return { runtime, hits, reads };
}

function registerRequest(key: string | null, body: unknown): Request {
  const headers: Record<string, string> = { "content-type": "application/json" };
  if (key) headers.authorization = `Bearer ${key}`;
  return new Request(`${PUBLIC}/register`, { method: "POST", headers, body: JSON.stringify(body) });
}

const runningView = {
  projectId: "proj",
  title: "[cora-qa] running",
  link: null,
  status: "running",
  latestRunId: "run-a",
  activeRunId: "run-a",
  pendingRequestCount: 0,
  pendingRequests: [],
  recentRuns: [{ runId: "run-a", status: "running", completedAt: null }],
};

test("fork: POST /register with a bot key registers the thread routed to that bot's channel", async () => {
  const { runtime, hits } = registerHarness(runningView);
  const res = await runtime.fetch(registerRequest(CORA_KEY, { threadId: "thread-new", channel: "cora-qa" }));
  assert.equal(res.status, 200);
  const out = (await res.json()) as { ok: boolean; channel: string; caughtUpWakes: number };
  assert.equal(out.ok, true);
  assert.equal(out.channel, "cora-qa");
  assert.equal(out.caughtUpWakes, 0);
  const rows = runtime.store.listRegistrations();
  assert.equal(rows.length, 1);
  assert.equal(rows[0]?.threadId, "thread-new");
  assert.equal(rows[0]?.webhookTarget, "cora-qa");
  assert.equal(hits.length, 0);

  // A later run_settled event for that thread is delivered to cora-qa, marked completed.
  const signing = generateWebhookSecret();
  runtime.store.setSigningSecret(signing);
  const raw = JSON.stringify({
    eventId: "evt-reg-1",
    name: "thread.run_settled",
    timestamp: WHEN,
    data: { threadId: "thread-new", runId: "run-a", outcome: "completed", occurredAt: WHEN },
  });
  const signature = await signStandardWebhook({
    secret: signing,
    webhookId: "msg-reg-1",
    timestampSec: Math.floor(NOW / 1000),
    rawBody: raw,
  });
  const delivered = await runtime.fetch(
    new Request(`${PUBLIC}/webhook`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "webhook-id": "msg-reg-1",
        "webhook-timestamp": String(Math.floor(NOW / 1000)),
        "webhook-signature": signature,
      },
      body: raw,
    }),
  );
  assert.equal(delivered.status, 200);
  assert.equal(hits.length, 1);
  assert.equal(hits[0]?.url, "https://receiver.example/hooks/cora");
  const sent = JSON.parse(hits[0]?.body ?? "{}") as { notice?: { class?: string }; outcome?: string };
  assert.equal(sent.outcome, "completed");
  assert.equal(sent.notice?.class, "coding_round_completed");
});

test("fork: POST /register after the run already settled emits the wake immediately", async () => {
  const { runtime, hits } = registerHarness({
    ...runningView,
    status: "completed",
    activeRunId: null,
    recentRuns: [{ runId: "run-a", status: "completed", completedAt: WHEN }],
  });
  const res = await runtime.fetch(registerRequest(CORA_KEY, { threadId: "thread-fast" }));
  assert.equal(res.status, 200);
  const out = (await res.json()) as { caughtUpWakes: number };
  assert.equal(out.caughtUpWakes, 1);
  assert.equal(hits.length, 1);
  assert.equal(hits[0]?.url, "https://receiver.example/hooks/cora");
  const sent = JSON.parse(hits[0]?.body ?? "{}") as { source?: string; notice?: { class?: string } };
  assert.equal(sent.source, "snapshot");
  assert.equal(sent.notice?.class, "coding_round_completed");

  // Registering again does not deliver the same settled run twice.
  const again = await runtime.fetch(registerRequest(CORA_KEY, { threadId: "thread-fast" }));
  assert.equal(again.status, 200);
  assert.equal(hits.length, 1);
});

test("fork: register keys are scoped and grant no admin or setup access", async () => {
  const { runtime } = registerHarness(runningView);
  assert.equal((await runtime.fetch(registerRequest(null, { threadId: "t" }))).status, 401);
  assert.equal((await runtime.fetch(registerRequest("wrong-key-0123456789abcdef", { threadId: "t" }))).status, 401);
  assert.equal((await runtime.fetch(registerRequest(ADMIN, { threadId: "t" }))).status, 401);
  const cross = await runtime.fetch(registerRequest(VOICE_KEY, { threadId: "t", channel: "cora-qa" }));
  assert.equal(cross.status, 403);
  for (const path of ["/admin/status", "/setup/api/state"]) {
    const res = await runtime.fetch(
      new Request(`${PUBLIC}${path}`, { method: "GET", headers: { authorization: `Bearer ${CORA_KEY}` } }),
    );
    assert.equal(res.status, 401, path);
  }
  const sync = await runtime.fetch(
    new Request(`${PUBLIC}/admin/sync`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${CORA_KEY}` },
      body: "{}",
    }),
  );
  assert.equal(sync.status, 401);
  assert.equal(runtime.store.listRegistrations().length, 0);
});

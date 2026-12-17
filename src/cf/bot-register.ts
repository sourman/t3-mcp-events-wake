import { iso, type Clock } from "../clock.ts";
import { wakesFromSnapshot, type Registration } from "../domain.ts";
import { withRouting } from "../policy.ts";
import { emptyRegistration, nextRegistration } from "../registration-state.ts";
import { secretEqual } from "./auth-crypto.ts";
import type { WakeDelivery } from "./delivery.ts";
import type { SqlStore } from "./sql-store.ts";
import type { BridgeSession } from "./worker-types.ts";
import { json, readJson } from "./worker-util.ts";

// Fork addition: register-at-launch.
// A bot calls POST /register right after it launches a T3 thread. Each bot has its own
// register-only key (Wrangler secret REGISTER_KEY_<CHANNEL>). The key only works on
// POST /register and only for the channel it belongs to. It grants no admin, setup, or
// proxy access.

export const REGISTER_KEY_PREFIX = "REGISTER_KEY_";

export function channelForSecretName(name: string): string | null {
  if (!name.startsWith(REGISTER_KEY_PREFIX)) return null;
  const channel = name.slice(REGISTER_KEY_PREFIX.length).toLowerCase().replace(/_/g, "-");
  return /^[a-z0-9][a-z0-9._-]{0,63}$/.test(channel) ? channel : null;
}

function bearer(request: Request): string | undefined {
  const header = request.headers.get("authorization");
  if (!header) return undefined;
  const match = /^Bearer\s+(\S+)$/i.exec(header.trim());
  return match?.[1];
}

export type BotRegisterDeps = {
  env: Record<string, unknown> | undefined;
  store: SqlStore;
  clock: Clock;
  delivery: WakeDelivery;
  environmentId: () => string;
  openSession: () => Promise<BridgeSession>;
  syncTick: () => Promise<unknown>;
  logLine: (line: string) => void;
};

async function channelForKey(env: Record<string, unknown> | undefined, token: string): Promise<string | null> {
  if (!env) return null;
  let found: string | null = null;
  for (const [name, value] of Object.entries(env)) {
    const channel = channelForSecretName(name);
    if (!channel || typeof value !== "string" || value.length < 16) continue;
    if (await secretEqual(token, value)) found = channel;
  }
  return found;
}

export async function handleBotRegister(deps: BotRegisterDeps, request: Request): Promise<Response> {
  const token = bearer(request);
  if (!token) return json({ error: "unauthorized" }, 401);
  const channel = await channelForKey(deps.env, token);
  if (!channel) return json({ error: "unauthorized" }, 401);
  const type = request.headers.get("content-type") ?? "";
  if (!type.trim().toLowerCase().startsWith("application/json")) return json({ error: "content type" }, 415);
  const body = await readJson(request);
  if (!body) return json({ error: "invalid json" }, 400);
  const threadId = typeof body.threadId === "string" ? body.threadId.trim() : "";
  if (!threadId || threadId.length > 256) return json({ error: "threadId is required" }, 400);
  const asked = typeof body.channel === "string" ? body.channel.trim() : typeof body.bot === "string" ? body.bot.trim() : channel;
  if (asked !== channel) return json({ error: "channel does not match this register key" }, 403);
  const known = deps.store.getExtraChannels().some((item) => item.name === channel);
  if (!known) return json({ error: "channel not configured", channel }, 409);
  const environmentId =
    typeof body.environmentId === "string" && body.environmentId.trim().length > 0
      ? body.environmentId.trim()
      : deps.environmentId();
  if (!environmentId) return json({ error: "environmentId unknown" }, 409);

  let session: BridgeSession | undefined;
  let view: Parameters<typeof wakesFromSnapshot>[1] | undefined;
  try {
    session = await deps.openSession();
    const read = await session.readThread({ environmentId, threadId });
    if (read.available) view = read.view;
  } catch {
    deps.logLine(`register read failed channel=${channel}`);
  }

  const now = iso(deps.clock);
  const rows = deps.store
    .listRegistrations()
    .filter((row) => row.environmentId === environmentId && row.threadId === threadId);
  const existing = rows.find((row) => row.runId === null) ?? rows[0];
  if (existing?.webhookTarget && existing.webhookTarget !== channel) {
    await session?.close().catch(() => undefined);
    return json({ error: "thread already registered to another channel" }, 409);
  }
  const base: Registration =
    existing ??
    emptyRegistration({
      environmentId,
      threadId,
      runId: null,
      projectId: view?.projectId ?? null,
      title: view?.title ?? null,
      link: view?.link ?? null,
      registeredAt: now,
    });
  let next: Registration = {
    ...base,
    runId: null,
    webhookTarget: channel,
    projectId: base.projectId ?? view?.projectId ?? null,
    title: base.title ?? view?.title ?? null,
    link: base.link ?? view?.link ?? null,
    snapshotted: true,
  };
  deps.store.transaction(() => {
    deps.store.replaceRegistration(next);
    deps.store.clearRetiredThread(environmentId, threadId);
  });

  // Catch a run that settled (or asked for input) before this registration existed.
  let caught = 0;
  if (view) {
    const wakes = wakesFromSnapshot(next, view, now);
    deps.store.transaction(() => {
      for (const wake of wakes) {
        const routed = withRouting(wake, next);
        if (deps.store.acceptWake(routed, now, channel)) caught += 1;
        next = nextRegistration(next, wake, view);
      }
      deps.store.upsertRegistration({ ...next, webhookTarget: channel, snapshotted: true });
    });
  }
  await session?.close().catch(() => undefined);

  // Refresh the T3 subscription so it covers this thread right away.
  let synced = false;
  try {
    await deps.syncTick();
    synced = true;
  } catch {
    deps.logLine(`register sync failed channel=${channel}`);
  }
  await deps.delivery.drain();
  deps.logLine(`register channel=${channel} thread=${threadId} caught=${caught}`);
  return json({
    ok: true,
    channel,
    threadId,
    environmentId,
    threadRead: view ? "ok" : "unavailable",
    threadStatus: view?.status ?? null,
    caughtUpWakes: caught,
    synced,
  });
}

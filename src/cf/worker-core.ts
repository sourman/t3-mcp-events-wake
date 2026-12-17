import { UnauthorizedError, type OAuthClientMetadata } from "@modelcontextprotocol/client";

import { iso, type Clock } from "../clock.ts";
import type { ReauthAlertBody, Registration } from "../domain.ts";
import { redact, type Logger } from "../redact.ts";
import { emptyRegistration } from "../registration-state.ts";
import { ReauthRequiredError } from "../session.ts";
import {
  REAUTH_LINK_PURPOSE,
  REAUTH_LINK_TTL_SEC,
  signedLinkToken,
  verifySignedLinkToken,
} from "../standard-webhooks.ts";
import type { FetchLike } from "../webhook.ts";
import { isChannelConfigured } from "./channels.ts";
import {
  derivePurposeKey,
  hashPassword,
  parseCookie,
  secretEqual,
  SETUP_COOKIE_NAME,
  setupCookie,
  signSetupSession,
  verifyPassword,
  verifySetupSession,
} from "./auth-crypto.ts";
import { cfRedactionSecrets, parseCfConfig, type CfConfig } from "./config.ts";
import type { CfEnv } from "./cf-types.ts";
import { WakeDelivery } from "./delivery.ts";
import { handleBotRegister } from "./bot-register.ts";
import {
  buildMcpWwwAuthenticate,
  handleMcpOAuthRequest,
  isMcpOAuthPath,
  verifyMcpOAuthAccessToken,
  type SetupPasswordResult,
} from "./mcp-oauth-server.ts";
import { handleMcpProxy } from "./mcp-proxy.ts";
import { assertCallbackState, SqlOAuthClientProvider } from "./oauth-sql.ts";
import { ProxyTools } from "./proxy-tools.ts";
import { handleSetupApi, renderSetupPage, type SetupApiHost } from "./setup-api.ts";
import { SqlStore } from "./sql-store.ts";
import { SyncEngine } from "./sync.ts";
import type { FinishAuth, RuntimeOptions, SessionFactory, SyncResult } from "./worker-types.ts";
import {
  asRecord,
  isPlaceholderUrl,
  isPlaceholderUuid,
  json,
  readJson,
  targetLabel,
} from "./worker-util.ts";

export { SETUP_COOKIE_NAME, hashPassword, verifyPassword };
export { isPlaceholderUrl, isPlaceholderUuid };
export type { BridgeSession, FinishAuth, RuntimeOptions, SessionFactory, SyncResult } from "./worker-types.ts";
export const SETUP_SESSION_PURPOSE = "setup_session";
export const SETUP_SESSION_TTL_SEC = 43_200;
const REAUTH_ALERT_WINDOW_MS = 86_400_000;
const WORKER_REAUTH_HINT = "Open reauthUrl in a browser to sign in again.";
const WORKER_REAUTH_FALLBACK = "Sign in again from the setup page.";

function stripPlaceholderUrl(value: string): string {
  return isPlaceholderUrl(value) ? "" : value;
}

function stripPlaceholderUuid(value: string): string {
  return isPlaceholderUuid(value) ? "" : value;
}

function present(value: string | undefined): string | undefined {
  if (value === undefined || value.length === 0) return undefined;
  return value;
}

function html(message: string, status = 200): Response {
  return new Response(`<!doctype html><title>Sign-in</title><p>${message}</p>`, {
    status,
    headers: { "content-type": "text/html; charset=utf-8" },
  });
}

function bearerToken(request: Request): string | undefined {
  const header = request.headers.get("authorization");
  if (!header) return undefined;
  const match = /^Bearer\s+(\S+)$/i.exec(header.trim());
  return match?.[1];
}

function stringField(record: Record<string, unknown>, key: string): string | undefined {
  const value = record[key];
  return typeof value === "string" && value.length > 0 ? value : undefined;
}

function nullableString(record: Record<string, unknown>, key: string): string | null | undefined {
  if (!Object.prototype.hasOwnProperty.call(record, key)) return undefined;
  const value = record[key];
  if (value === null) return null;
  return typeof value === "string" && value.length > 0 ? value : null;
}

async function readPingTarget(request: Request): Promise<string | null | Response> {
  const raw = await request.text();
  if (raw.length > 65_536) return json({ error: "invalid json" }, 400);
  if (raw.trim() === "") return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw) as unknown;
  } catch {
    return json({ error: "invalid json" }, 400);
  }
  const record = asRecord(parsed);
  if (!record) return json({ error: "invalid json" }, 400);
  if (!Object.prototype.hasOwnProperty.call(record, "target")) return null;
  const value = record.target;
  if (value === null) return null;
  if (typeof value !== "string" || value.length === 0) return json({ error: "target must be a string" }, 400);
  return value;
}

function publicRegistration(row: Registration) {
  return {
    environmentId: row.environmentId,
    threadId: row.threadId,
    runId: row.runId,
    projectId: row.projectId,
    title: row.title,
    link: row.link,
    chatId: row.chatId,
    conversationId: row.conversationId,
    sessionId: row.sessionId,
    replyTo: row.replyTo,
    webhookTarget: row.webhookTarget,
    registeredAt: row.registeredAt,
    lastEventType: row.lastEventType,
    lastKnownStatus: row.lastKnownStatus,
    lastOutcome: row.lastOutcome,
    lastNoticeClass: row.lastNoticeClass,
  };
}

export class WakeBridgeRuntime {
  readonly store: SqlStore;
  readonly config: CfConfig;
  private readonly fetchImpl: FetchLike;
  private readonly clock: Clock;
  private readonly sessionFactory: SessionFactory;
  private readonly finishAuth: FinishAuth | undefined;
  private readonly sink: Logger;
  private readonly redactions: string[];
  private readonly delivery: WakeDelivery;
  private readonly sync: SyncEngine;
  private readonly tools: ProxyTools;
  private readonly env: CfEnv | undefined;
  private readonly setupHost: SetupApiHost;

  constructor(options: RuntimeOptions) {
    if (!options.config && !options.env) throw new Error("WakeBridgeRuntime requires config or env");
    this.config = options.config ?? parseCfConfig(options.env as CfEnv);
    this.env = options.env;
    this.store = new SqlStore(options.sql);
    this.fetchImpl = options.fetchImpl;
    this.clock = options.clock;
    this.sessionFactory = options.sessionFactory;
    this.finishAuth = options.finishAuth;
    this.sink = options.log ?? { log: () => undefined };
    this.redactions = cfRedactionSecrets(this.config);
    const live = () => this.live();
    const logLine = (line: string) => this.logLine(line);
    const openSession = () => this.sessionFactory(this.provider(() => undefined), this.live());
    this.delivery = new WakeDelivery({
      store: this.store,
      fetchImpl: this.fetchImpl,
      clock: this.clock,
      scheduleAlarm: options.scheduleAlarm,
      live,
      logLine,
      openSession,
    });
    this.sync = new SyncEngine({
      store: this.store,
      clock: this.clock,
      scheduleAlarm: options.scheduleAlarm,
      delivery: this.delivery,
      live,
      logLine,
      openSession,
      noteReauth: (status) => this.noteReauth(status),
    });
    this.tools = new ProxyTools({
      store: this.store,
      clock: this.clock,
      scheduleAlarm: options.scheduleAlarm,
      delivery: this.delivery,
      live,
      logLine,
    });
    this.setupHost = {
      store: this.store,
      config: this.config,
      clock: this.clock,
      live,
      isSetupInitialized: () => this.isSetupInitialized(),
      isSetupAuthorized: (request) => this.isSetupAuthorized(request),
      sessionEpochFromCookie: (request) => this.sessionEpochFromCookie(request),
      issueSetupCookie: (epoch) => this.issueSetupCookie(epoch),
      notePublicBase: (url) => this.notePublicBase(url),
      defaultChannel: () => this.delivery.defaultChannel(),
      deliverPing: (target) => this.delivery.deliverPing(target),
      drain: () => this.delivery.drain(),
      syncTick: () => this.syncTick(),
    };
  }

  private logLine(line: string): void {
    const signing = this.store.getSigningSecret();
    const saved = this.store.getSetupOverrides();
    const secrets = [...this.redactions];
    for (const value of [saved.webhookUrl, saved.webhookSecret, saved.webhookChatId, saved.mcpProxySecret]) {
      if (value && value.length >= 4) secrets.push(value);
    }
    if (signing) secrets.push(signing);
    const sessionKey = this.store.getSetupSessionKey();
    if (sessionKey && sessionKey.length >= 4) secrets.push(sessionKey);
    const passwordHash = this.store.getSetupPasswordHash();
    if (passwordHash && passwordHash.length >= 4) secrets.push(passwordHash);
    for (const channel of this.store.getExtraChannels()) {
      for (const value of [channel.url, channel.secret, channel.chatId]) {
        if (value && value.length >= 4) secrets.push(value);
      }
    }
    this.sink.log(redact(line, secrets));
  }

  private sessionSigningSecret(): string {
    const key = this.store.getSetupSessionKey();
    if (this.hasBootstrapPassword() && key && key.length > 0) return key;
    if (this.live().adminSecret.length > 0) return this.live().adminSecret;
    return key ?? "";
  }

  private setupCsrfSecret(): string {
    return this.sessionSigningSecret();
  }

  private async setupSessionKeyMaterial(): Promise<string> {
    return derivePurposeKey(this.sessionSigningSecret(), SETUP_SESSION_PURPOSE);
  }

  private reauthSigningSecret(): string {
    const session = this.sessionSigningSecret();
    if (session.length > 0) return session;
    const signing = this.store.getSigningSecret();
    return signing && signing.length > 0 ? signing : "";
  }

  private async reauthKeyMaterial(): Promise<string> {
    return derivePurposeKey(this.reauthSigningSecret(), REAUTH_LINK_PURPOSE);
  }

  private async issueSetupCookie(epoch: number): Promise<string | undefined> {
    const secret = await this.setupSessionKeyMaterial();
    if (secret.length === 0) return undefined;
    const token = await signSetupSession({
      secret,
      expSec: Math.floor(this.clock.now() / 1000) + SETUP_SESSION_TTL_SEC,
      epoch,
    });
    return setupCookie(token, SETUP_SESSION_TTL_SEC);
  }

  private async verifySetupPasswordForOAuth(password: string, url: URL): Promise<SetupPasswordResult> {
    const nowMs = this.clock.now();
    const admin = this.live().adminSecret;
    if (admin.length > 0 && (await secretEqual(password, admin))) return this.finishCredentialSession(url);
    const reservation = this.store.reserveLoginAttempt(nowMs);
    if (reservation.status === "locked") return { ok: false, lockedRetryAfterSec: reservation.retryAfterSec };
    const hash = this.store.getSetupPasswordHash();
    const accepted = Boolean(hash && hash.length > 0 && password.length > 0 && (await verifyPassword(password, hash)));
    if (!accepted) {
      if (reservation.retryAfterSec > 0) return { ok: false, lockedRetryAfterSec: reservation.retryAfterSec };
      return { ok: false };
    }
    return this.finishCredentialSession(url);
  }

  private async finishCredentialSession(url: URL): Promise<SetupPasswordResult> {
    const cookie = await this.issueSetupCookie(this.store.getSessionEpoch());
    if (!cookie) return { ok: false };
    this.store.clearLoginLock();
    this.notePublicBase(url);
    return { ok: true, setCookie: cookie };
  }

  hasBootstrapPassword(): boolean {
    return (this.store.getSetupPasswordHash()?.length ?? 0) > 0;
  }

  private isSetupInitialized(): boolean {
    return this.live().adminSecret.length > 0 || this.hasBootstrapPassword();
  }

  async fetch(request: Request, waitUntil?: (promise: Promise<unknown>) => void): Promise<Response> {
    const url = new URL(request.url);
    try {
      if (url.pathname === "/healthz") {
        if (request.method !== "GET") return json({ error: "not found" }, 404);
        return json({ ok: true }, 200, {
          "cache-control": "no-store",
          "x-content-type-options": "nosniff",
        });
      }
      if (request.method === "GET" && url.pathname === "/") {
        return new Response(null, { status: 302, headers: { location: "/setup" } });
      }
      if (request.method === "GET" && url.pathname === "/setup") {
        return await renderSetupPage(this.setupHost, request, url);
      }
      if (url.pathname === "/setup/api" || url.pathname.startsWith("/setup/api/")) {
        return await handleSetupApi(this.setupHost, request, url);
      }
      if (request.method === "POST" && url.pathname === "/webhook") return await this.sync.webhook(request);
      if (request.method === "GET" && url.pathname === "/admin/status") return await this.adminStatus(request);
      if (request.method === "POST" && url.pathname === "/register") {
        return await handleBotRegister(
          {
            env: this.env as Record<string, unknown> | undefined,
            store: this.store,
            clock: this.clock,
            delivery: this.delivery,
            environmentId: () => this.live().environmentId,
            openSession: () => this.sessionFactory(this.provider(() => undefined), this.live()),
            syncTick: () => this.syncTick(),
            logLine: (line) => this.logLine(line),
          },
          request,
        );
      }
      if (request.method === "POST" && url.pathname === "/admin/register") return await this.adminRegister(request);
      if (request.method === "POST" && url.pathname === "/admin/unregister") return await this.adminUnregister(request);
      if (request.method === "POST" && url.pathname === "/admin/replay") return await this.adminReplay(request);
      if (request.method === "POST" && url.pathname === "/admin/sync") return await this.adminSync(request);
      if (request.method === "POST" && url.pathname === "/admin/ping") return await this.adminPing(request);
      if (request.method === "GET" && url.pathname === "/oauth/start") return await this.oauthStart(request, url);
      if (request.method === "GET" && url.pathname === "/oauth/callback") return await this.oauthCallback(url);
      if (url.pathname === "/mcp" || url.pathname.startsWith("/mcp/")) {
        if (!this.live().enableMcpProxy) return json({ error: "not found" }, 404);
        return await this.mcpProxy(request, url, waitUntil);
      }
      if (isMcpOAuthPath(url.pathname)) {
        return await handleMcpOAuthRequest({
          request,
          url,
          publicBaseUrl: this.live().publicBaseUrl,
          proxyEnabled: this.live().enableMcpProxy,
          store: this.store,
          nowMs: this.clock.now(),
          isSetupInitialized: this.isSetupInitialized(),
          isSetupAuthorized: () => this.isSetupAuthorized(request),
          verifySetupPassword: (password) => this.verifySetupPasswordForOAuth(password, url),
          csrfSecret: () => this.setupCsrfSecret(),
          denyTools: this.live().mcpProxyDenyTools,
          extraTargets: this.store.getExtraChannels().map((channel) => channel.name),
          consentWake: {
            bound: (clientId) => this.store.getExtraChannels().some((channel) => channel.ownerClientId === clientId),
            save: (clientId, clientName, draft) => this.tools.saveConsentWake(clientId, clientName, draft),
            test: (name) => this.delivery.deliverPing(name),
          },
          log: (line) => this.logLine(line),
        });
      }
      return json({ error: "not found" }, 404);
    } catch (error) {
      if (error instanceof ReauthRequiredError) {
        await this.noteReauth(error.status);
        return json({ ok: true, auth: "reauth_required" });
      }
      this.logLine("request failed");
      return json({ error: "internal error" }, 500);
    }
  }

  effectiveConfig(): CfConfig {
    const base = this.config;
    const saved = this.store.getSetupOverrides();
    const t3McpUrl = present(saved.t3McpUrl) ?? stripPlaceholderUrl(base.t3McpUrl);
    const publicBaseUrl = present(saved.publicBaseUrl) ?? stripPlaceholderUrl(base.publicBaseUrl);
    const environmentId = present(saved.environmentId) ?? stripPlaceholderUuid(base.environmentId);
    const webhookUrl = present(saved.webhookUrl) ?? stripPlaceholderUrl(base.webhookUrl);
    const webhookSecret = present(saved.webhookSecret) ?? base.webhookSecret;
    const enableMcpProxy = saved.enableMcpProxy ?? base.enableMcpProxy;
    const mcpProxySecret = present(saved.mcpProxySecret) ?? base.mcpProxySecret;
    const mcpProxyDenyTools = saved.mcpProxyDenyTools ?? base.mcpProxyDenyTools;
    const environmentIds = [...base.enrollment.environmentIds];
    const savedEnvironment = present(saved.environmentId);
    const savedEnvironmentValid = savedEnvironment !== undefined && !isPlaceholderUuid(savedEnvironment);
    const shouldEnroll = saved.autoEnrollAll !== "false" && (savedEnvironmentValid || saved.autoEnrollAll === "true");
    const candidate = savedEnvironmentValid && savedEnvironment ? savedEnvironment : environmentId;
    if (shouldEnroll && candidate.length > 0 && !isPlaceholderUuid(candidate) && !environmentIds.includes(candidate)) {
      environmentIds.push(candidate);
    }
    return {
      ...base,
      t3McpUrl,
      publicBaseUrl,
      environmentId,
      webhookUrl,
      webhookSecret,
      enableMcpProxy,
      mcpProxySecret,
      mcpProxyDenyTools,
      enrollment: {
        projectIds: base.enrollment.projectIds,
        titlePrefixes: base.enrollment.titlePrefixes,
        environmentIds,
      },
    };
  }

  private live(): CfConfig {
    return this.effectiveConfig();
  }

  private notePublicBase(url: URL): void {
    if (url.protocol !== "https:") return;
    const host = url.hostname;
    if (host.endsWith(".internal") || host.endsWith(".example.invalid")) return;
    const current = this.live().publicBaseUrl;
    if (current.length > 0 && !isPlaceholderUrl(current)) return;
    this.store.setSetupOverrides({ publicBaseUrl: url.origin });
  }

  private async guardAdmin(request: Request): Promise<Response | undefined> {
    const auth = await this.adminAccess(request);
    if (auth === "ok") {
      this.notePublicBase(new URL(request.url));
      return undefined;
    }
    if (typeof auth === "object") {
      return json({ error: "unauthorized" }, 429, { "retry-after": String(auth.retryAfterSec) });
    }
    return json({ error: "unauthorized" }, 401);
  }

  private async adminAccess(request: Request): Promise<"ok" | "unauthorized" | { retryAfterSec: number }> {
    if (this.live().adminSecret.length === 0) return "unauthorized";
    const token = bearerToken(request);
    if (!token) return "unauthorized";
    if (await secretEqual(token, this.live().adminSecret)) {
      this.store.clearLoginLock();
      return "ok";
    }
    const reservation = this.store.reserveLoginAttempt(this.clock.now());
    if (reservation.status === "locked" || reservation.retryAfterSec > 0) {
      return { retryAfterSec: reservation.retryAfterSec };
    }
    return "unauthorized";
  }

  private async adminStatus(request: Request): Promise<Response> {
    const denied = await this.guardAdmin(request);
    if (denied) return denied;
    const now = this.clock.now();
    return json({
      schemaVersion: 1,
      ingressMode: this.live().ingressMode,
      activeIngress: this.store.getMeta("active_ingress") ?? "idle",
      cursors: this.store.cursorViews().map((view) => ({
        eventType: view.eventType,
        present: view.cursor !== null && view.cursor.length > 0,
        ageMs:
          view.updatedAt && !Number.isNaN(Date.parse(view.updatedAt))
            ? Math.max(0, now - Date.parse(view.updatedAt))
            : null,
      })),
      outbox: this.store.counts(),
      registrations: this.store.listRegistrations().map(publicRegistration),
      auth: this.store.authView(),
      subscriptions: this.store.listSubscriptions().map((row) => ({
        eventType: row.eventType,
        id: row.subscriptionId,
        expiresAt: row.expiresAt,
        updatedAt: row.updatedAt,
      })),
      mcpProxyEnabled: this.live().enableMcpProxy,
      muted: this.store.isMuted(),
      ...this.store.lastSyncView(),
    });
  }

  private async adminRegister(request: Request): Promise<Response> {
    const denied = await this.guardAdmin(request);
    if (denied) return denied;
    const body = await readJson(request);
    if (!body) return json({ error: "invalid json" }, 400);
    const threadId = stringField(body, "threadId");
    const environmentId = stringField(body, "environmentId") ?? this.live().environmentId;
    if (!threadId || !environmentId) return json({ error: "threadId and environmentId are required" }, 400);
    const runId = nullableString(body, "runId") ?? null;
    const now = iso(this.clock);
    const existing = this.store
      .listRegistrations()
      .find((row) => row.environmentId === environmentId && row.threadId === threadId && (row.runId ?? null) === runId);
    const base =
      existing ??
      emptyRegistration({
        environmentId,
        threadId,
        runId,
        projectId: nullableString(body, "projectId") ?? null,
        title: nullableString(body, "title") ?? null,
        link: nullableString(body, "link") ?? null,
        registeredAt: now,
      });
    const overlay = (key: "projectId" | "title" | "link" | "chatId" | "conversationId" | "sessionId" | "replyTo" | "webhookTarget") =>
      nullableString(body, key) === undefined ? base[key] : nullableString(body, key) ?? null;
    const next: Registration = {
      ...base,
      projectId: overlay("projectId"),
      title: overlay("title"),
      link: overlay("link"),
      chatId: overlay("chatId"),
      conversationId: overlay("conversationId"),
      sessionId: overlay("sessionId"),
      replyTo: overlay("replyTo"),
      webhookTarget: overlay("webhookTarget"),
    };
    this.store.transaction(() => {
      this.store.replaceRegistration(next);
      this.store.clearRetiredThread(environmentId, threadId);
    });
    return json({ ok: true });
  }

  private async mcpProxy(
    request: Request,
    url: URL,
    waitUntil?: (promise: Promise<unknown>) => void,
  ): Promise<Response> {
    const accessToken = this.provider(() => undefined).tokens()?.access_token;
    return handleMcpProxy({
      request,
      url,
      config: this.live(),
      fetchImpl: this.fetchImpl,
      upstreamAccessToken: typeof accessToken === "string" && accessToken.length > 0 ? accessToken : undefined,
      onUpstreamReauth: (status) => this.noteReauth(status),
      onAutoRegister: (registration) => this.tools.autoRegisterFromProxy(registration),
      onSyntheticTool: (name, args, caller) => this.tools.syntheticMcpTool(name, args, caller),
      extraTargets: this.store.getExtraChannels().map((channel) => channel.name),
      verifyOAuthToken: async (token) => {
        const check = await verifyMcpOAuthAccessToken(token, this.store, this.clock.now());
        if (!check.valid) return { valid: false };
        return { valid: true, clientId: check.clientId, resource: check.resource };
      },
      wwwAuthenticate: buildMcpWwwAuthenticate(this.live().publicBaseUrl || url.origin, url.pathname),
      ...(waitUntil ? { waitUntil } : {}),
      log: (line) => this.logLine(line),
    });
  }

  private async adminUnregister(request: Request): Promise<Response> {
    const denied = await this.guardAdmin(request);
    if (denied) return denied;
    const body = await readJson(request);
    if (!body) return json({ error: "invalid json" }, 400);
    const threadId = stringField(body, "threadId");
    const environmentId = stringField(body, "environmentId") ?? this.live().environmentId;
    if (!threadId || !environmentId) return json({ error: "threadId and environmentId are required" }, 400);
    const runId = nullableString(body, "runId") ?? null;
    const removed = this.store.removeRegistration(environmentId, threadId, runId);
    if (!removed) return json({ error: "registration not found" }, 404);
    return json({ ok: true });
  }

  private async adminReplay(request: Request): Promise<Response> {
    const denied = await this.guardAdmin(request);
    if (denied) return denied;
    return this.delivery.replay(request);
  }

  private async adminSync(request: Request): Promise<Response> {
    const denied = await this.guardAdmin(request);
    if (denied) return denied;
    const result = await this.syncTick();
    return json({ ok: true, ingress: result.ingress, auth: result.auth });
  }

  private async adminPing(request: Request): Promise<Response> {
    const denied = await this.guardAdmin(request);
    if (denied) return denied;
    const target = await readPingTarget(request);
    if (target instanceof Response) return target;
    const label = targetLabel(target);
    const ping = await this.delivery.deliverPing(target);
    if (ping.outcome === "unresolved") return json({ error: "webhook target unresolved", target: label }, 400);
    if (ping.outcome === "accepted") return json({ ok: true, target: label, outcome: "accepted" });
    return json({ ok: false, target: label, outcome: "failed" }, 502);
  }

  private oauthMetadata(): OAuthClientMetadata {
    const base = this.live().publicBaseUrl.startsWith("https://")
      ? this.live().publicBaseUrl
      : "https://wake-bridge.invalid";
    return {
      client_name: "t3-mcp-events-wake",
      redirect_uris: [`${base}/oauth/callback`],
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      token_endpoint_auth_method: "none",
    };
  }

  private provider(onRedirect: (url: URL) => void): SqlOAuthClientProvider {
    return new SqlOAuthClientProvider(this.store, this.oauthMetadata(), onRedirect);
  }

  private async authorizedStart(request: Request, url: URL): Promise<boolean> {
    if (await this.isSetupAuthorized(request)) return true;
    const signing = await this.reauthKeyMaterial();
    if (signing.length === 0) return false;
    const link = url.searchParams.get("token");
    if (!link) return false;
    return verifySignedLinkToken({
      secret: signing,
      token: link,
      purpose: REAUTH_LINK_PURPOSE,
      nowSec: Math.floor(this.clock.now() / 1000),
    });
  }

  private async oauthStart(request: Request, url: URL): Promise<Response> {
    if (!(await this.authorizedStart(request, url))) return json({ error: "unauthorized" }, 401);
    this.notePublicBase(url);
    if (!this.live().publicBaseUrl.startsWith("https://")) return json({ error: "PUBLIC_BASE_URL must be https" }, 400);
    let captured: URL | undefined;
    const provider = this.provider((target) => {
      captured = target;
    });
    try {
      const session = await this.sessionFactory(provider, this.live());
      await session.close().catch(() => undefined);
    } catch (error) {
      if (!captured) {
        if (error instanceof ReauthRequiredError || UnauthorizedError.isInstance(error)) {
          return json({ error: "unauthorized" }, 401);
        }
        throw error;
      }
    }
    if (!captured) {
      await this.syncTick();
      return new Response(
        '<!doctype html><title>Sign-in</title><p>Already signed in. You can close this tab.</p><meta http-equiv="refresh" content="1;url=/setup?oauth=ok"><a href="/setup?oauth=ok">Return to Setup</a>',
        { status: 200, headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" } },
      );
    }
    const wantsJson = request.headers.get("accept")?.includes("application/json") === true;
    if (wantsJson) return json({ authorizationUrl: captured.toString() });
    return new Response(null, { status: 302, headers: { location: captured.toString() } });
  }

  private async oauthCallback(url: URL): Promise<Response> {
    const provider = this.provider(() => undefined);
    try {
      assertCallbackState(url.searchParams, provider.currentState());
    } catch {
      return html("The sign-in request was rejected.", 400);
    }
    if (!this.finishAuth) return json({ error: "oauth unavailable" }, 501);
    try {
      await this.finishAuth(provider, url.searchParams, this.live());
    } catch {
      return html("The sign-in request was rejected.", 400);
    }
    provider.clearOAuthState();
    this.store.clearAuthStatus();
    await this.syncTick();
    return new Response(
      '<!doctype html><title>Sign-in</title><p>Signed in. You can close this tab.</p><meta http-equiv="refresh" content="1;url=/setup?oauth=ok"><a href="/setup?oauth=ok">Return to Setup</a>',
      { status: 200, headers: { "content-type": "text/html; charset=utf-8" } },
    );
  }

  async syncTick(): Promise<SyncResult> {
    return this.sync.syncTick();
  }

  private async noteReauth(status: 401 | 403): Promise<void> {
    const at = iso(this.clock);
    this.store.setAuthFailure(status, at);
    this.logLine(`auth_status=reauth_required auth_error_status=${status}`);
    if (!this.live().reauthAlertEnabled) return;
    const previous = this.store.reauthAlertSentAt();
    if (previous !== null) {
      const then = Date.parse(previous);
      if (!Number.isNaN(then) && Date.parse(at) - then < REAUTH_ALERT_WINDOW_MS) {
        this.logLine("reauth alert suppressed");
        return;
      }
    }
    if (!isChannelConfigured(this.delivery.defaultChannel())) return;
    let reauthUrl: string | undefined;
    const signing = await this.reauthKeyMaterial();
    if (this.live().publicBaseUrl.startsWith("https://") && signing.length > 0) {
      const token = await signedLinkToken({
        secret: signing,
        purpose: REAUTH_LINK_PURPOSE,
        expSec: Math.floor(this.clock.now() / 1000) + REAUTH_LINK_TTL_SEC,
      });
      const url = new URL(`${this.live().publicBaseUrl}/oauth/start`);
      url.searchParams.set("token", token);
      reauthUrl = url.toString();
    }
    const body: ReauthAlertBody = {
      schemaVersion: 1,
      source: "daemon",
      eventType: "daemon.reauth_required",
      occurredAt: at,
      environmentId: this.live().environmentId,
      httpStatus: status,
      hint: reauthUrl ? WORKER_REAUTH_HINT : WORKER_REAUTH_FALLBACK,
      untrusted: true,
      ...(reauthUrl ? { reauthUrl } : {}),
    };
    try {
      const result = await this.delivery.deliverWake(null, body, `reauth:${this.live().environmentId}`);
      if (result.outcome === "accepted") this.store.markReauthAlertSent(at);
      else this.logLine("reauth alert failed");
    } catch {
      this.logLine("reauth alert failed");
    }
  }

  private async isSetupAuthorized(request: Request): Promise<boolean> {
    const admin = this.live().adminSecret;
    const token = bearerToken(request);
    if (admin.length > 0 && token && (await secretEqual(token, admin))) return true;
    return (await this.sessionEpochFromCookie(request)) !== undefined;
  }

  private async sessionEpochFromCookie(request: Request): Promise<number | undefined> {
    const cookie = parseCookie(request.headers.get("cookie"), SETUP_COOKIE_NAME);
    if (!cookie) return undefined;
    const secret = await this.setupSessionKeyMaterial();
    if (secret.length === 0) return undefined;
    const verified = await verifySetupSession({
      secret,
      token: cookie,
      nowSec: Math.floor(this.clock.now() / 1000),
    });
    if (!verified.ok || verified.epoch !== this.store.getSessionEpoch()) return undefined;
    return verified.epoch;
  }
}

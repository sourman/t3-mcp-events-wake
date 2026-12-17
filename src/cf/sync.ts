import { UnauthorizedError } from "@modelcontextprotocol/client";

import { iso, type Clock } from "../clock.ts";
import {
  allows,
  ingestEvent,
  isPollEventType,
  wakesFromSnapshot,
  type PollEvent,
  type PollEventType,
  type PollPage,
  type Registration,
  type Wake,
  type Whitelist,
} from "../domain.ts";
import {
  enrollmentConfigured,
  enrollmentMatches,
  enrollmentVisible,
  selectWebhookTargetName,
  shouldAutoUnregister,
  withRouting,
} from "../policy.ts";
import { selectPollTypes, type ListedEventType, type PollArguments, type PollSelection } from "../protocol.ts";
import { emptyRegistration, nextRegistration, runningRegistration } from "../registration-state.ts";
import { ReauthRequiredError, StaleCursorError } from "../session.ts";
import { generateWebhookSecret, verifyStandardWebhook } from "../standard-webhooks.ts";
import {
  parseSubscribeResult,
  parseWebhookDelivery,
  selectWebhookTypes,
  subscribeParams,
  type WebhookSelection,
} from "../subscribe.ts";
import { annotateThreadWake } from "./bots.ts";
import type { CfConfig } from "./config.ts";
import type { WakeDelivery } from "./delivery.ts";
import { matchExtraChannelTarget } from "./extra-channels.ts";
import type { SetupOverrides, SqlStore } from "./sql-store.ts";
import type { BridgeSession, RuntimeOptions, SyncResult } from "./worker-types.ts";
import { asRecord, asString, isPlaceholderUuid, json, subscriptionLive } from "./worker-util.ts";

const PRUNE_INTERVAL_MS = 3_600_000;
const AUTO_ENROLL_INTERVAL_MS = 30_000;
const MAX_WEBHOOK_BYTES = 256 * 1024;
const MAX_CHALLENGE_BYTES = 8 * 1024;

function sameRegistration(left: Registration, right: Registration): boolean {
  return left.environmentId === right.environmentId && left.threadId === right.threadId && left.runId === right.runId;
}

function allowsSnapshot(whitelist: Whitelist, registration: Registration): boolean {
  const environmentAndThread = allows({ ...whitelist, runIds: [] }, registration, registration.runId);
  if (!environmentAndThread) return false;
  if (registration.runId === null) return true;
  return allows(whitelist, registration, registration.runId);
}

function subscriptionArguments(config: CfConfig, registrations: readonly Registration[]): PollArguments {
  // Fork change: when auto-enroll rules are set, subscribe to every thread. Otherwise a
  // subscription limited to already-registered thread ids never delivers events for new
  // threads, so realtime auto-enroll cannot see them until the next sync lists them.
  if (enrollmentConfigured(config.enrollment)) {
    return {
      threadIds: [],
      workflowRunIds: config.workflowRunIds,
      includeSubagentChildren: config.includeSubagentChildren ? true : undefined,
    };
  }
  const threadIds = [...new Set(registrations.map((registration) => registration.threadId))];
  const everyProject = registrations.length > 0 && registrations.every((registration) => registration.projectId !== null);
  const projectIds = everyProject
    ? [
        ...new Set(
          registrations
            .map((registration) => registration.projectId)
            .filter((projectId): projectId is string => projectId !== null),
        ),
      ]
    : undefined;
  return {
    threadIds,
    ...(projectIds && projectIds.length > 0 ? { projectIds } : {}),
    workflowRunIds: config.workflowRunIds,
    includeSubagentChildren: config.includeSubagentChildren ? true : undefined,
  };
}

function watchFromWebhook(selection: WebhookSelection): PollSelection["watch"] {
  if (selection.watch === "webhook") return "polling";
  if (selection.watch === "not_webhook") return "not_pollable";
  return "absent";
}

export type SyncDeps = {
  store: SqlStore;
  clock: Clock;
  scheduleAlarm: RuntimeOptions["scheduleAlarm"];
  delivery: Pick<WakeDelivery, "drain" | "extraByName">;
  live(): CfConfig;
  logLine(line: string): void;
  openSession(): Promise<BridgeSession>;
  noteReauth(status: 401 | 403): Promise<void>;
};

export class SyncEngine {
  private readonly store: SqlStore;
  private readonly clock: Clock;
  private readonly scheduleAlarm: RuntimeOptions["scheduleAlarm"];
  private readonly delivery: SyncDeps["delivery"];
  private readonly deps: SyncDeps;
  private notedListSkip = false;
  private lastAutoEnrollAt: number | undefined;
  private lastPruneAt: number | undefined;

  constructor(deps: SyncDeps) {
    this.deps = deps;
    this.store = deps.store;
    this.clock = deps.clock;
    this.scheduleAlarm = deps.scheduleAlarm;
    this.delivery = deps.delivery;
  }

  private live(): CfConfig {
    return this.deps.live();
  }

  private logLine(line: string): void {
    this.deps.logLine(line);
  }

  private targetFor(registration: Registration, projectId: string | null, title: string | null = null): string | null {
    const explicit = registration.webhookTarget?.trim() ?? "";
    if (explicit.length > 0) return explicit;
    const matched = matchExtraChannelTarget(this.store.getExtraChannels(), {
      projectId: projectId ?? registration.projectId,
      title: title ?? registration.title,
    });
    if (matched !== undefined) return matched;
    return selectWebhookTargetName({
      registrationTarget: registration.webhookTarget,
      projectId: projectId ?? registration.projectId,
      environmentId: registration.environmentId,
      byProject: this.live().webhookTargetByProject,
      byEnvironment: this.live().webhookTargetByEnvironment,
    });
  }

  private retireIfDone(registration: Registration, watch: PollSelection["watch"], retiredAt: string): void {
    if (!shouldAutoUnregister({ enabled: this.live().autoUnregister, registration, watch })) return;
    this.store.removeRegistration(registration.environmentId, registration.threadId, registration.runId);
    this.store.recordRetiredThread(
      registration.environmentId,
      registration.threadId,
      registration.settledRunId,
      retiredAt,
    );
    this.logLine(`auto-unregister thread=${registration.threadId}`);
  }

  private storedWatch(): PollSelection["watch"] {
    const row = this.store.getSubscription("pr.watch_wake");
    if (!row || !subscriptionLive(row, this.clock.now())) return "absent";
    return "polling";
  }

  private subscriptionAllowed(name: string, header: string): boolean {
    const active = this.store
      .listSubscriptions()
      .filter((row) => row.eventType === name && subscriptionLive(row, this.clock.now()));
    if (active.length === 0) return true;
    return active.some((row) => row.subscriptionId.length > 0 && row.subscriptionId === header);
  }

  async webhook(request: Request): Promise<Response> {
    const raw = await request.text();
    if (raw.length > MAX_WEBHOOK_BYTES) return json({ error: "payload too large" }, 413);
    const secret = this.store.getSigningSecret();
    if (!secret) return json({ error: "unauthorized" }, 401);
    const verified = await verifyStandardWebhook({
      secret,
      headers: request.headers,
      rawBody: raw,
      nowSec: Math.floor(this.clock.now() / 1000),
    });
    if (!verified) return json({ error: "unauthorized" }, 401);
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw) as unknown;
    } catch {
      return json({ error: "invalid json" }, 400);
    }
    const delivery = parseWebhookDelivery(parsed);
    if (delivery.kind === "verification") {
      const body = JSON.stringify({ challenge: delivery.challenge });
      if (body.length > MAX_CHALLENGE_BYTES) return json({ error: "challenge too large" }, 400);
      return new Response(body, {
        status: 200,
        headers: { "content-type": "application/json; charset=utf-8" },
      });
    }
    if (delivery.kind !== "event") return json({ ok: true });
    if (!isPollEventType(delivery.name)) {
      this.logLine(`unknown event type=${delivery.name} not forwarded`);
      return json({ ok: true });
    }
    const subscriptionId = request.headers.get("x-mcp-subscription-id") ?? "";
    if (!this.subscriptionAllowed(delivery.name, subscriptionId)) return json({ error: "unauthorized" }, 401);
    await this.ingestDelivery(delivery.name, delivery.event);
    return json({ ok: true });
  }

  private async ingestDelivery(name: PollEventType, event: PollEvent): Promise<void> {
    await this.ingestClaimed(name, event, this.storedWatch());
  }

  private async ingestClaimed(
    name: Parameters<typeof ingestEvent>[0]["claimedType"],
    event: PollEvent,
    watch: PollSelection["watch"],
  ): Promise<void> {
    this.maybeEnrollFromEvent(event);
    const ingress = ingestEvent({
      claimedType: name,
      event,
      registrations: this.store.listRegistrations(),
      whitelist: this.live().whitelist,
      includeSubagentChildren: this.live().includeSubagentChildren,
    });
    if (ingress.disposition === "unknown") {
      this.logLine(`unknown event type=${ingress.eventType} thread=${ingress.threadId} not forwarded`);
      return;
    }
    if (ingress.disposition !== "wake") return;
    const now = iso(this.clock);
    this.store.transaction(() => {
      const registration =
        this.store.listRegistrations().find((row) => sameRegistration(row, ingress.registration)) ??
        ingress.registration;
      const routed = this.routedWake(ingress.wake, registration);
      if (!this.store.acceptWake(routed.wake, now, routed.target)) return;
      const next = nextRegistration(registration, ingress.wake);
      this.store.upsertRegistration(next);
      this.retireIfDone(next, watch, now);
    });
    await this.delivery.drain();
  }

  private maybeEnrollFromEvent(event: PollEvent): void {
    const config = this.live();
    if (!enrollmentConfigured(config.enrollment)) return;
    const data = asRecord(event.data);
    if (!data) return;
    if (data.isSubagentChild === true && !config.includeSubagentChildren) return;
    const threadId = asString(data.threadId);
    const environmentId = asString(data.environmentId) ?? config.environmentId;
    if (!threadId || !environmentId) return;
    const already = this.store
      .listRegistrations()
      .some((row) => row.environmentId === environmentId && row.threadId === threadId);
    if (already) return;
    const runId = asString(data.runId) ?? null;
    const candidate = {
      environmentId,
      threadId,
      projectId: asString(data.projectId) ?? null,
      title: asString(data.title) ?? null,
      link: asString(data.link) ?? null,
      latestRunId: runId,
    };
    if (!enrollmentMatches(config.enrollment, candidate) || !enrollmentVisible(config.whitelist, candidate)) return;
    const retired = this.store.getRetiredThread(environmentId, threadId);
    if (retired) {
      if (runId && runId !== retired.retiredRunId) {
        this.store.clearRetiredThread(environmentId, threadId);
      } else {
        return;
      }
    }
    this.store.upsertRegistration(
      emptyRegistration({
        environmentId,
        threadId,
        runId: null,
        projectId: candidate.projectId,
        title: candidate.title,
        link: candidate.link,
        registeredAt: iso(this.clock),
      }),
    );
    this.logLine("auto-enroll realtime=1");
  }

  private routedWake(wake: Wake, registration: Registration): { wake: Wake; target: string | null } {
    const routed = withRouting(wake, registration);
    const target = this.targetFor(registration, routed.body.projectId, routed.body.title ?? registration.title);
    const body = annotateThreadWake(routed.body, target ? this.delivery.extraByName(target) : undefined);
    return { wake: { ...routed, body }, target };
  }

  async syncTick(): Promise<SyncResult> {
    let session: BridgeSession | undefined;
    let syncError = "";
    try {
      this.pruneIfDue();
      await this.delivery.drain();
      session = await this.deps.openSession();
      await this.discoverEnvironment(session);
      await this.autoEnroll(session);
      const listed = await session.listEvents();
      if (this.webhookReady(listed)) {
        await this.subscribeAll(session, listed);
        this.store.setMeta("active_ingress", "webhook");
        return { ingress: "webhook", auth: "ok" };
      }
      await this.pollPass(session, listed);
      this.store.setMeta("active_ingress", "poll");
      if (this.store.listRegistrations().length > 0) await this.armPoll();
      return { ingress: "poll", auth: "ok" };
    } catch (error) {
      if (error instanceof ReauthRequiredError) {
        syncError = "reauth_required";
        await this.deps.noteReauth(error.status);
        return { ingress: "skipped", auth: "reauth_required" };
      }
      if (UnauthorizedError.isInstance(error)) {
        syncError = "reauth_required";
        await this.deps.noteReauth(401);
        return { ingress: "skipped", auth: "reauth_required" };
      }
      syncError = "sync_failed";
      throw error;
    } finally {
      try {
        this.store.recordLastSync(iso(this.clock), syncError);
      } finally {
        await session?.close().catch(() => undefined);
      }
    }
  }

  private webhookReady(listed: readonly ListedEventType[]): boolean {
    if (this.live().ingressMode === "poll") return false;
    if (!this.live().publicBaseUrl.startsWith("https://")) return false;
    return selectWebhookTypes(listed).requiredReady;
  }

  private ensureSigningSecret(): string {
    const existing = this.store.getSigningSecret();
    if (existing && existing.startsWith("whsec_")) return existing;
    const next = generateWebhookSecret();
    this.store.setSigningSecret(next);
    return next;
  }

  private async subscribeAll(session: BridgeSession, listed: readonly ListedEventType[]): Promise<void> {
    const selection = selectWebhookTypes(listed);
    const secret = this.ensureSigningSecret();
    const args = subscriptionArguments(this.live(), this.store.listRegistrations());
    const now = iso(this.clock);
    let truncated = false;
    for (const name of selection.webhookTypes) {
      const result = parseSubscribeResult(
        await session.subscribe(
          subscribeParams({
            name,
            url: `${this.live().publicBaseUrl}/webhook`,
            secret,
            cursor: this.store.getCursor(name),
            ttlMs: this.live().subscriptionTtlMs,
            arguments: args,
          }),
        ),
      );
      this.store.saveSubscription({
        eventType: name,
        subscriptionId: result.id,
        secret,
        expiresAt: result.expiresAt,
        updatedAt: now,
      });
      this.store.saveCursor(name, result.cursor, now);
      if (result.truncated) truncated = true;
      this.logLine(`subscribe type=${name} truncated=${result.truncated}`);
    }
    if (truncated) {
      await this.compensate(session, watchFromWebhook(selection));
    } else if (this.store.listRegistrations().some((registration) => !registration.snapshotted)) {
      await this.compensate(session, watchFromWebhook(selection), true);
    }
  }

  private async pollPass(session: BridgeSession, listed: readonly ListedEventType[]): Promise<void> {
    let selection: PollSelection;
    try {
      selection = selectPollTypes(listed);
    } catch {
      this.logLine("poll skipped, required event types are not pollable");
      return;
    }
    if (this.store.listRegistrations().length === 0) return;
    const args = subscriptionArguments(this.live(), this.store.listRegistrations());
    for (const name of selection.pollTypes) {
      let cursor = this.store.getCursor(name);
      let page: PollPage;
      try {
        page = await session.poll({
          name,
          arguments: args,
          cursor,
          maxEvents: this.live().pollMaxEvents,
        });
      } catch (error) {
        if (!(error instanceof StaleCursorError)) throw error;
        this.logLine(`stale cursor type=${name}`);
        cursor = null;
        page = await session.poll({
          name,
          arguments: args,
          cursor,
          maxEvents: this.live().pollMaxEvents,
        });
      }
      if (page.truncated) {
        this.logLine(`truncated type=${name}`);
        await this.compensate(session, selection.watch);
      }
      const accepted = this.acceptPage(name, page, selection.watch);
      this.logLine(`poll type=${name} events=${page.events.length} accepted=${accepted} truncated=${page.truncated}`);
      await this.delivery.drain();
    }
  }

  private acceptPage(name: PollSelection["pollTypes"][number], page: PollPage, watch: PollSelection["watch"]): number {
    const now = iso(this.clock);
    const current = this.store.listRegistrations();
    const found: Array<{ wake: Wake; registration: Registration }> = [];
    for (const event of page.events) {
      const ingress = ingestEvent({
        claimedType: name,
        event,
        registrations: current,
        whitelist: this.live().whitelist,
        includeSubagentChildren: this.live().includeSubagentChildren,
      });
      if (ingress.disposition === "unknown") {
        this.logLine(`unknown event type=${ingress.eventType} thread=${ingress.threadId} not forwarded`);
        continue;
      }
      if (ingress.disposition === "wake") found.push({ wake: ingress.wake, registration: ingress.registration });
    }
    return this.store.transaction(() => {
      const rows = this.store.listRegistrations();
      let count = 0;
      for (const item of found) {
        const index = rows.findIndex((row) => sameRegistration(row, item.registration));
        const registration = index >= 0 ? rows[index] : item.registration;
        if (!registration) continue;
        const routed = this.routedWake(item.wake, registration);
        if (!this.store.acceptWake(routed.wake, now, routed.target)) continue;
        const next = nextRegistration(registration, item.wake);
        this.store.upsertRegistration(next);
        this.retireIfDone(next, watch, now);
        if (index >= 0) rows[index] = next;
        count += 1;
      }
      this.store.saveCursor(name, page.cursor, now);
      return count;
    });
  }

  private async compensate(
    session: BridgeSession,
    watch: PollSelection["watch"],
    onlyUnsnapshotted = false,
  ): Promise<void> {
    const now = iso(this.clock);
    const queued: Array<{ wake: Wake; target: string | null }> = [];
    const updates: Registration[] = [];
    for (const registration of this.store.listRegistrations()) {
      if (onlyUnsnapshotted && registration.snapshotted) continue;
      if (!allowsSnapshot(this.live().whitelist, registration)) continue;
      const read = await session.readThread({
        environmentId: registration.environmentId,
        threadId: registration.threadId,
      });
      if (!read.available) {
        this.logLine("thread snapshot skipped, t3_thread_read is unavailable");
        continue;
      }
      const found = wakesFromSnapshot(registration, read.view, now);
      const visible = found.filter((wake) => allows(this.live().whitelist, registration, wake.body.runId));
      if (visible.length === 0) {
        if (found.length === 0) updates.push(runningRegistration(registration, read.view));
        continue;
      }
      let next = registration;
      for (const wake of visible) {
        queued.push(this.routedWake(wake, registration));
        next = nextRegistration(next, wake, read.view);
      }
      updates.push(next);
    }
    this.store.transaction(() => {
      for (const item of queued) this.store.acceptWake(item.wake, now, item.target);
      for (const registration of updates) {
        this.store.upsertRegistration(registration);
        this.retireIfDone(registration, watch, now);
      }
    });
    await this.delivery.drain();
  }

  private async armPoll(): Promise<void> {
    if (!this.scheduleAlarm) return;
    const delay = this.live().pollIntervalMs > 0 ? this.live().pollIntervalMs : 1000;
    await this.scheduleAlarm(this.clock.now() + delay);
  }

  private pruneIfDue(): void {
    const now = this.clock.now();
    if (this.lastPruneAt !== undefined && now - this.lastPruneAt < PRUNE_INTERVAL_MS) return;
    this.lastPruneAt = now;
    const before = new Date(now - this.live().retentionDays * 86_400_000).toISOString();
    this.store.pruneHistory(before);
  }

  private async autoEnroll(session: BridgeSession): Promise<void> {
    const rules = this.live().enrollment;
    if (!enrollmentConfigured(rules)) return;
    const nowMs = this.clock.now();
    if (this.lastAutoEnrollAt !== undefined && nowMs - this.lastAutoEnrollAt < AUTO_ENROLL_INTERVAL_MS) return;
    this.lastAutoEnrollAt = nowMs;
    try {
      const listed = await session.listThreads({
        environmentId: this.live().environmentId,
        projectIds: rules.projectIds,
      });
      if (!listed.available) {
        this.noteListSkip();
        return;
      }
      const existing = this.store.listRegistrations();
      const now = iso(this.clock);
      let added = 0;
      this.store.transaction(() => {
        for (const thread of listed.threads) {
          const environmentId = thread.environmentId || this.live().environmentId;
          const candidate = { ...thread, environmentId };
          if (!environmentId || !candidate.threadId) continue;
          if (!enrollmentMatches(rules, candidate) || !enrollmentVisible(this.live().whitelist, candidate)) continue;
          const already = existing.some(
            (row) => row.environmentId === environmentId && row.threadId === candidate.threadId,
          );
          if (already) continue;
          const retired = this.store.getRetiredThread(environmentId, candidate.threadId);
          if (retired) {
            if (candidate.latestRunId && candidate.latestRunId !== retired.retiredRunId) {
              this.store.clearRetiredThread(environmentId, candidate.threadId);
            } else {
              continue;
            }
          }
          this.store.upsertRegistration(
            emptyRegistration({
              environmentId,
              threadId: candidate.threadId,
              runId: null,
              projectId: candidate.projectId,
              title: candidate.title,
              link: candidate.link,
              registeredAt: now,
            }),
          );
          added += 1;
        }
      });
      if (added > 0) this.logLine(`auto-enroll added=${added}`);
    } catch (error) {
      if (error instanceof ReauthRequiredError || UnauthorizedError.isInstance(error)) throw error;
      this.noteListSkip();
    }
  }

  private noteListSkip(): void {
    if (this.notedListSkip) return;
    this.notedListSkip = true;
    this.logLine("auto-enroll skipped, t3_thread_list is unavailable");
  }

  private async discoverEnvironment(session: BridgeSession): Promise<void> {
    if (!isPlaceholderUuid(this.live().environmentId)) return;
    if (!session.readEnvironment) return;
    const found = await session.readEnvironment();
    if (!found.available) return;
    const environmentId = found.environmentId?.trim() ?? "";
    if (environmentId.length === 0 || isPlaceholderUuid(environmentId)) return;
    const patch: SetupOverrides = { environmentId };
    const label = found.label?.trim();
    if (label) patch.environmentLabel = label;
    this.store.setSetupOverrides(patch);
  }
}

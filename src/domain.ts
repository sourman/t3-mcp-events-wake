import {
  classifyInput,
  classifyTurn,
  classifyWatch,
  isInputKind,
  isOutcome,
  isWatchOutcome,
  OUTCOMES,
  type Activity,
  type InputKind,
  type InputNotice,
  type NoticeClass,
  type Outcome,
  type PullRequestKey,
  type TurnNotice,
  type WatchNotice,
  type WatchOutcome,
} from "./notice.ts";

export {
  INPUT_KINDS,
  OUTCOMES,
  isInputKind,
  isOutcome,
} from "./notice.ts";
export type { Activity, InputKind, Outcome, WatchOutcome } from "./notice.ts";

export const EVENTS_EXTENSION = "io.modelcontextprotocol/events";
export const PROTOCOL_REVISION = "2026-07-28";

export const REQUIRED_EVENT_TYPES = ["thread.run_settled", "thread.needs_input"] as const;
export type RequiredEventType = (typeof REQUIRED_EVENT_TYPES)[number];

export const PR_WATCH_WAKE = "pr.watch_wake" as const;

export type PollEventType = RequiredEventType | typeof PR_WATCH_WAKE;

export const TERMINAL_RUN_STATUSES = new Set<string>(OUTCOMES);

export type WakeSource = "events" | "snapshot";

type BodyBase = {
  schemaVersion: 1;
  source: WakeSource;
  eventId: string | null;
  occurredAt: string;
  environmentId: string;
  projectId: string | null;
  threadId: string;
  untrusted: true;
};

export type RunSettledBody = BodyBase & {
  eventType: "thread.run_settled";
  runId: string;
  requestId: null;
  outcome: Outcome;
  kind: null;
  notice: TurnNotice;
};

export type NeedsInputBody = BodyBase & {
  eventType: "thread.needs_input";
  runId: string | null;
  requestId: string | null;
  outcome: null;
  kind: InputKind;
  notice: InputNotice;
};

export type WatchBody = BodyBase & {
  eventType: "pr.watch_wake";
  source: "events";
  eventId: string;
  runId: null;
  requestId: null;
  outcome: null;
  kind: null;
  watchOutcome: WatchOutcome;
  summary: string;
  watchEnded: boolean;
  notice: WatchNotice;
};

export type WakeRouting = {
  chatId?: string;
  conversationId?: string;
  sessionId?: string;
  replyTo?: string;
  title?: string;
  link?: string;
};

export type ReauthAlertBody = {
  schemaVersion: 1;
  source: "daemon";
  eventType: "daemon.reauth_required";
  occurredAt: string;
  environmentId: string;
  httpStatus: 401 | 403;
  hint: string;
  untrusted: true;
  reauthUrl?: string;
};

export type DaemonPingBody = {
  schemaVersion: 1;
  source: "daemon";
  eventType: "daemon.ping";
  occurredAt: string;
  environmentId: string;
  untrusted: true;
};

export type WebhookBody = (RunSettledBody | NeedsInputBody | WatchBody) & WakeRouting;

export type Wake = {
  dedupKey: string;
  body: WebhookBody;
};

export type Registration = {
  environmentId: string;
  threadId: string;
  runId: string | null;
  projectId: string | null;
  title: string | null;
  link: string | null;
  chatId: string | null;
  conversationId: string | null;
  sessionId: string | null;
  replyTo: string | null;
  webhookTarget: string | null;
  prWatchEnded: boolean;
  settledRunId: string | null;
  registeredAt: string;
  lastEventType: PollEventType | null;
  lastEventId: string | null;
  lastKnownStatus: Activity;
  lastOutcome: Outcome | null;
  lastNoticeClass: NoticeClass | null;
  snapshotted: boolean;
};

export type Whitelist = {
  environmentIds: readonly string[];
  threadIds: readonly string[];
  runIds: readonly string[];
};

export function settledDedupKey(threadId: string, runId: string): string {
  return `settled:${threadId}:${runId}`;
}

export function inputDedupKey(threadId: string, requestId: string): string {
  return `input:${threadId}:${requestId}`;
}

export function snapshotInputDedupKey(threadId: string, runId: string | null): string {
  return `snapshot-input:${threadId}:${runId ?? ""}`;
}

export function watchDedupKey(eventId: string): string {
  return `watch:${eventId}`;
}

export function isPollEventType(value: string): value is PollEventType {
  return value === "thread.run_settled" || value === "thread.needs_input" || value === PR_WATCH_WAKE;
}

export function allows(
  whitelist: Whitelist,
  registration: Registration,
  runId: string | null,
): boolean {
  if (
    whitelist.environmentIds.length > 0 &&
    !whitelist.environmentIds.includes(registration.environmentId)
  ) {
    return false;
  }
  if (whitelist.threadIds.length > 0 && !whitelist.threadIds.includes(registration.threadId)) {
    return false;
  }
  if (whitelist.runIds.length > 0 && (runId === null || !whitelist.runIds.includes(runId))) {
    return false;
  }
  return true;
}

export function matchRegistration(
  registrations: readonly Registration[],
  whitelist: Whitelist,
  threadId: string,
  runId: string | null,
  scope: "run" | "thread" = "run",
): Registration | undefined {
  return registrations.find((registration) => {
    if (registration.threadId !== threadId) return false;
    if (scope === "thread") return allows(whitelist, registration, registration.runId);
    if (registration.runId !== null && runId !== null && registration.runId !== runId) return false;
    if (registration.runId !== null && runId === null) return false;
    return allows(whitelist, registration, runId ?? registration.runId);
  });
}

export type PollEvent = {
  eventId: string;
  timestamp: string;
  data: unknown;
};

export type PollPage = {
  events: PollEvent[];
  cursor: string | null;
  hasMore: boolean;
  truncated: boolean;
  nextPollMs: number | null;
};

export type Ingress =
  | { disposition: "wake"; wake: Wake; registration: Registration }
  | { disposition: "ignore" }
  | { disposition: "unknown"; eventType: string; threadId: string };

function asRecord(value: unknown): Record<string, unknown> | undefined {
  if (value !== null && typeof value === "object" && !Array.isArray(value)) {
    return value as Record<string, unknown>;
  }
  return undefined;
}

function asString(value: unknown): string | null {
  return typeof value === "string" && value.length > 0 ? value : null;
}

function asBoolean(value: unknown): boolean {
  return value === true;
}

const URL_FIELD_KEYS = new Set(["url", "link", "prUrl", "htmlUrl"]);

function explicitUrls(value: unknown): string[] {
  const found: string[] = [];
  const visit = (node: unknown): void => {
    const record = asRecord(node);
    if (!record) return;
    for (const [key, child] of Object.entries(record)) {
      if (typeof child === "string" && URL_FIELD_KEYS.has(key) && child.startsWith("https://")) {
        found.push(child);
        continue;
      }
      if (Array.isArray(child) && (key === "urls" || key === "links" || key === "pullRequests")) {
        for (const item of child) {
          if (typeof item === "string" && item.startsWith("https://")) found.push(item);
          else visit(item);
        }
        continue;
      }
      if (key !== "actor") visit(child);
    }
  };
  visit(value);
  return found;
}

function parsePullRequests(value: unknown): PullRequestKey[] {
  if (!Array.isArray(value)) return [];
  const keys: PullRequestKey[] = [];
  for (const entry of value) {
    const record = asRecord(entry);
    if (!record) continue;
    const host = asString(record.host);
    const repository = asString(record.repository);
    const number = record.number;
    if (!host || !repository || typeof number !== "number" || !Number.isInteger(number)) continue;
    keys.push({ host, repository, number });
  }
  return keys;
}

function registeredThread(registrations: readonly Registration[], threadId: string): boolean {
  return registrations.some((registration) => registration.threadId === threadId);
}

export function ingestEvent(input: {
  claimedType: PollEventType;
  event: PollEvent;
  registrations: readonly Registration[];
  whitelist: Whitelist;
  includeSubagentChildren: boolean;
}): Ingress {
  const data = asRecord(input.event.data);
  if (!data) return { disposition: "ignore" };
  const typed = asString(data.type);
  if (typed && typed !== input.claimedType) {
    const threadId = asString(data.threadId);
    if (threadId && registeredThread(input.registrations, threadId)) {
      return { disposition: "unknown", eventType: typed, threadId };
    }
    return { disposition: "ignore" };
  }
  if (asBoolean(data.isSubagentChild) && !input.includeSubagentChildren) {
    return { disposition: "ignore" };
  }
  if (input.claimedType === PR_WATCH_WAKE) return ingestWatch(input.event, data, input);
  return ingestRequired(input.claimedType, input.event, data, input);
}

function ingestRequired(
  eventType: RequiredEventType,
  event: PollEvent,
  data: Record<string, unknown>,
  input: {
    registrations: readonly Registration[];
    whitelist: Whitelist;
  },
): Ingress {
  const eventId = asString(event.eventId);
  const threadId = asString(data.threadId);
  const occurredAt = asString(data.occurredAt) ?? asString(event.timestamp);
  if (!eventId || !threadId || !occurredAt) return { disposition: "ignore" };
  const runId = asString(data.runId);
  const requestId = asString(data.requestId);
  const outcomeRaw = asString(data.outcome);
  const kindRaw = asString(data.kind);
  if (eventType === "thread.run_settled") {
    if (!runId || !outcomeRaw || !isOutcome(outcomeRaw)) return { disposition: "ignore" };
  }
  if (eventType === "thread.needs_input") {
    if (!requestId || !kindRaw || !isInputKind(kindRaw)) return { disposition: "ignore" };
  }
  const registration = matchRegistration(input.registrations, input.whitelist, threadId, runId, "run");
  if (!registration) return { disposition: "ignore" };
  const projectId = asString(data.projectId) ?? registration.projectId;
  if (eventType === "thread.run_settled" && runId && outcomeRaw && isOutcome(outcomeRaw)) {
    const notice = classifyTurn({
      explicitUrls: explicitUrls(data),
      registrationLink: registration.link,
      outcome: outcomeRaw,
    });
    return {
      disposition: "wake",
      registration,
      wake: {
        dedupKey: settledDedupKey(threadId, runId),
        body: {
          schemaVersion: 1,
          source: "events",
          eventType: "thread.run_settled",
          eventId,
          occurredAt,
          environmentId: registration.environmentId,
          projectId,
          threadId,
          runId,
          requestId: null,
          outcome: outcomeRaw,
          kind: null,
          untrusted: true,
          notice,
        },
      },
    };
  }
  if (eventType === "thread.needs_input" && requestId && kindRaw && isInputKind(kindRaw)) {
    return {
      disposition: "wake",
      registration,
      wake: {
        dedupKey: inputDedupKey(threadId, requestId),
        body: {
          schemaVersion: 1,
          source: "events",
          eventType: "thread.needs_input",
          eventId,
          occurredAt,
          environmentId: registration.environmentId,
          projectId,
          threadId,
          runId,
          requestId,
          outcome: null,
          kind: kindRaw,
          untrusted: true,
          notice: classifyInput(kindRaw, requestId),
        },
      },
    };
  }
  return { disposition: "ignore" };
}

function ingestWatch(
  event: PollEvent,
  data: Record<string, unknown>,
  input: {
    registrations: readonly Registration[];
    whitelist: Whitelist;
  },
): Ingress {
  const eventId = asString(event.eventId);
  const threadId = asString(data.threadId);
  const occurredAt = asString(data.occurredAt) ?? asString(event.timestamp);
  if (!eventId || !threadId || !occurredAt) return { disposition: "ignore" };
  const registration = matchRegistration(input.registrations, input.whitelist, threadId, null, "thread");
  if (!registration) return { disposition: "ignore" };
  const summary = typeof data.summary === "string" ? data.summary : "";
  const outcomeRaw = asString(data.outcome);
  const watchOutcome = outcomeRaw && isWatchOutcome(outcomeRaw) ? outcomeRaw : "unknown";
  const notice = classifyWatch({
    summary,
    pullRequests: parsePullRequests(data.pullRequests),
    explicitUrls: explicitUrls(data),
  });
  return {
    disposition: "wake",
    registration,
    wake: {
      dedupKey: watchDedupKey(eventId),
      body: {
        schemaVersion: 1,
        source: "events",
        eventType: "pr.watch_wake",
        eventId,
        occurredAt,
        environmentId: registration.environmentId,
        projectId: asString(data.projectId) ?? registration.projectId,
        threadId,
        runId: null,
        requestId: null,
        outcome: null,
        kind: null,
        watchOutcome,
        summary,
        watchEnded: data.watchEnded === true,
        untrusted: true,
        notice,
      },
    },
  };
}

export type ThreadListItem = {
  environmentId: string;
  threadId: string;
  projectId: string | null;
  title: string | null;
  link: string | null;
  latestRunId: string | null;
};

export function parseThreadList(raw: unknown, fallbackEnvironmentId: string): ThreadListItem[] {
  const record = asRecord(raw);
  const entries = Array.isArray(raw)
    ? raw
    : Array.isArray(record?.threads)
      ? record.threads
      : Array.isArray(record?.items)
        ? record.items
        : [];
  const items: ThreadListItem[] = [];
  for (const entry of entries) {
    const row = asRecord(entry);
    if (!row) continue;
    const thread = asRecord(row.thread) ?? row;
    const threadId = asString(thread.threadId) ?? asString(thread.id);
    if (!threadId) continue;
    items.push({
      environmentId: asString(thread.environmentId) ?? fallbackEnvironmentId,
      threadId,
      projectId: asString(thread.projectId),
      title: asString(thread.title),
      link: asString(thread.link),
      latestRunId: asString(thread.latestRunId),
    });
  }
  return items;
}

export type ThreadRunView = {
  runId: string;
  status: string;
  completedAt: string | null;
};

export type PendingRequestView = {
  requestId: string;
  kind: InputKind;
};

export type ThreadReadView = {
  projectId: string | null;
  title: string | null;
  link: string | null;
  status: string | null;
  latestRunId: string | null;
  activeRunId: string | null;
  pendingRequestCount: number;
  pendingRequests: PendingRequestView[];
  recentRuns: ThreadRunView[];
};

function parsePendingRequests(
  record: Record<string, unknown>,
  thread: Record<string, unknown>,
): PendingRequestView[] {
  const raw = Array.isArray(record.pendingRequests)
    ? record.pendingRequests
    : Array.isArray(thread.pendingRequests)
      ? thread.pendingRequests
      : [];
  const requests: PendingRequestView[] = [];
  for (const entry of raw) {
    const item = asRecord(entry);
    if (!item) continue;
    const requestId = asString(item.requestId);
    if (!requestId) continue;
    const kindRaw = asString(item.kind);
    const kind = kindRaw && isInputKind(kindRaw) ? kindRaw : "user_input";
    requests.push({ requestId, kind });
  }
  return requests;
}

export function parseThreadRead(raw: unknown): ThreadReadView | undefined {
  const record = asRecord(raw);
  if (!record) return undefined;
  const thread = asRecord(record.thread) ?? record;
  const runsRaw = Array.isArray(record.recentRuns) ? record.recentRuns : [];
  const recentRuns: ThreadRunView[] = [];
  for (const entry of runsRaw) {
    const run = asRecord(entry);
    const runId = run ? asString(run.runId) : null;
    const status = run ? asString(run.status) : null;
    if (!run || !runId || !status) continue;
    recentRuns.push({
      runId,
      status,
      completedAt: asString(run.completedAt),
    });
  }
  const pending = thread.pendingRequestCount;
  return {
    projectId: asString(thread.projectId),
    title: asString(thread.title),
    link: asString(thread.link),
    status: asString(thread.status),
    latestRunId: asString(thread.latestRunId),
    activeRunId: asString(thread.activeRunId),
    pendingRequestCount: typeof pending === "number" && pending > 0 ? pending : 0,
    pendingRequests: parsePendingRequests(record, thread),
    recentRuns,
  };
}

export function pickRun(
  registration: Registration,
  view: ThreadReadView,
): ThreadRunView | undefined {
  if (registration.runId) {
    return view.recentRuns.find((run) => run.runId === registration.runId);
  }
  const preferred = view.activeRunId ?? view.latestRunId;
  if (!preferred) return view.recentRuns[0];
  return view.recentRuns.find((run) => run.runId === preferred) ?? view.recentRuns[0];
}

export function wakesFromSnapshot(
  registration: Registration,
  view: ThreadReadView,
  occurredAt: string,
): Wake[] {
  const run = pickRun(registration, view);
  const runId = run?.runId ?? registration.runId ?? view.latestRunId ?? view.activeRunId;
  const wakes: Wake[] = [];
  if (run && TERMINAL_RUN_STATUSES.has(run.status) && runId && runId !== registration.settledRunId) {
    const outcome = isOutcome(run.status) ? run.status : null;
    if (outcome) {
      const explicit = view.link ? [view.link] : [];
      wakes.push({
        dedupKey: settledDedupKey(registration.threadId, runId),
        body: {
          schemaVersion: 1,
          source: "snapshot",
          eventType: "thread.run_settled",
          eventId: null,
          occurredAt: run.completedAt ?? occurredAt,
          environmentId: registration.environmentId,
          projectId: view.projectId ?? registration.projectId,
          threadId: registration.threadId,
          runId,
          requestId: null,
          outcome,
          kind: null,
          untrusted: true,
          notice: classifyTurn({
            explicitUrls: explicit,
            registrationLink: registration.link,
            outcome,
          }),
        },
      });
    }
  }
  const waiting =
    run?.status === "waiting" ||
    view.status === "waiting" ||
    view.pendingRequestCount > 0 ||
    view.pendingRequests.length > 0;
  if (waiting) {
    const projectId = view.projectId ?? registration.projectId;
    if (view.pendingRequests.length > 0) {
      for (const request of view.pendingRequests) {
        wakes.push({
          dedupKey: inputDedupKey(registration.threadId, request.requestId),
          body: {
            schemaVersion: 1,
            source: "snapshot",
            eventType: "thread.needs_input",
            eventId: null,
            occurredAt,
            environmentId: registration.environmentId,
            projectId,
            threadId: registration.threadId,
            runId,
            requestId: request.requestId,
            outcome: null,
            kind: request.kind,
            untrusted: true,
            notice: classifyInput(request.kind, request.requestId),
          },
        });
      }
    } else {
      // The snapshot has no request id, so this key cannot match a later input:
      // event for the same pending request. That event can wake again.
      wakes.push({
        dedupKey: snapshotInputDedupKey(registration.threadId, runId),
        body: {
          schemaVersion: 1,
          source: "snapshot",
          eventType: "thread.needs_input",
          eventId: null,
          occurredAt,
          environmentId: registration.environmentId,
          projectId,
          threadId: registration.threadId,
          runId,
          requestId: null,
          outcome: null,
          kind: "user_input",
          untrusted: true,
          notice: classifyInput("user_input", null),
        },
      });
    }
  }
  return wakes;
}

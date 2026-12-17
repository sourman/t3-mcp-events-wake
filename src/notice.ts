declare const prUrlBrand: unique symbol;

export type PrUrl = string & { readonly [prUrlBrand]: typeof prUrlBrand };

export const OUTCOMES = ["completed", "failed", "interrupted", "cancelled"] as const;
export type Outcome = (typeof OUTCOMES)[number];

export const INPUT_KINDS = ["user_input", "approval"] as const;
export type InputKind = (typeof INPUT_KINDS)[number];

export const WATCH_OUTCOMES = ["completed", "failed", "cancelled", "updated", "unknown"] as const;
export type WatchOutcome = (typeof WATCH_OUTCOMES)[number];

export type Activity = "unknown" | "running" | "needs_input" | "turn_ended";

export type TurnNotice =
  | { class: "coding_round_finished"; prUrl: PrUrl }
  | { class: "coding_round_incomplete" }
  // Fork addition: the turn completed and no pull request URL was attached.
  | { class: "coding_round_completed" };

export type InputNotice =
  | { class: "user_question"; requestId: string | null }
  | { class: "approval_reminder"; requestId: string | null };

export type WatchNotice =
  | { class: "ci_succeeded"; prUrl: PrUrl | null }
  | { class: "ci_failed"; prUrl: PrUrl | null }
  | { class: "approval_reminder"; requestId: null }
  | { class: "watch_noted"; prUrl: PrUrl | null };

export type Notice = TurnNotice | InputNotice | WatchNotice;

export type NoticeClass = Notice["class"];

export type PullRequestKey = {
  host: string;
  repository: string;
  number: number;
};

export function isOutcome(value: string): value is Outcome {
  return value === "completed" || value === "failed" || value === "interrupted" || value === "cancelled";
}

export function isInputKind(value: string): value is InputKind {
  return value === "user_input" || value === "approval";
}

export function isWatchOutcome(value: string): value is WatchOutcome {
  return (
    value === "completed" ||
    value === "failed" ||
    value === "cancelled" ||
    value === "updated" ||
    value === "unknown"
  );
}

export function isNoticeClass(value: string): value is NoticeClass {
  switch (value) {
    case "coding_round_finished":
    case "coding_round_incomplete":
    case "coding_round_completed":
    case "ci_succeeded":
    case "ci_failed":
    case "user_question":
    case "approval_reminder":
    case "watch_noted":
      return true;
    default:
      return false;
  }
}

const PULL_PATH = /\/pull\/([1-9]\d*)(?=\/|$)/;
const MERGE_REQUEST_PATH = /\/-\/merge_requests\/([1-9]\d*)(?=\/|$)/;

function isDnsName(host: string): boolean {
  if (host.includes(":") || host.includes("/") || host.includes("@") || host.includes(" ")) return false;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) return false;
  const labels = host.split(".");
  if (labels.length < 2) return false;
  return labels.every((label) => /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/.test(label));
}

function canonicalizePrUrl(value: string): string | undefined {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return undefined;
  }
  if (url.protocol !== "https:") return undefined;
  if (url.username !== "" || url.password !== "") return undefined;
  if (url.port !== "") return undefined;
  if (!isDnsName(url.hostname)) return undefined;
  if (!PULL_PATH.test(url.pathname) && !MERGE_REQUEST_PATH.test(url.pathname)) return undefined;
  return `${url.origin}${url.pathname}`;
}

function isPrUrl(value: string): value is PrUrl {
  return canonicalizePrUrl(value) === value;
}

export function parsePrUrl(value: string): PrUrl | undefined {
  const canonical = canonicalizePrUrl(value);
  if (canonical !== undefined && isPrUrl(canonical)) return canonical;
  return undefined;
}

function prUrlFromKey(key: PullRequestKey): PrUrl | undefined {
  if (!isDnsName(key.host)) return undefined;
  const parts = key.repository.split("/");
  if (parts.length !== 2) return undefined;
  const owner = parts[0] ?? "";
  const name = parts[1] ?? "";
  if (owner.length === 0 || name.length === 0 || owner === "." || owner === ".." || name === "." || name === "..") {
    return undefined;
  }
  if (!Number.isInteger(key.number) || key.number < 1) return undefined;
  return parsePrUrl(`https://${key.host}/${owner}/${name}/pull/${key.number}`);
}

function firstPrUrl(candidates: readonly string[]): PrUrl | null {
  for (const candidate of candidates) {
    const parsed = parsePrUrl(candidate);
    if (parsed) return parsed;
  }
  return null;
}

function urlsInSummary(summary: string): string[] {
  const found: string[] = [];
  for (const match of summary.matchAll(/https:\/\/[^\s<>"')\]]+/g)) {
    const token = match[0].replace(/[.,;:]+$/, "");
    found.push(token);
  }
  return found;
}

export type TurnFacts = {
  explicitUrls: readonly string[];
  registrationLink: string | null;
  // Fork addition: run outcome. "completed" with no PR is coding_round_completed.
  outcome?: string | null;
};

export function classifyTurn(facts: TurnFacts): TurnNotice {
  const fromEvent = firstPrUrl(facts.explicitUrls);
  if (fromEvent) return { class: "coding_round_finished", prUrl: fromEvent };
  if (facts.registrationLink) {
    const fromRegistration = parsePrUrl(facts.registrationLink);
    if (fromRegistration) return { class: "coding_round_finished", prUrl: fromRegistration };
  }
  if (facts.outcome === "completed") return { class: "coding_round_completed" };
  return { class: "coding_round_incomplete" };
}

export function classifyInput(kind: InputKind, requestId: string | null): InputNotice {
  switch (kind) {
    case "user_input":
      return { class: "user_question", requestId };
    case "approval":
      return { class: "approval_reminder", requestId };
    default: {
      const unreachable: never = kind;
      return unreachable;
    }
  }
}

export type WatchFacts = {
  summary: string;
  pullRequests: readonly PullRequestKey[];
  explicitUrls: readonly string[];
};

export function classifyWatch(facts: WatchFacts): WatchNotice {
  const prUrl = prUrlFromWatch(facts);
  const summary = facts.summary;
  if (summary.includes("could not read it") || summary.includes("host not set up on the server")) {
    return { class: "watch_noted", prUrl };
  }
  const passed = summary.includes("checks passed");
  const failed = summary.includes("checks failed");
  const finished = summary.includes("checks finished");
  if (passed && (failed || finished)) return { class: "watch_noted", prUrl };
  if (failed || finished) return { class: "ci_failed", prUrl };
  if (passed) return { class: "ci_succeeded", prUrl };
  if (summary.includes("checks await approval")) return { class: "approval_reminder", requestId: null };
  return { class: "watch_noted", prUrl };
}

function prUrlFromWatch(facts: WatchFacts): PrUrl | null {
  for (const key of facts.pullRequests) {
    const parsed = prUrlFromKey(key);
    if (parsed) return parsed;
  }
  const fromExplicit = firstPrUrl(facts.explicitUrls);
  if (fromExplicit) return fromExplicit;
  return firstPrUrl(urlsInSummary(facts.summary));
}

export function activityAfter(current: Activity, notice: Notice): Activity {
  switch (notice.class) {
    case "coding_round_finished":
    case "coding_round_incomplete":
    case "coding_round_completed":
      return "turn_ended";
    case "user_question":
    case "approval_reminder":
      return "needs_input";
    case "ci_succeeded":
    case "ci_failed":
    case "watch_noted":
      return current;
    default: {
      const unreachable: never = notice;
      return unreachable;
    }
  }
}

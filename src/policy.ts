import type { Registration, ThreadListItem, Wake, Whitelist } from "./domain.ts";
import type { PollSelection } from "./protocol.ts";

export type EnrollmentRules = {
  projectIds: readonly string[];
  titlePrefixes: readonly string[];
  environmentIds: readonly string[];
};

export function enrollmentConfigured(rules: EnrollmentRules): boolean {
  return rules.projectIds.length > 0 || rules.titlePrefixes.length > 0 || rules.environmentIds.length > 0;
}

export function enrollmentMatches(rules: EnrollmentRules, thread: ThreadListItem): boolean {
  if (!enrollmentConfigured(rules)) return false;
  if (rules.projectIds.length > 0 && (thread.projectId === null || !rules.projectIds.includes(thread.projectId))) {
    return false;
  }
  if (rules.environmentIds.length > 0 && !rules.environmentIds.includes(thread.environmentId)) return false;
  if (rules.titlePrefixes.length > 0) {
    if (thread.title === null) return false;
    if (!rules.titlePrefixes.some((prefix) => thread.title?.startsWith(prefix))) return false;
  }
  return true;
}

export function enrollmentVisible(whitelist: Whitelist, thread: ThreadListItem): boolean {
  if (whitelist.environmentIds.length > 0 && !whitelist.environmentIds.includes(thread.environmentId)) return false;
  if (whitelist.threadIds.length > 0 && !whitelist.threadIds.includes(thread.threadId)) return false;
  return true;
}

export function withRouting(wake: Wake, registration: Registration): Wake {
  const body = { ...wake.body };
  if (registration.chatId) body.chatId = registration.chatId;
  if (registration.conversationId) body.conversationId = registration.conversationId;
  if (registration.sessionId) body.sessionId = registration.sessionId;
  if (registration.replyTo) body.replyTo = registration.replyTo;
  if (registration.title) body.title = registration.title;
  if (registration.link) body.link = registration.link;
  return { dedupKey: wake.dedupKey, body };
}

export function selectWebhookTargetName(input: {
  registrationTarget: string | null;
  projectId: string | null;
  environmentId: string;
  byProject: Readonly<Record<string, string>>;
  byEnvironment: Readonly<Record<string, string>>;
}): string | null {
  const named = input.registrationTarget?.trim() ?? "";
  if (named) return named;
  if (input.projectId) {
    const project = input.byProject[input.projectId];
    if (project) return project;
  }
  const environment = input.byEnvironment[input.environmentId];
  if (environment) return environment;
  return null;
}

export function shouldAutoUnregister(input: {
  enabled: boolean;
  registration: Registration;
  watch: PollSelection["watch"];
}): boolean {
  if (!input.enabled) return false;
  if (input.registration.lastOutcome === null || input.registration.settledRunId === null) return false;
  if (
    input.registration.lastNoticeClass === "coding_round_incomplete" ||
    input.registration.lastNoticeClass === "coding_round_completed"
  )
    return true;
  if (input.watch === "absent" || input.watch === "not_pollable") return true;
  return input.registration.prWatchEnded;
}

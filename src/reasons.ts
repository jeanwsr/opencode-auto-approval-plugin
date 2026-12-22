import { appendFile, mkdir } from "node:fs/promises";
import { homedir } from "node:os";
import { dirname, join } from "node:path";

import { redactSecrets } from "./redaction.js";
import type { Reviewer, ReviewRequest, ReviewVerdict } from "./reviewer.js";

/**
 * One human-readable line per review: time, verdict, action and the reviewer's
 * reason. Credentials are redacted best-effort before writing. Failures never
 * change a decision.
 */
export type ReasonLogEntry = {
  time: string;
  verdict: ReviewVerdict["verdict"] | "error";
  action: string;
  reason: string;
};

type Environment = Record<string, string | undefined>;

export function reasonsLogPath(input: { env?: Environment } = {}): string {
  const env = input.env ?? process.env;
  const dataHome = env.XDG_DATA_HOME?.trim() || join(homedir(), ".local", "share");
  return join(dataHome, "opencode-auto-approval-plugin", "reasons.log");
}

/** One line, no tabs or newlines, so `grep`/`less` stay readable. */
export function formatReasonLine(entry: ReasonLogEntry): string {
  const clean = (text: string) => text.replace(/[\r\n\t]+/g, " ").trim();
  const action = clean(entry.action);
  const reason = clean(entry.reason);
  return `${entry.time} ${entry.verdict.padEnd(8)} ${action}${reason ? ` | ${reason}` : ""}\n`;
}

/** Best-effort appender: chained writes, private file, failures dropped. */
export function fileReasonLogger(input: { path: string }): (entry: ReasonLogEntry) => void {
  let ready: Promise<unknown> | undefined;
  let tail: Promise<void> = Promise.resolve();
  return (entry) => {
    const line = formatReasonLine(entry);
    tail = tail.then(async () => {
      try {
        ready ??= mkdir(dirname(input.path), { recursive: true, mode: 0o700 });
        await ready;
        await appendFile(input.path, line, { mode: 0o600 });
      } catch {
        // Retry the directory next time: it may have been removed or fixed.
        ready = undefined;
      }
    });
  };
}

/** Wraps a reviewer so every verdict's reason is appended to the reasons log. */
export class ReasonLoggingReviewer implements Reviewer {
  readonly #reviewer: Reviewer;
  readonly #log: (entry: ReasonLogEntry) => void;
  readonly #apiKeys?: string[];

  constructor(input: {
    reviewer: Reviewer;
    log: (entry: ReasonLogEntry) => void;
    apiKeys?: string[];
  }) {
    this.#reviewer = input.reviewer;
    this.#log = input.log;
    this.#apiKeys = input.apiKeys;
  }

  isReviewerSession(input: { sessionID: string }): boolean {
    return this.#reviewer.isReviewerSession(input);
  }

  async review(input: ReviewRequest): Promise<ReviewVerdict> {
    try {
      const decision = await this.#reviewer.review(input);
      try {
        this.#log({
          time: new Date().toISOString(),
          verdict: decision.verdict,
          action: input.action,
          reason: redactSecrets({ text: decision.reason, apiKeys: this.#apiKeys }),
        });
      } catch {
        // Logging must never change a decision.
      }
      return decision;
    } catch (error) {
      try {
        const message = error instanceof Error ? error.message : String(error);
        this.#log({
          time: new Date().toISOString(),
          verdict: "error",
          action: input.action,
          reason: redactSecrets({ text: message, apiKeys: this.#apiKeys }),
        });
      } catch {
        // Logging must never hide a backend failure.
      }
      throw error;
    }
  }
}

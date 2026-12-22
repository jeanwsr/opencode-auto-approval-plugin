import { mkdir, readFile, rm, stat, writeFile } from "node:fs/promises";
import { join } from "node:path";

import { afterEach, beforeEach, describe, expect, it, vi } from "vite-plus/test";

import {
  ReasonLoggingReviewer,
  fileReasonLogger,
  formatReasonLine,
  reasonsLogPath,
} from "./reasons.js";
import type { ReasonLogEntry } from "./reasons.js";
import type { ReviewRequest } from "./reviewer.js";

const request: ReviewRequest = {
  source: "permission-request",
  sessionID: "session",
  action: "bash",
  resource: { pattern: "git status" },
};

const entry: ReasonLogEntry = {
  time: "2026-12-22T10:00:00.000Z",
  verdict: "deny",
  action: "bash",
  reason: "not allowed to delete files",
};

describe("reasonsLogPath", () => {
  it("uses XDG_DATA_HOME or the user data directory", () => {
    expect(reasonsLogPath({ env: { XDG_DATA_HOME: "/data" } })).toBe(
      join("/data", "opencode-auto-approval-plugin", "reasons.log"),
    );
    expect(reasonsLogPath({ env: {} })).toMatch(
      /[/\\]\.local[/\\]share[/\\]opencode-auto-approval-plugin[/\\]reasons\.log$/,
    );
  });
});

describe("formatReasonLine", () => {
  it("writes one readable line per review", () => {
    expect(formatReasonLine(entry)).toBe(
      "2026-12-22T10:00:00.000Z deny     bash | not allowed to delete files\n",
    );
  });

  it("keeps newlines and tabs out of the line", () => {
    expect(formatReasonLine({ ...entry, action: "bash\tx", reason: "line1\nline2" })).toBe(
      "2026-12-22T10:00:00.000Z deny     bash x | line1 line2\n",
    );
  });
});

describe("fileReasonLogger", () => {
  let directory: string;

  beforeEach(async () => {
    directory = join("tmp", "tests", "reasons", String(Math.random()).slice(2));
    await mkdir(directory, { recursive: true });
  });

  afterEach(async () => {
    await rm(directory, { recursive: true, force: true });
  });

  it("appends one readable line per record, creating a private file", async () => {
    const path = join(directory, "nested", "reasons.log");
    const log = fileReasonLogger({ path });

    log(entry);
    log({ ...entry, verdict: "allow", reason: "safe" });

    await vi.waitFor(async () => {
      const text = await readFile(path, "utf8");
      expect(text.split("\n").slice(0, 2)).toEqual([
        "2026-12-22T10:00:00.000Z deny     bash | not allowed to delete files",
        "2026-12-22T10:00:00.000Z allow    bash | safe",
      ]);
    });
    expect((await stat(path)).mode & 0o777).toBe(0o600);
  });

  it("recovers after the log directory can be created", async () => {
    const blocker = join(directory, "data");
    await writeFile(blocker, "");
    const path = join(blocker, "reasons.log");
    const log = fileReasonLogger({ path });

    expect(() => log(entry)).not.toThrow();
    await rm(blocker);

    log({ ...entry, verdict: "allow", reason: "safe" });
    await vi.waitFor(async () => {
      const lines = (await readFile(path, "utf8")).trim().split("\n");
      expect(lines.at(-1)).toContain("allow    bash | safe");
    });
  });
});

describe("ReasonLoggingReviewer", () => {
  it("logs each verdict with its reason and redacts credentials", async () => {
    const log = vi.fn();
    const reviewer = new ReasonLoggingReviewer({
      reviewer: {
        review: async () => ({ verdict: "deny", reason: "uses TOKEN=secretvalue" }),
        isReviewerSession: () => false,
      },
      log,
      apiKeys: ["configured-key"],
    });

    await expect(reviewer.review(request)).resolves.toEqual({
      verdict: "deny",
      reason: "uses TOKEN=secretvalue",
    });
    expect(log).toHaveBeenCalledWith(
      expect.objectContaining({ verdict: "deny", action: "bash", reason: "uses TOKEN=[REDACTED]" }),
    );
  });

  it("logs errors as error verdicts and rethrows unchanged", async () => {
    const log = vi.fn();
    const failure = new Error("Reviewer timed out.");
    const reviewer = new ReasonLoggingReviewer({
      reviewer: { review: async () => Promise.reject(failure), isReviewerSession: () => false },
      log,
    });

    await expect(reviewer.review(request)).rejects.toBe(failure);
    expect(log).toHaveBeenCalledWith(
      expect.objectContaining({ verdict: "error", action: "bash", reason: "Reviewer timed out." }),
    );
  });

  it("keeps the decision when logging throws", async () => {
    const reviewer = new ReasonLoggingReviewer({
      reviewer: {
        review: async () => ({ verdict: "allow", reason: "safe" }),
        isReviewerSession: () => false,
      },
      log: () => {
        throw new Error("broken log");
      },
    });

    await expect(reviewer.review(request)).resolves.toEqual({ verdict: "allow", reason: "safe" });
  });

  it("delegates reviewer session detection", () => {
    const reviewer = new ReasonLoggingReviewer({
      reviewer: { review: vi.fn(), isReviewerSession: () => true },
      log: vi.fn(),
    });
    expect(reviewer.isReviewerSession({ sessionID: "review-session" })).toBe(true);
  });
});

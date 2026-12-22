import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { config } from "./config.ts";

const root = join(import.meta.dirname, "..", "..");
const REPO = "excalibash-fr/excalibash";
const OK_MS = 30 * 60_000;
const RETRY_MS = 2 * 60_000;

/** Lines: `git describe`, commit date, commit, branch. Written in the Docker image, asked to git when running from the sources. */
function read(): string {
  try {
    return readFileSync(join(root, "VERSION"), "utf8");
  } catch {}
  const git = (...args: string[]) => execFileSync("git", args, { cwd: root, encoding: "utf8", timeout: 5000, stdio: ["ignore", "pipe", "ignore"] });
  try {
    return git("describe", "--tags", "--always", "--dirty") + git("log", "-1", "--format=%cI%n%H") + git("rev-parse", "--abbrev-ref", "HEAD");
  } catch {
    return "";
  }
}

const [name, date, commit, branch] = read().split("\n").map((l) => l.trim());
const commitAt = Date.parse(date ?? "");

export const serverVersion = {
  name: name || null,
  commitAt: Number.isFinite(commitAt) ? commitAt : null,
  startedAt: Date.now(),
};

export type UpdateState = { state: "current" | "outdated" | "unknown" | "off"; missing?: number; branch?: string };

/** Counts the commits of the followed branch that this server lacks. A branch GitHub does not know falls back to master. */
export async function compareWithGitHub(commit: string | undefined, branch: string | undefined, get: typeof fetch = fetch): Promise<UpdateState> {
  if (!/^[0-9a-f]{40,64}$/.test(commit ?? "")) return { state: "unknown" };
  const followed = branch && branch !== "HEAD" && branch !== "master" ? [branch, "master"] : ["master"];
  for (const b of followed) {
    try {
      // The second page leaves out the file list, which can be large.
      const r = await get(`https://api.github.com/repos/${REPO}/compare/${commit}...${encodeURIComponent(b)}?per_page=1&page=2`, {
        headers: { accept: "application/vnd.github+json", "user-agent": "excalibash" },
        signal: AbortSignal.timeout(5000),
      });
      if (r.status === 404) {
        await r.body?.cancel();
        continue;
      }
      const missing = r.ok ? ((await r.json()) as { ahead_by?: unknown }).ahead_by : undefined;
      if (!Number.isSafeInteger(missing) || (missing as number) < 0) return { state: "unknown" };
      return missing ? { state: "outdated", missing: missing as number, branch: b } : { state: "current", branch: b };
    } catch {
      return { state: "unknown" };
    }
  }
  return { state: "unknown" };
}

let cached: { until: number; result: Promise<UpdateState> } | null = null;

/** Asked only when an admin opens the administration; the answer is kept, GitHub limits anonymous requests. */
export function updateState(): Promise<UpdateState> {
  if (!config.updateCheck) return Promise.resolve({ state: "off" });
  if (cached && cached.until > Date.now()) return cached.result;
  const entry = { until: Date.now() + OK_MS, result: compareWithGitHub(commit, branch) };
  cached = entry;
  void entry.result.then((r) => {
    if (r.state === "unknown") entry.until = Date.now() + RETRY_MS;
  });
  return entry.result;
}

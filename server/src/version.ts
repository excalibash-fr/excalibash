import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join } from "node:path";

const root = join(import.meta.dirname, "..", "..");

/** `git describe` then the commit date: written in the Docker image, asked to git when running from the sources. */
function read(): string {
  try {
    return readFileSync(join(root, "VERSION"), "utf8");
  } catch {}
  const git = (...args: string[]) => execFileSync("git", args, { cwd: root, encoding: "utf8", timeout: 5000, stdio: ["ignore", "pipe", "ignore"] });
  try {
    return git("describe", "--tags", "--always", "--dirty") + git("log", "-1", "--format=%cI");
  } catch {
    return "";
  }
}

const [name, date] = read().split("\n").map((l) => l.trim());
const commitAt = Date.parse(date ?? "");

export const serverVersion = {
  name: name || null,
  commitAt: Number.isFinite(commitAt) ? commitAt : null,
  startedAt: Date.now(),
};

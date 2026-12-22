// The scripts a machine runs (install, pair, update, uninstall), for real, in a throwaway HOME: signed
// updates only, never an older version, nothing left behind. Needs Go. Run: npx tsx@4 tests/install.mts
import { execFileSync, spawnSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawn } from "node:child_process";
import { installPaths, installScript, uninstallScript, updateScript } from "../server/src/install.ts";
import { pairScriptWindows, uninstallScriptWindows } from "../server/src/installWindows.ts";

const ROOT = new URL("..", import.meta.url).pathname;
const T = mkdtempSync(join(tmpdir(), "excalibash-install-"));
let failures = 0;
const ok = (cond: unknown, msg: string) => {
  console.log(`${cond ? "✔" : "✘"} ${msg}`);
  if (!cond) failures++;
};

const go = (args: string[]) => execFileSync("go", args, { cwd: join(ROOT, "agent"), env: { ...process.env, CGO_ENABLED: "0" }, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
const platform = `${go(["env", "GOOS"])}-${go(["env", "GOARCH"])}`;
const signer = join(T, "sign");
go(["build", "-o", signer, "./cmd/excalibash-sign"]);
const keyFile = join(T, "release.key");
const pub = execFileSync(signer, ["keygen", "--out", keyFile], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
const build = (version: string, key = pub) => {
  const dir = join(T, `v${version}${key ? "" : "-nokey"}`);
  mkdirSync(dir);
  const ld = `-s -w -X main.version=${version} -X main.updatePubKey=${key} -X 'main.releaseMark=excalibash-release|${version}|${key}|'`;
  go(["build", "-trimpath", "-ldflags", ld, "-o", join(dir, `excalibash-agent-${platform}`), "."]);
  if (key) execFileSync(signer, ["sign", "--key", keyFile, "--dist", dir, "--version", version]);
  return dir;
};
const v1 = build("1.0.0");
const v2 = build("2.0.0");
const v3 = build("3.0.0", "");

// What the instance publishes: a directory, changed by each scenario.
let published = v2;
const server = createServer((req, res) => {
  const f = join(published, decodeURIComponent(req.url!.split("/").pop()!));
  if (!req.url!.startsWith("/downloads/") || !existsSync(f)) return void res.writeHead(404).end();
  res.end(readFileSync(f));
});
await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
const url = `http://127.0.0.1:${(server.address() as { port: number }).port}`;

// No systemd nor crontab of the real machine: stubs come first in the PATH.
const stubs = join(T, "stubs");
mkdirSync(stubs);
for (const n of ["systemctl", "crontab", "pkill", "loginctl"]) writeFileSync(join(stubs, n), "#!/bin/sh\nexit 1\n", { mode: 0o755 });

let homes = 0;
const newHome = (agent?: string) => {
  const home = join(T, `home${homes++}`);
  mkdirSync(join(home, ".local/bin"), { recursive: true });
  if (agent) copyFileSync(join(agent, `excalibash-agent-${platform}`), join(home, ".local/bin/excalibash-agent"));
  return home;
};
const bin = (home: string) => join(home, ".local/bin/excalibash-agent");
const run = (script: string, home: string, env: Record<string, string> = {}) =>
  new Promise<{ code: number | null; out: string }>((resolve) => {
    const p = spawn("sh", ["-s"], { env: { PATH: `${stubs}:${process.env.PATH}`, HOME: home, ...env } });
    let out = "";
    p.stdout.on("data", (d) => (out += d));
    p.stderr.on("data", (d) => (out += d));
    p.on("close", (code) => resolve({ code, out }));
    p.stdin.on("error", () => {});
    p.stdin.end(script);
  });
const version = (home: string) => spawnSync(bin(home), ["--version"], { encoding: "utf8" }).stdout.trim();

try {
  const update = updateScript(url, null);

  let home = newHome(v1);
  let r = await run(update, home);
  ok(r.code === 0 && version(home) === "2.0.0" && r.out.includes("signature vérifiée"), "mise à jour signée installée par l'agent en place");
  r = await run(update, home);
  ok(r.code === 0 && r.out.includes("déjà à jour"), "déjà à jour : rien ne change");

  published = v1;
  r = await run(update, home);
  ok(r.code !== 0 && version(home) === "2.0.0", "version plus ancienne refusée");

  published = v3;
  r = await run(update, home);
  ok(r.code !== 0 && version(home) === "2.0.0", "fichier non signé refusé par un agent qui a une clé");
  r = await run(update, home, { EXCALIBASH_UNSIGNED: "1" });
  ok(r.code === 0 && version(home) === "3.0.0" && r.out.includes("non vérifiée"), "EXCALIBASH_UNSIGNED=1 : accepté, avec un avertissement");

  const forged = join(T, "forged");
  mkdirSync(forged);
  for (const f of readdirSync(v2)) copyFileSync(join(v2, f), join(forged, f));
  writeFileSync(join(forged, `excalibash-agent-${platform}`), "#!/bin/sh\necho 9.9.9\n");
  published = forged;
  home = newHome(v1);
  r = await run(update, home);
  ok(r.code !== 0 && version(home) === "1.0.0", "programme remplacé à côté d'un vrai manifeste : refusé");

  published = v2;
  home = newHome(v3);
  r = await run(update, home);
  ok(r.code === 0 && version(home) === "2.0.0" && r.out.includes("non vérifiée"), "agent sans clé : mis à jour comme avant, avec un avertissement");
  ok(readdirSync(join(home, ".local/bin")).filter((f) => /excalibash-agent\.[A-Za-z0-9]{6}$/.test(f)).length === 0, "aucun fichier temporaire laissé");

  // A connection cut halfway must not run half a script.
  home = newHome(v1);
  mkdirSync(join(home, ".config/excalibash"), { recursive: true });
  const un = uninstallScript();
  let ran = 0;
  for (const part of [0.3, 0.6, 0.9, 0.99]) {
    await run(un.slice(0, Math.floor(un.length * part)), home);
    if (!existsSync(bin(home))) ran++;
  }
  ok(ran === 0, "script coupé en route : rien n'est exécuté");

  mkdirSync(join(home, "xdg/excalibash"), { recursive: true });
  writeFileSync(join(home, "xdg/excalibash/agent.json"), "{}");
  writeFileSync(join(home, ".local/bin/.excalibash-agent.old"), "x");
  r = await run(un, home, { XDG_CONFIG_HOME: join(home, "xdg") });
  ok(
    r.code === 0 && !existsSync(join(home, "xdg/excalibash")) && !existsSync(join(home, ".config/excalibash")) && readdirSync(join(home, ".local/bin")).length === 0,
    "désinstallation : programme, ancienne version et clé retirés, XDG_CONFIG_HOME compris",
  );

  // Root: the folder check alone (these tests do not run as root).
  const check = (dir: string) => run(`set -eu\n${installPaths.split('if [ "$(id -u)"')[0]}root_only "${dir}"\necho OK`, T);
  ok((await check("/usr/bin")).out.trim() === "OK", "installation par root : dossier de root accepté");
  if (process.getuid!() !== 0) ok((await check(newHome())).code !== 0, "installation par root : dossier d'un autre compte refusé");
  ok(installPaths.includes("HOME=~root") && installScript(url, null).includes(installPaths), "installation par root : jamais dans le HOME de l'appelant");

  const win = pairScriptWindows(url, "ABC234", null);
  ok(win.indexOf("Test-Trusted $Data") > 0 && win.indexOf("Test-Trusted $Data") < win.indexOf("--pair-only"), "Windows : propriétaire du dossier vérifié avant d'y écrire la clé (non exécuté ici)");
  ok(uninstallScriptWindows().includes("-not (Test-Trusted $Data)"), "Windows : désinstallation, dossier d'un autre compte jamais suivi (non exécuté ici)");
} finally {
  server.close();
  rmSync(T, { recursive: true, force: true });
}
console.log(failures ? `\n${failures} ÉCHEC(S)` : "\nTOUT EST OK");
process.exit(failures ? 1 : 0);

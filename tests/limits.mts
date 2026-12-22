// What strangers and members can do to the server and to other accounts: saturation, invites, hidden
// emails, sign-ups, sessions. Starts its own servers (LIMITS_PORT and the four ports after it).
// The server never reads what clients encrypt: random bytes stand for keys here.
// Run: npx tsx@4 tests/limits.mts
import { spawn, type ChildProcess } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { mkdtempSync, rmSync, statSync } from "node:fs";
import { request } from "node:http";
import { connect } from "node:net";
import { DatabaseSync } from "node:sqlite";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { connect as tlsConnect } from "node:tls";
import { gzipSync } from "node:zlib";
import WebSocket from "../server/node_modules/ws/index.js";
import { solveChallenge } from "../web/src/pow.ts";

const ROOT = new URL("..", import.meta.url).pathname;
const PORT = Number(process.env.LIMITS_PORT ?? 6780);
const TLS_PORT = PORT + 2;
const BASE = `http://127.0.0.1:${PORT}`;
const DATA = mkdtempSync(join(tmpdir(), "excalibash-limits-"));
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const rnd = (n = 24) => randomBytes(n).toString("base64url");

let failures = 0;
const ok = (cond: unknown, msg: string) => {
  console.log(`${cond ? "✔" : "✘"} ${msg}`);
  if (!cond) failures++;
};
async function until(cond: () => unknown, ms = 8000): Promise<boolean> {
  for (const end = Date.now() + ms; Date.now() < end; await sleep(50)) if (await cond()) return true;
  return false;
}

let log = "";
const logOf = new Map<ChildProcess, string>();
const children: ChildProcess[] = [];
function start(env: Record<string, string>): ChildProcess {
  const p = spawn(process.execPath, ["--disable-warning=ExperimentalWarning", join(ROOT, "server/src/index.ts")], {
    env: { ...process.env, HOST: "127.0.0.1", SMTP_TRANSPORT: "log", UPDATE_CHECK: "off", ...env },
    stdio: ["ignore", "pipe", "pipe"],
  });
  for (const s of [p.stdout!, p.stderr!]) s.on("data", (d) => ((log += d), logOf.set(p, (logOf.get(p) ?? "") + d)));
  children.push(p);
  return p;
}

let ip = 0;
/** Each call comes from a new address unless told otherwise (loopback is a trusted proxy). */
async function api(method: string, path: string, body?: unknown, o: { cookie?: string; headers?: Record<string, string> } = {}) {
  const headers = { "x-forwarded-for": `203.0.113.${++ip % 250}`, ...(body !== undefined ? { "content-type": "application/json" } : {}), ...(o.cookie ? { cookie: o.cookie } : {}), ...o.headers };
  const r = await fetch(`${BASE}/api${path}`, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  return { status: r.status, body: (await r.json().catch(() => ({}))) as any, cookie: r.headers.get("set-cookie")?.split(";")[0] ?? "" };
}
const codes = (email: string) => log.split("\n").filter((l) => l.startsWith(`[mail] to=${email} subject=Ton code`)).map((l) => l.match(/code=(\d{6})/)![1]!);

type U = { id: string; email: string; name: string; cookie: string; authKey: string };
async function signUp(name: string, email: string, extra: object = {}) {
  const u = { id: rnd(12), email, name, authKey: rnd(32), nameAuthKey: rnd(32) };
  const pow = await solveChallenge((await api("GET", "/auth/challenge")).body);
  const r = await api("POST", "/auth/register", {
    pow, website: "", id: u.id, email, name, salt: rnd(16), authKey: u.authKey, publicKey: rnd(32), encPrivateKey: rnd(60), recoveryEncPrivateKey: rnd(60), recoveryAuth: rnd(32),
    nameSalt: rnd(16), nameAuthKey: u.nameAuthKey, nameEncPrivateKey: rnd(60), ...extra,
  });
  return { ...u, r };
}
async function register(name: string, extra: object = {}): Promise<U & { nameAuthKey: string }> {
  const u = await signUp(name, `${name.toLowerCase()}@test.local`, extra);
  await until(() => codes(u.email).length);
  const v = await api("POST", "/auth/verify", { email: u.email, code: codes(u.email).at(-1), authKey: u.authKey });
  if (v.status !== 200) throw new Error(`${name}: ${JSON.stringify([u.r.body, v.body])}`);
  return { ...u, cookie: v.cookie };
}
const socket = (u: U, board: string) =>
  new Promise<WebSocket & { got: any[]; code?: number }>((res, rej) => {
    const ws = Object.assign(new WebSocket(`ws://127.0.0.1:${PORT}/ws?board=${board}`, { headers: { cookie: u.cookie } }), { got: [] as any[], code: undefined as number | undefined });
    ws.on("message", (m) => ws.got.push(JSON.parse(m.toString())));
    ws.on("close", (c) => (ws.code = c));
    ws.on("open", () => res(ws));
    ws.on("error", rej);
  });
/** A request written by hand; resolves with what came back and how long the connection lasted. */
const raw = (s: ReturnType<typeof connect>, hello: string) =>
  new Promise<{ ms: number; text: string }>((res) => {
    const t = Date.now();
    let text = "";
    s.on("data", (d) => (text += d));
    s.on("error", () => {});
    s.on("close", () => res({ ms: Date.now() - t, text }));
    if (hello) s.write(hello);
    setTimeout(() => s.destroy(), 60_000).unref();
  });

try {
  const main = start({ TLS: "off", DATA_DIR: join(DATA, "a"), PORT: String(PORT), PROXY_PORT: String(PORT + 1), SETUP_CODE: "court" });
  start({ TLS: "auto", DATA_DIR: join(DATA, "b"), PORT: String(TLS_PORT), PROXY_PORT: String(TLS_PORT + 1), TRUST_PROXY: "true" });
  if (!(await until(() => fetch(`${BASE}/healthz`).then((r) => r.ok, () => false), 15_000))) throw new Error(log);
  await until(() => log.includes(`https://127.0.0.1:${TLS_PORT}`));

  // Connections that never finish what they say (takes under a minute, meanwhile the rest runs).
  const half = "GET / HTTP/1.1\r\nHost: x\r\nX-A: ";
  const slow = Promise.all([
    raw(connect(TLS_PORT, "127.0.0.1"), half),
    raw(tlsConnect({ port: TLS_PORT, host: "127.0.0.1", rejectUnauthorized: false }) as any, half),
    raw(tlsConnect({ port: TLS_PORT, host: "127.0.0.1", rejectUnauthorized: false }) as any, ""),
    raw(connect(TLS_PORT, "127.0.0.1"), "\x16\x03\x01"),
    raw(connect(TLS_PORT, "127.0.0.1"), ""),
  ]);

  const modes = ["", "-wal", "-shm"].map((s) => statSync(join(DATA, "a", "excalibash.db" + s)).mode & 0o777);
  ok(modes.every((m) => m === 0o600), "base de données lisible par le compte du serveur seulement");

  // ---- Accounts
  ok(/SETUP_CODE trop court/.test(log), "SETUP_CODE trop court : ignoré, avec un avertissement");
  const setupCode = logOf.get(main)!.match(/Code d'installation[^:]*: ([A-Z0-9-]{9})\n/)![1];
  const alice = await register("Alice", { setupCode });
  const invite = async () => new URL((await api("POST", "/admin/invites", {}, alice)).body.url).searchParams.get("invite")!;
  const token = await invite();
  const race = await Promise.all([1, 2, 3, 4, 5].map((n) => signUp(`Course${n}`, `course${n}@test.local`, { invite: token })));
  ok(race.filter((x) => x.r.status === 200).length === 1 && race.filter((x) => x.r.status === 403).length === 4, "une invitation utilisée cinq fois en même temps : un seul compte");
  const winner = race.find((x) => x.r.status === 200)!;
  await api("DELETE", `/admin/users/${winner.id}`, undefined, alice);
  ok((await signUp("Encore", "encore@test.local", { invite: token })).r.status === 403, "le compte supprimé ne libère pas son invitation");
  ok((await api("GET", "/admin", undefined, alice)).body.invites[0].usedBy === "un compte supprimé", "l'administration la montre utilisée");
  ok((await api("GET", "/admin/update", undefined, alice)).body.state === "off" && (await api("GET", "/admin/update")).status === 401, "vérification de version : coupée par UPDATE_CHECK=off, réservée aux admins");

  await api("PATCH", "/admin/settings", { registrationOpen: true }, alice);
  const squat = await signUp("Pirate", "victime@test.local");
  const victim = await signUp("Victime", "victime@test.local");
  ok(squat.r.status === 200 && victim.r.status === 200, "une adresse prise par un inconnu reste utilisable par son propriétaire");
  const last = codes("victime@test.local").at(-1);
  ok((await api("POST", "/auth/verify", { email: "victime@test.local", code: last, authKey: squat.authKey })).status === 400, "le code reçu ne valide pas le compte de l'inconnu");
  ok((await api("POST", "/auth/verify", { email: "victime@test.local", code: last })).status === 400, "le code seul ne suffit pas");
  ok((await api("POST", "/auth/verify", { email: "victime@test.local", code: last, authKey: victim.authKey })).body.user?.id === victim.id, "avec son mot de passe, le propriétaire valide son compte");

  const bob = await register("Bob");
  const eve = await register("Eve");
  const board = rnd(12);
  await api("POST", "/items", { id: board, kind: "board", encName: rnd(), ownerKey: rnd(), board: {} }, eve);
  ok((await api("PUT", `/items/${board}/grants/${bob.id}`, { role: "viewer", wrappedKey: "AAAA" }, eve)).status === 200, "Eve partage avec Bob, trouvé par son nom");
  const machine = rnd(12);
  await api("POST", "/machines", { id: machine, encName: rnd(), encPub: rnd(), encAuth: rnd() }, eve);
  await api("PUT", `/machines/${machine}/shares/${bob.id}`, { sealed: rnd() }, eve);
  const seen = await Promise.all([`/items/${board}/grants`, `/items/${board}/rotation`, `/machines/${machine}/shares`, "/auth/lookup?q=bob"].map((p) => api("GET", p, undefined, eve)));
  ok(seen.every((r) => r.status === 200 && !JSON.stringify(r.body).includes("bob@test.local")), "partager ne révèle pas l'email caché (partages, rotation, machine, recherche)");
  ok((await api("GET", "/auth/lookup?q=bob@test.local", undefined, eve)).status === 404, "ni ne permet de le confirmer");
  await api("PUT", "/account/visibility", { findableName: true, findableEmail: true }, bob);
  await api("GET", "/auth/lookup?q=bob@test.local", undefined, eve);
  await api("PUT", "/account/visibility", { findableName: true, findableEmail: false }, bob);
  ok(JSON.stringify((await api("GET", `/items/${board}/grants`, undefined, eve)).body).includes("bob@test.local"), "qui l'a trouvé par son email continue de le voir");

  const before = log.split("[mail] to=bob@test.local").length;
  for (let i = 0; i < 40; i++) {
    await api("DELETE", `/machines/${machine}/shares/${bob.id}`, undefined, eve);
    await api("PUT", `/machines/${machine}/shares/${bob.id}`, { sealed: rnd() }, eve);
  }
  const sent = log.split("[mail] to=bob@test.local").length - before;
  ok(sent > 0 && sent <= 20, `partager en boucle : ${sent} emails au plus, pas 40`);
  const odd = (await api("PATCH", "/auth/me", { name: "Eve\r\nBcc: x\u202egpj" }, eve)).body.user.name;
  ok(!/[\r\n\u202e]/.test(odd), "un nom ne porte ni retour à la ligne ni inversion de sens");
  const mark = await register("Marc");
  await api("PATCH", "/auth/me", { name: "marc" }, eve);
  ok((await api("POST", "/auth/login", { email: "Marc", authKey: mark.nameAuthKey })).status === 200, "prendre le nom de quelqu'un ne casse pas sa connexion par nom");
  for (let i = 0; i < 8; i++) await api("POST", "/auth/login", { email: "Marc", authKey: rnd() });
  ok((await api("POST", "/auth/login", { email: "Marc", authKey: rnd() })).status === 429, "trop d'essais sur un nom : freinés");
  ok((await api("POST", "/auth/login", { email: "marc@test.local", authKey: rnd() })).status === 401, "l'email qui va avec ce nom n'est pas trahi par le blocage");

  // ---- Sessions
  const own = rnd(12);
  await api("POST", "/items", { id: own, kind: "board", encName: rnd(), ownerKey: rnd(), board: {} }, mark);
  const live = await socket(mark, own);
  const db = new DatabaseSync(join(DATA, "a", "excalibash.db"));
  db.exec("PRAGMA busy_timeout = 5000");
  db.prepare("UPDATE sessions SET expires_at = 1 WHERE token_hash = ?").run(createHash("sha256").update(mark.cookie.split("=")[1]!).digest("hex"));

  // ---- Very large trees
  const root = rnd(12);
  await api("POST", "/items", { id: root, kind: "folder", encName: rnd(), ownerKey: rnd() }, eve);
  await api("PUT", `/items/${root}/grants/${bob.id}`, { role: "editor", wrappedKey: rnd() }, eve);
  const add = db.prepare("INSERT INTO items (id, kind, parent_id, owner_id, created_by, enc_name, key_wrap, created_at, updated_at) VALUES (?, 'folder', ?, ?, ?, 'x', 'x', 1, 1)");
  const fill = (n: number) => {
    db.exec("BEGIN");
    for (let i = 0; i < n; i++) add.run(rnd(12), root, eve.id, bob.id);
    db.exec("COMMIT");
  };
  fill(33_000);
  const rot = await api("GET", `/items/${root}/rotation`, undefined, eve);
  ok(rot.status === 200 && rot.body.items.length === 33_001, "33 000 éléments : la rotation se prépare");
  const revoke = await api("POST", `/items/${root}/revoke`, {
    userId: bob.id, snapshotAt: rot.body.snapshotAt, boards: [], terminals: [], webs: [],
    items: rot.body.items.map((i: any) => ({ id: i.id, encName: "AAAA", keyWrap: "AAAA" })), grants: [{ itemId: root, userId: eve.id, wrappedKey: rnd() }],
  }, eve);
  ok(revoke.status === 200 && (await api("GET", `/items/${root}/grants`, undefined, bob)).status === 404, "33 000 éléments : l'accès de Bob est retiré");
  await api("PUT", `/items/${root}/grants/${bob.id}`, { role: "editor", wrappedKey: rnd() }, eve);
  fill(17_000);
  ok((await api("POST", "/items", { id: rnd(12), kind: "folder", parentId: root, encName: rnd(), keyWrap: rnd() }, bob)).status === 400, "50 000 éléments : un éditeur ne peut plus en ajouter");
  ok((await api("POST", `/items/${root}/transfer`, { userId: bob.id }, eve)).status === 200, "50 000 éléments : le dossier se donne");
  ok((await api("DELETE", `/items/${root}`, undefined, bob)).status === 200, "50 000 éléments : le dossier va à la corbeille");

  // ---- Large bodies and frames
  const big = JSON.stringify({ x: "A".repeat(3 * 1024 * 1024) });
  const post = (path: string, body: any, headers: Record<string, string> = {}, method = "POST") =>
    fetch(`${BASE}/api${path}`, { method, headers: { "content-type": "application/json", cookie: eve.cookie, ...headers }, body }).then((r) => r.status, () => 0);
  ok((await post("/nimporte", big)) === 413 && (await post(`/items/${board}`, big, {}, "PATCH")) === 413, "gros contenu refusé hors des routes qui en ont besoin");
  ok((await post("/library", JSON.stringify({ encLibrary: "A".repeat(3 * 1024 * 1024) }), {}, "PUT")) === 200, "la bibliothèque accepte encore 3 Mo");
  ok((await post("/items", gzipSync(big), { "content-encoding": "gzip" })) === 415, "contenu compressé refusé");
  const held = Array.from({ length: 3 }, () => {
    const r = request(`${BASE}/api/items`, { method: "POST", headers: { "content-type": "application/json", "content-length": String(90 * 1024 * 1024), cookie: eve.cookie } });
    r.on("error", () => {});
    r.write("{");
    return { r, status: new Promise<number>((res) => r.on("response", (m) => (m.resume(), res(m.statusCode!)))) };
  });
  ok((await Promise.race([held[2]!.status, sleep(3000)])) === 503, "trop de gros envois en même temps : le troisième attend");
  for (const h of held) h.r.destroy();
  const viewer = await socket(bob, board);
  viewer.send(JSON.stringify({ t: "pointer", c: "A".repeat(1024 * 1024) }));
  // 1006: the connection was cut before the client could read the 1009.
  ok((await until(() => viewer.code)) && [1009, 1006].includes(viewer.code!) && (await fetch(`${BASE}/healthz`)).ok, "un lecteur ne peut pas envoyer de gros messages");
  const { body: link } = await api("POST", `/items/${board}/links`, { epoch: 0, publicId: randomBytes(8).toString("hex"), wrappedKey: rnd() }, eve).then(async (r) =>
    r.status === 409 ? api("POST", `/items/${board}/links`, { epoch: 1, publicId: randomBytes(8).toString("hex"), wrappedKey: rnd() }, eve) : r);
  const pub = await api("GET", `/public/${link.token}`);
  ok(pub.status === 200 && pub.body.boardId === board && Array.isArray(pub.body.elements) && typeof pub.body.files === "object", "lien public : même réponse qu'avant");

  // ---- Machine output
  const agentToken = (await api("POST", `/machines/${machine}/token`, {}, eve)).body.token;
  const agent = new WebSocket(`ws://127.0.0.1:${PORT}/agent`, { headers: { authorization: `Bearer ${agentToken}` } });
  await new Promise((r) => agent.on("open", r));
  agent.send(JSON.stringify({ t: "hello", sessions: [], caps: [] }));
  const ed = await socket(eve, board);
  const term = rnd(12);
  ed.send(JSON.stringify({ t: "term.create", reqId: 1, id: term, machineId: machine, cols: 80, rows: 24, keyForBoard: rnd(), keyForAgent: rnd(), encLabel: rnd() }));
  await until(() => ed.got.some((m) => m.t === "term.created"));
  agent.send(JSON.stringify({ t: "opened", id: term }));
  agent.send(JSON.stringify({ t: "output", id: term, gen: "g", seq: 1, d: "A".repeat(20 * 1024 * 1024) }));
  agent.send(JSON.stringify({ t: "output", id: term, gen: "g", seq: 2, d: "petit" }));
  await until(() => ed.got.some((m) => m.t === "term.data"));
  ed.send(JSON.stringify({ t: "term.sub", id: term }));
  await until(() => ed.got.some((m) => m.t === "term.replay"));
  ok(ed.got.find((m) => m.t === "term.replay")?.chunks.map((c: any) => c.d).join() === "petit", "une sortie de 20 Mo d'un bloc n'est ni gardée ni relayée");

  // ---- Addresses
  const flood = await Promise.all(Array.from({ length: 40 }, (_, i) => api("GET", "/auth/challenge", undefined, { headers: { "x-forwarded-for": "z".repeat(5000) + i } })));
  ok(flood.filter((r) => r.status === 429).length >= 10, "une fausse adresse ne crée pas de compteur neuf");
  const lines = log.split("event=tunnel_denied ").length;
  await Promise.all(Array.from({ length: 700 }, () => fetch(`http://127.0.0.1:${PORT + 1}/eb-proxy/req/${rnd(12)}`, { method: "POST" }).then((r) => r.arrayBuffer())));
  await sleep(200);
  ok(log.split("event=tunnel_denied ").length - lines <= 300 && log.includes("event=tunnel_denied_burst"), "700 refus de tunnel : 300 lignes de journal au plus, et une alerte");
  ok(!/\bat .*\.ts:\d+/.test(log), "aucune erreur inattendue dans le journal du serveur");

  ok(await until(() => live.code === 4001, 35_000), "session expirée : le tableau ouvert est fermé");
  const [clear, tls, quiet, shake, mute] = await slow;
  ok(clear.ms < 50_000 && /^HTTP\/1\.1 408/.test(clear.text), `HTTPS : requête en clair jamais finie, coupée (${Math.round(clear.ms / 1000)} s)`);
  ok(tls.ms < 50_000 && /^HTTP\/1\.1 408/.test(tls.text), `HTTPS : requête chiffrée jamais finie, coupée (${Math.round(tls.ms / 1000)} s)`);
  ok(quiet.ms < 50_000, `HTTPS : connexion chiffrée muette, coupée (${Math.round(quiet.ms / 1000)} s)`);
  ok(shake.ms < 25_000, `HTTPS : négociation jamais finie, coupée (${Math.round(shake.ms / 1000)} s)`);
  ok(mute.ms < 15_000, `connexion muette, coupée (${Math.round(mute.ms / 1000)} s)`);
} catch (e) {
  console.error(e);
  console.error(log.split("\n").slice(-30).join("\n"));
  failures++;
} finally {
  for (const p of children) p.kill();
  await sleep(700);
  rmSync(DATA, { recursive: true, force: true });
}
console.log(failures ? `${failures} ÉCHEC(S)` : "TOUT EST OK");
process.exit(failures ? 1 : 0);

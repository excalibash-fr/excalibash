// Who keeps a way into a shell when rights change: member removed, account deleted, agent offline
// during a key rotation, server lying about folders, sessions and keys. Real server, agent and web code.
// Starts its own server (SHELL_PORT, SHELL_PROXY_PORT). Run: npx tsx@4 tests/shell-access.mts
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { connect, createServer as createTcpServer, type Socket } from "node:net";
import { DatabaseSync } from "node:sqlite";
import { tmpdir } from "node:os";
import { join } from "node:path";
import WebSocket from "../server/node_modules/ws/index.js";
import * as c from "../web/src/crypto.ts";
import * as lib from "../web/src/library.tsx";
import * as vault from "../web/src/vault.ts";
import { solveChallenge } from "../web/src/pow.ts";

const ROOT = new URL("..", import.meta.url).pathname;
const PORT = Number(process.env.SHELL_PORT ?? 6787);
const PROXY_PORT = Number(process.env.SHELL_PROXY_PORT ?? 6788);
const BASE = `http://127.0.0.1:${PORT}`;
const DATA = mkdtempSync(join(tmpdir(), "excalibash-shell-"));
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

let failures = 0;
const ok = (cond: unknown, msg: string) => {
  console.log(`${cond ? "✔" : "✘"} ${msg}`);
  if (!cond) failures++;
};
async function until(cond: () => unknown, ms = 8000): Promise<boolean> {
  for (const end = Date.now() + ms; Date.now() < end; await sleep(50)) if (await cond()) return true;
  return false;
}

// The links a browser made are remembered in localStorage.
const store = new Map<string, string>();
Object.defineProperty(globalThis, "localStorage", {
  configurable: true,
  value: { getItem: (k: string) => store.get(k) ?? null, setItem: (k: string, v: string) => void store.set(k, v), removeItem: (k: string) => void store.delete(k) },
});

// The web code calls relative URLs; `tamper` plays a server that lies in its answers.
const realFetch = globalThis.fetch;
let cookie = "";
let tamper: ((path: string, body: any) => unknown) | null = null;
const sent: { method: string; path: string; body: any }[] = [];
globalThis.fetch = (async (url: string, init: any = {}) => {
  sent.push({ method: init.method ?? "GET", path: url, body: init.body ? JSON.parse(init.body) : undefined });
  const r = await realFetch(BASE + url, { ...init, headers: { ...(init.headers ?? {}), cookie } });
  const sc = r.headers.get("set-cookie");
  if (sc) cookie = sc.split(";")[0]!;
  if (!tamper || !r.ok) return r;
  const body = await r.json();
  return new Response(JSON.stringify(tamper(url, body) ?? body), { status: r.status, headers: { "content-type": "application/json" } });
}) as any;

async function api(method: string, path: string, body?: unknown) {
  const r = await fetch(`/api${path}`, { method, headers: body ? { "content-type": "application/json" } : {}, body: body ? JSON.stringify(body) : undefined } as any);
  return { status: r.status, body: (await r.json().catch(() => ({}))) as any };
}

let serverLog = "";
async function startServer() {
  const p = spawn(process.execPath, ["--disable-warning=ExperimentalWarning", join(ROOT, "server/src/index.ts")], {
    env: { ...process.env, HOST: "127.0.0.1", TLS: "off", SMTP_TRANSPORT: "log", DATA_DIR: DATA, PORT: String(PORT), PROXY_PORT: String(PROXY_PORT) },
    stdio: ["ignore", "pipe", "pipe"],
  });
  p.stdout.on("data", (d) => (serverLog += d));
  p.stderr.on("data", (d) => (serverLog += d));
  if (!(await until(() => realFetch(`${BASE}/api/config`).then((r) => r.ok, () => false)))) throw new Error(`serveur non démarré\n${serverLog}`);
  return p;
}
const stop = (p: ReturnType<typeof spawn>) => new Promise((r) => (p.on("exit", r), p.kill()));

// The agent reaches the server through this relay, which can cut it off without stopping its shells.
const links = new Set<Socket>();
let linkUp = true;
const relay = createTcpServer((a) => {
  if (!linkUp) return void a.destroy();
  const b = connect(PORT, "127.0.0.1");
  for (const s of [a, b]) {
    links.add(s);
    s.on("error", () => {});
    s.on("close", () => (links.delete(s), a.destroy(), b.destroy()));
  }
  a.pipe(b).pipe(a);
});
const cut = () => {
  linkUp = false;
  for (const s of links) s.destroy();
};

type U = { user: any; keys: c.KeyPair; cookie: string };
async function as<T>(u: U, fn: () => Promise<T>): Promise<T> {
  cookie = u.cookie;
  return fn();
}
async function register(name: string, extra: object): Promise<U> {
  cookie = "";
  const id = c.randomId();
  const salt = c.toB64(c.randomBytes(16));
  const { authKey, masterKey } = await c.deriveAccountKeys(`${name}-password-1`, salt);
  const kp = await c.generateKeyPair();
  const rec = await c.recoveryKeys(c.randomBytes(32));
  const email = `${name.toLowerCase()}@test.local`;
  const r = await api("POST", "/auth/register", {
    pow: await solveChallenge((await api("GET", "/auth/challenge")).body), website: "",
    id, email, name, salt, authKey, ...extra,
    publicKey: c.toB64(kp.pub),
    encPrivateKey: await c.box(masterKey, kp.pkcs8, c.AAD.priv(id)),
    recoveryEncPrivateKey: await c.box(rec.recoveryEnc, kp.pkcs8, c.AAD.priv(id)),
    recoveryAuth: rec.recoveryAuth,
  });
  if (r.status !== 200) throw new Error(`register ${name}: ${JSON.stringify(r.body)}`);
  let user = r.body.user;
  if (r.body.needsVerification) {
    const line = () => serverLog.split("\n").filter((l) => l.startsWith(`[mail] to=${email} `)).at(-1);
    await until(line);
    user = (await api("POST", "/auth/verify", { email, authKey, code: line()!.match(/code=(\d{6})/)![1] })).body.user;
  }
  return { user, keys: { priv: await c.importPrivateKey(kp.pkcs8), pub: kp.pub }, cookie };
}

async function ctx(u: U) {
  return as(u, async () => {
    const r = (await api("GET", "/tree")).body;
    return { user: u.user, keys: u.keys, nodes: await lib.decryptTree(u.user, u.keys, r.items, r.grants) };
  });
}
const create = async (u: U, kind: "folder" | "board", parent: string | null, name: string, content?: any) => {
  const x = await ctx(u);
  return as(u, () => lib.createItem(x, kind, parent, name, content));
};
const share = async (u: U, id: string, to: U) => {
  const x = await ctx(u);
  await as(u, () => lib.shareItem(x, id, { id: to.user.id, name: to.user.name, email: to.user.email, publicKey: c.toB64(to.keys.pub) }, "editor"));
};
const revoke = async (u: U, id: string, who: U) => {
  const x = await ctx(u);
  return as(u, () => lib.revokeAccess(x, id, who.user.id));
};
const keyOf = async (u: U, id: string) => (await ctx(u)).nodes.get(id)!.key!;

/** A live board: every message kept in order. */
async function board(u: U, id: string) {
  const ws = new WebSocket(`${BASE.replace("http", "ws")}/ws?board=${id}`, { headers: { cookie: u.cookie } });
  const log: any[] = [];
  ws.on("message", (raw: any) => log.push(JSON.parse(raw.toString())));
  ws.on("error", () => {});
  if (!(await until(() => log.some((m) => m.t === "init")))) throw new Error("pas d'init");
  const status = (t: string) => log.filter((m) => m.t === "term" && m.terminal.id === t).at(-1)?.terminal.status;
  return { ws, log, init: log.find((m) => m.t === "init"), send: (m: object) => ws.send(JSON.stringify(m)), status };
}
type Board = Awaited<ReturnType<typeof board>>;

/** Everything a terminal printed that `k` opens, as received by `b`. */
async function printed(b: Board, id: string, k: c.SymKey) {
  let text = "";
  let gen = "";
  for (const m of b.log.filter((m) => m.t === "term.data" && m.id === id)) {
    const d = await c.unbox(k, m.d, c.AAD.termOut(id, m.gen, m.seq)).catch(() => null);
    if (d) (text += c.fromUtf8(d)), (gen = m.gen);
  }
  return { text, gen };
}
let counter = 0;
async function type(b: Board, id: string, k: c.SymKey, gen: string, text: string) {
  const n = ++counter;
  const ts = Date.now();
  b.send({ t: "term.input", id, s: "tab", k: n, ts, d: await c.box(k, c.utf8(text), c.AAD.termIn(id, gen, "tab", n, ts)) });
}
async function openTerm(b: Board, boardId: string, bk: c.SymKey, m: vault.Machine, target?: any, label = m.name) {
  const id = c.randomId();
  const k = await c.newSymKey();
  b.send({
    t: "term.create", reqId: id, id, machineId: m.id, cols: 80, rows: 24,
    keyForBoard: await c.wrapKey(bk, k, c.AAD.termKey(boardId, id)),
    keyForAgent: target ? await c.boxJson(m.auth, { k: c.toB64(k.raw), target }, c.AAD.termAgent(id)) : await c.box(m.auth, k.raw, c.AAD.termAgent(id)),
    encLabel: await c.boxText(bk, label, c.AAD.termLabel(boardId, id)),
  });
  if (!(await until(() => b.status(id) === "running"))) throw new Error(`terminal non ouvert : ${JSON.stringify(b.log.at(-1))}`);
  return { id, k };
}

let server = await startServer();
const cleanup: (() => unknown)[] = [() => rmSync(DATA, { recursive: true, force: true }), () => server.kill()];
process.on("exit", () => cleanup.reverse().forEach((f) => f()));

const alice = await register("Alice", { setupCode: serverLog.match(/Code d'installation[^:]*: ([A-Z0-9-]+)/)?.[1] });
await as(alice, () => api("PATCH", "/admin/settings", { registrationOpen: true }));
const bob = await register("Bob", {});
const carol = await register("Carol", {});
const dave = await register("Dave", {});

await new Promise<void>((r) => relay.listen(0, "127.0.0.1", r));
const made = await as(alice, () => vault.createMachine(alice.keys, "laptop"));
const arch = process.arch === "x64" ? "amd64" : process.arch;
let agentLog = "";
const agent = spawn(join(ROOT, `agent/dist/excalibash-agent-${process.platform}-${arch}`), ["--server", `http://127.0.0.1:${(relay.address() as any).port}`], {
  env: { ...process.env, EXCALIBASH_TOKEN: made.token, EXCALIBASH_KEY: made.privateKey },
  stdio: ["ignore", "ignore", "pipe"],
});
cleanup.push(() => agent.kill());
agent.stderr.on("data", (d) => (agentLog += d));
const machineOf = async (u: U) => (await as(u, () => vault.listMachines(u.keys))).find((m) => m.id === made.id)!;
await until(async () => (await machineOf(alice))?.online);
const laptop = await machineOf(alice);

// A device and a site reachable from the machine.
let calls = 0;
const device = createTcpServer((s) => {
  calls++;
  s.on("error", () => {});
  s.write("Switch>");
});
await new Promise<void>((r) => device.listen(0, "127.0.0.1", r));
const target = { kind: "raw", host: "127.0.0.1", port: (device.address() as any).port };
const deviceLabel = `raw 127.0.0.1:${target.port} via laptop`;
const site = createServer((req, res) => res.end(`hôte ${req.headers.host}`));
await new Promise<void>((r) => site.listen(0, "127.0.0.1", r));
const siteUrl = `http://127.0.0.1:${(site.address() as any).port}`;

const rect = { id: "r1", type: "rectangle", version: 1, versionNonce: 1, x: 0, y: 0, width: 1, height: 1, isDeleted: false, label: "PLAN" };
const F = await create(alice, "folder", null, "Infra");
const S = await create(alice, "folder", F, "Site");
const B = await create(alice, "board", S, "Réseau", { elements: [rect], files: {} });
for (const u of [bob, carol, dave]) await share(alice, S, u);

// ---- 1. A member is removed: a session on a device stays on that device ----
{
  const a = await board(alice, B);
  const bk = await keyOf(alice, B);
  const dev = await openTerm(a, B, bk, laptop, target, deviceLabel);
  const shell = await openTerm(a, B, bk, laptop);
  // Rotated by an older version, which dropped the target: a remote label over a local key.
  const broken = await openTerm(a, B, bk, laptop, undefined, deviceLabel);
  const web = c.randomTunnelId();
  const wk = await c.newSymKey();
  a.send({
    t: "web.create", reqId: "w", id: web, machineId: laptop.id,
    keyForBoard: await c.wrapKey(bk, wk, c.AAD.webKey(B, web)),
    keyForAgent: await c.boxJson(laptop.auth, { k: c.toB64(wk.raw), url: siteUrl, insecure: false, hostHeader: "intranet.local" }, c.AAD.webAgent(web)),
    // A misleading label: any editor can write one, it must not become the target.
    encLabel: await c.boxJson(bk, { url: "http://127.0.0.1:1", insecure: true, machine: "laptop" }, c.AAD.webLabel(B, web)),
  });
  await until(() => a.log.some((m) => m.t === "web.created"));
  ok(calls === 1, "session vers un équipement ouverte depuis la machine");

  await revoke(alice, S, bob);
  const d = await board(dave, B);
  const nk = await keyOf(dave, B);
  const terms = d.init.terminals.map((t: any) => t.id);
  ok(terms.includes(dev.id) && terms.includes(shell.id), "membre retiré : la session vers l'équipement et le shell sont gardés");
  ok(!terms.includes(broken.id), "membre retiré : une session distante qui a déjà perdu sa cible est fermée");

  const shellsBefore = agentLog.split("started (").length;
  d.send({ t: "term.close", id: dev.id });
  await until(() => d.status(dev.id) === "exited");
  await sleep(300); // the agent reports the exit
  d.send({ t: "term.restart", id: dev.id });
  await until(() => d.status(dev.id) === "running");
  await sleep(500);
  const line = agentLog.split("\n").filter((l) => l.includes(`session ${dev.id} started`)).at(-1) ?? "";
  ok(agentLog.split("started (").length === shellsBefore + 1 && calls === 2 && line.includes(String(target.port)), "« Relancer » après un retrait : l'équipement de nouveau, pas un shell local");
  const row = d.init.terminals.find((t: any) => t.id === dev.id);
  const k2 = await c.unwrapKey(nk, row.keyForBoard, c.AAD.termKey(B, dev.id));
  d.send({ t: "term.sub", id: dev.id });
  ok(c.toB64(k2.raw) !== c.toB64(dev.k.raw), "la session vers l'équipement a une nouvelle clé");

  const w = d.init.webs.find((x: any) => x.id === web);
  const wk2 = w && (await c.unwrapKey(nk, w.keyForBoard, c.AAD.webKey(B, web)));
  const rid = c.randomId();
  const ts = Date.now();
  const req = w && (await c.box(wk2, c.utf8(JSON.stringify({ m: "GET", p: "/", h: {}, b: "" })), `eb:http-req:${web}:${rid}:${ts}`));
  const res: any = w && (await realFetch(`http://127.0.0.1:${PROXY_PORT}/eb-proxy/req/${web}`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ rid, ts, d: req }) }).then((r) => r.json()));
  const page = res?.d ? c.fromUtf8(c.fromB64(JSON.parse(c.fromUtf8(await c.unbox(wk2, res.d, `eb:http-res:${web}:${rid}`))).b)) : "";
  ok(page === "hôte intranet.local", "le tunnel garde sa cible et ses options, quoi que dise son libellé");
  a.ws.close();
  d.ws.close();
}

// ---- 2. The account that opened a session is deleted ----
{
  await as(alice, () => vault.shareMachine(alice.user, alice.keys, laptop, { id: carol.user.id, email: carol.user.email, publicKey: c.toB64(carol.keys.pub) }));
  const a = await board(alice, B);
  const cb = await board(carol, B);
  const bk = await keyOf(alice, B);
  const t = await openTerm(cb, B, bk, await machineOf(carol));
  const mine = await openTerm(a, B, bk, laptop);
  ok((await as(alice, () => api("DELETE", `/admin/users/${carol.user.id}`))).status === 200, "compte de Carol supprimé");
  ok(await until(() => a.log.some((m) => m.t === "term.gone" && m.id === t.id), 3000), "compte supprimé : son terminal disparaît du tableau");
  ok(await until(() => agentLog.includes(`session ${t.id} exited`), 3000), "compte supprimé : son shell est arrêté sur la machine");
  ok(!agentLog.includes(`session ${mine.id} exited`), "compte supprimé : les shells des autres continuent");
  a.ws.close();

  // Left behind by an older version: closed when the new one starts.
  await stop(server);
  const db = new DatabaseSync(join(DATA, "excalibash.db"));
  db.prepare("UPDATE terminals SET created_by = NULL WHERE id = ?").run(mine.id);
  db.close();
  server = await startServer();
  ok(await until(() => agentLog.includes(`session ${mine.id} exited`), 20_000), "terminal orphelin d'une ancienne version : fermé au démarrage");
}

// ---- 3. Keys rotated while the agent is away ----
{
  await until(async () => (await machineOf(alice)).online, 20_000);
  const R = await create(alice, "board", null, "Hors ligne");
  await share(alice, R, bob);
  const a = await board(alice, R);
  const t = await openTerm(a, R, await keyOf(alice, R), laptop);
  a.send({ t: "term.sub", id: t.id });
  let gen = "";
  await until(async () => (gen = (await printed(a, t.id, t.k)).gen));
  cut();
  await until(async () => !(await machineOf(alice)).online);
  await revoke(alice, R, bob);
  const b2 = await board(alice, R);
  b2.send({ t: "term.sub", id: t.id });
  const row = b2.init.terminals.find((x: any) => x.id === t.id);
  const k2 = await c.unwrapKey(await keyOf(alice, R), row.keyForBoard, c.AAD.termKey(R, t.id));
  linkUp = true;
  await until(async () => (await machineOf(alice)).online, 40_000);
  let gen2 = "";
  ok(await until(async () => (gen2 = (await printed(b2, t.id, k2)).gen), 5000), "clé renouvelée pendant l'absence de l'agent : il l'utilise dès son retour");
  await type(b2, t.id, t.k, gen, "echo OLD_$((6*7))\n");
  await type(b2, t.id, k2, gen2, "echo NEW_$((6*7))\n");
  ok(await until(async () => (await printed(b2, t.id, k2)).text.includes("NEW_42"), 5000), "le shell resté ouvert répond à la nouvelle clé");
  ok(![(await printed(b2, t.id, k2)).text, (await printed(b2, t.id, t.k)).text].some((x) => x.includes("OLD_42")), "l'ancienne clé, connue du membre retiré, ne permet plus d'y taper");
  a.ws.close();
  b2.ws.close();
}

// ---- 4. The server lies to get the machine key or a board key ----
{
  const L = await create(alice, "board", null, "Lié", { elements: [rect], files: {} });
  await share(alice, L, bob);
  const used = new Set([laptop.id]);
  const puts = () => sent.filter((s) => s.method === "PUT" && s.path.includes("/links/"));
  const sync = async (key: c.SymKey) => {
    sent.length = 0;
    await as(alice, () => vault.syncBoardLinks(alice.keys, { id: L, key }, used));
    return puts();
  };
  const realKey = await keyOf(alice, L);
  const evil = await c.newSymKey();
  await as(alice, () => vault.linkMachine({ id: L, key: realKey }, laptop));
  ok((await sync(realKey)).length === 0, "lien intact : rien n'est réécrit");
  // The server swapped the board's key for its own: the link no longer opens, or is hidden.
  ok((await sync(evil)).length === 0, "lien illisible sous une clé inconnue : la clé de la machine n'est pas envoyée");
  tamper = (path, body) => (path.includes("/machines/links") ? { links: [] } : body);
  ok((await sync(evil)).length === 0, "lien caché et clé de tableau changée : la clé de la machine n'est pas envoyée");
  tamper = null;
  store.clear();
  tamper = (path, body) => (path.includes("/machines/links") ? { links: body.links.map((l: any) => ({ ...l, key: "AAAA" })) } : body);
  ok((await sync(realKey)).length === 0, "lien remplacé, jamais créé par ce navigateur : rien n'est envoyé");
  tamper = null;

  await as(alice, () => vault.linkMachine({ id: L, key: realKey }, laptop));
  await revoke(alice, L, bob);
  const newKey = await keyOf(alice, L);
  ok((await sync(newKey)).length === 1, "clés renouvelées par ce navigateur : son lien est recréé sous la nouvelle clé");

  // A folder made by the server (it knows its key), presented as the parent of a board of ours.
  const fake = c.randomId();
  const fakeKey = await c.newSymKey();
  const lie = async (x: Awaited<ReturnType<typeof ctx>>, id: string) => {
    const n = x.nodes.get(id)!;
    x.nodes.set(fake, { ...n, id: fake, kind: "folder", name: "Faux", key: fakeKey, role: "owner", parentId: null, root: true });
    return x;
  };
  const r = (await as(alice, () => api("GET", "/tree"))).body;
  const top = r.items.find((i: any) => i.id === L);
  Object.assign(top, { parentId: fake, keyWrap: "AAAA" });
  r.items.push({ ...top, id: fake, kind: "folder", parentId: null, keyWrap: null, encName: await c.boxText(fakeKey, "Faux", c.AAD.name(fake)) });
  r.grants.push({ ...r.grants.find((g: any) => g.itemId === L), itemId: fake, role: "owner", wrappedKey: await c.sealKey(alice.keys.pub, fakeKey, c.AAD.grant(fake, alice.user.id)) });
  const nodes = await lib.decryptTree(alice.user, alice.keys, r.items, r.grants);
  sent.length = 0;
  await as(alice, () => lib.duplicateBoard({ user: alice.user, keys: alice.keys, nodes }, L)).catch(() => {});
  const copy = sent.find((s) => s.method === "POST" && s.path === "/api/items")?.body;
  ok(copy && copy.parentId === null && !copy.keyWrap, "dupliquer un tableau rangé par le serveur dans un faux dossier : la copie va à la racine");

  // The key the server grants for a board of ours, once it has spoiled its folder's.
  ok(nodes.get(L)?.suspect && nodes.get(L)?.role === "viewer", "clé contredite par le dossier : tableau en lecture seule");
  sent.length = 0;
  const spoiled = { user: alice.user, keys: alice.keys, nodes };
  const refused = await as(alice, () => Promise.all([lib.renameItem(spoiled, L, "x"), lib.createItem(spoiled, "board", L, "x")].map((p) => p.then(() => false, () => true))));
  ok(refused.every(Boolean) && !sent.some((s) => s.method !== "GET"), "clé contredite par le dossier : rien n'est chiffré avec");

  // The person removed is also listed, under the same key, as another account.
  await share(alice, L, bob);
  tamper = (path, body) => {
    if (path.endsWith("/rotation")) body.grants.push({ ...body.grants.find((g: any) => g.userId === bob.user.id), userId: c.randomId() });
    return body;
  };
  sent.length = 0;
  const twin = await revoke(alice, L, bob).then(() => "", (e) => String(e));
  tamper = null;
  ok(/accès direct/.test(twin) && !sent.some((s) => s.path.endsWith("/revoke")), "rotation : la personne retirée ne revient pas sous un autre compte");
  ok(await as(alice, () => vault.knownNamesake(alice.user, alice.keys, c.randomId(), " " + bob.user.name.toUpperCase())), "même nom qu'une personne connue, autre compte : signalé");
  await revoke(alice, L, bob);

  // Same lie in the snapshot of a rotation.
  await share(alice, L, bob);
  tamper = (path, body) => {
    if (path.endsWith("/rotation")) Object.assign(body.items.find((i: any) => i.id === L), { parentId: fake, keyWrap: "AAAA" });
    return body;
  };
  sent.length = 0;
  const x = await lie(await ctx(alice), L);
  await as(alice, () => lib.revokeAccess(x, L, bob.user.id)).catch(() => {});
  tamper = null;
  const wrap = sent.find((s) => s.path.endsWith("/revoke"))?.body.items[0].keyWrap;
  const leaked = wrap ? await c.unwrapKey(fakeKey, wrap, c.AAD.wrap(L, fake)).then(() => true, () => false) : false;
  ok(!leaked, "rotation : la nouvelle clé n'est pas donnée à un faux dossier parent");

  // A shell of a private board, listed by the server among those of a shared one.
  const P = await create(alice, "board", null, "Privé");
  const pb = await board(alice, P);
  const secret = await openTerm(pb, P, await keyOf(alice, P), laptop);
  await share(alice, L, bob).catch(() => {});
  const snap = (await as(alice, () => api("GET", `/items/${P}/rotation`))).body.terminals[0];
  const lk = await keyOf(alice, L);
  tamper = (path, body) => {
    if (path.endsWith("/rotation")) body.terminals.push({ ...snap, boardId: L, ...forged });
    return body;
  };
  // An editor of the shared board helps: it can wrap a key and a label under that board's key.
  const forged = { keyForBoard: await c.wrapKey(lk, await c.newSymKey(), c.AAD.termKey(L, secret.id)), encLabel: await c.boxText(lk, "laptop", c.AAD.termLabel(L, secret.id)) };
  sent.length = 0;
  await revoke(alice, L, bob).catch(() => {});
  tamper = null;
  const out = sent.find((s) => s.path.endsWith("/revoke"))?.body;
  ok(out && !out.terminals.some((t: any) => t.id === secret.id), "rotation : le shell d'un autre tableau, glissé par le serveur, n'est pas remis aux membres");
  pb.ws.close();
}

device.close();
site.close();
relay.close();
console.log(failures ? `\n${failures} ÉCHEC(S)` : "\nTOUT EST OK");
process.exit(failures ? 1 : 0);

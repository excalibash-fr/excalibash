// Unit tests of the RDP socket over a terminal stream (pure, no framework):
//   node --experimental-strip-types web/src/board/rdpSocket.test.ts
import { RDP_INPUT_CHUNK, TermSocket, answerUsesNla, derLength, rdpSocketUrl, registerRdpSocket } from "./rdpSocket.ts";

let failures = 0;
const ok = (cond: unknown, msg: string) => {
  console.log(`${cond ? "✔" : "✘"} ${msg}`);
  if (!cond) failures++;
};
const tick = () => new Promise((r) => setTimeout(r, 5));
const hex = (b: ArrayBuffer | Uint8Array) => Buffer.from(b instanceof Uint8Array ? b : new Uint8Array(b)).toString("hex");

function fakePort() {
  const sent: Uint8Array[] = [];
  let listener: { onReplay(d: Uint8Array): void; onData(d: Uint8Array): void } | null = null;
  let unsubscribed = false;
  return {
    sent,
    get listener() {
      return listener!;
    },
    get unsubscribed() {
      return unsubscribed;
    },
    port: {
      subscribe(_term: string, l: typeof listener) {
        listener = l;
        return () => (unsubscribed = true);
      },
      input(_term: string, d: Uint8Array) {
        sent.push(d);
      },
    },
  };
}

// DER lengths: short form, long form, incomplete, foreign.
ok(derLength(Uint8Array.of(0x30, 3, 1, 2, 3)) === 5, "DER : longueur courte");
ok(derLength(Uint8Array.of(0x30, 0x82, 1, 0)) === 260, "DER : longueur longue");
ok(derLength(Uint8Array.of(0x30, 0x82, 1)) === 0 && derLength(Uint8Array.of(0x30)) === 0, "DER : en-tête incomplet");
ok(derLength(Uint8Array.of(3, 0, 0, 19)) === -1 && derLength(Uint8Array.of(0x30, 0x83, 0xff, 0, 0)) === -1, "DER : pas une SEQUENCE ou trop grand");

// The first answer arrives in pieces (and replayed): it is delivered as one message, then the
// bytes go through as they come.
{
  const f = fakePort();
  const s = new TermSocket("wss://x/t1", f.port, "t1");
  const events: string[] = [];
  const msgs: string[] = [];
  s.addEventListener("open", () => events.push("open"));
  s.addEventListener("message", (e) => msgs.push(hex((e as MessageEvent).data)));
  ok(s.readyState === 0, "en connexion à la création");
  f.listener.onReplay(Uint8Array.of(0x30, 0x82, 0, 4, 1));
  await tick();
  ok(events.join() === "open" && s.readyState === 1, "ouvert de façon asynchrone (après la pose des écouteurs)");
  ok(msgs.length === 0, "réponse incomplète : rien n'est livré");
  ok(!s.answered, "pas encore de réponse de la passerelle");
  f.listener.onData(Uint8Array.of(2, 3, 4, 0xaa));
  f.listener.onReplay(Uint8Array.of(0x30, 0x82, 0, 4, 1, 2, 3, 4, 0xaa));
  f.listener.onData(Uint8Array.of(0xbb));
  ok(msgs.join("|") === "3082000401020304|aa|bb", `réponse entière en un message, puis le flux : ${msgs.join("|")}`);

  ok(s.answered, "réponse de la passerelle reçue");
  const buf = new Uint8Array(8).fill(7);
  s.send(new Uint8Array(buf.buffer, 2, 3));
  buf.fill(0);
  ok(f.sent.length === 1 && hex(f.sent[0]) === "070707", "envoi copié (mémoire WebAssembly réutilisée)");
  s.send(new Uint8Array(RDP_INPUT_CHUNK * 2 + 1));
  ok(f.sent.length === 4 && f.sent[3].length === 1, "gros envoi découpé");

  let closed: any = null;
  s.onclose = (e) => (closed = e);
  s.remoteClosed("fin");
  ok(closed && closed.code === 1006 && closed.reason === "fin" && !closed.wasClean && s.readyState === 3, "fermeture côté agent : 1006 avec la raison");
  ok(f.unsubscribed, "désabonné du terminal");
  s.send(Uint8Array.of(1));
  ok(f.sent.length === 4, "plus d'envoi une fois fermé");
}

// NLA: read from the server's Connection Confirm; without it nothing is handed over before a yes.
{
  const answer = (type: number, proto: number, error = false) => {
    const cc = [3, 0, 0, 19, 14, 0xd0, 0, 0, 0, 0, 0, type, 0, 8, 0, proto, 0, 0, 0];
    const fields = [0xa0, 4, 2, 2, 0x0d, 0x3e, ...(error ? [0xa1, 7, 0x30, 5, 0xa0, 3, 2, 1, 2] : []), 0xa6, 21, 4, 19, ...cc];
    return Uint8Array.of(0x30, fields.length, ...fields);
  };
  ok(answerUsesNla(answer(2, 2)) && answerUsesNla(answer(2, 8)), "NLA reconnu (HYBRID et HYBRID_EX)");
  ok(!answerUsesNla(answer(2, 1)) && !answerUsesNla(answer(2, 0)) && !answerUsesNla(answer(0, 2)), "TLS seul, ou aucun choix du serveur : pas de NLA");
  ok(answerUsesNla(answer(3, 5, true)) && !answerUsesNla(Uint8Array.of(0x30, 0)), "erreur de la passerelle laissée passer, réponse vide non");
  for (const yes of [true, false]) {
    const f = fakePort();
    const s = new TermSocket("wss://x/n", f.port, "n", () => {}, (a) => answerUsesNla(a) || tick().then(() => yes));
    const msgs: string[] = [];
    s.onmessage = (e) => msgs.push(hex(e.data));
    await tick();
    f.listener.onData(answer(2, 1));
    f.listener.onData(Uint8Array.of(0xaa));
    const before = msgs.length;
    await tick();
    await tick();
    ok(before === 0 && (yes ? msgs.length === 2 && msgs[1] === "aa" && s.readyState === 1 : msgs.length === 0 && s.readyState === 3), `sans NLA, ${yes ? "accord : le flux reprend dans l'ordre" : "refus : rien n'est transmis"}`);
  }
}

// Closing from this side stops the session once.
{
  const f = fakePort();
  let stops = 0;
  const s = new TermSocket("wss://x/t2", f.port, "t2", () => stops++);
  await tick();
  let code = 0;
  s.addEventListener("close", (e) => (code = (e as CloseEvent).code));
  s.close();
  s.close();
  ok(code === 1000 && stops === 1, "fermeture locale : 1000, session arrêtée une fois");
}

// A gateway that answers anything but DER is refused.
{
  const f = fakePort();
  const s = new TermSocket("wss://x/t3", f.port, "t3");
  let error = false;
  s.onerror = () => (error = true);
  await tick();
  f.listener.onData(Uint8Array.of(3, 0, 0, 19));
  ok(error && s.readyState === 3, "réponse non DER : erreur et fermeture");
}

// The WebSocket constructor: the gateway URL of a registered session gives our socket (once);
// every other URL a real WebSocket.
{
  const real: string[] = [];
  class FakeWS {
    url: string;
    constructor(url: string) {
      this.url = url;
      real.push(url);
    }
  }
  (globalThis as any).WebSocket = FakeWS;
  const f = fakePort();
  const off = registerRdpSocket("t 4", (url) => new TermSocket(url, f.port, "t 4"));
  ok(rdpSocketUrl("t 4") === "wss://excalibash-rdp.invalid/t%204", "URL de passerelle");
  const WS = (globalThis as any).WebSocket;
  const a = new WS(rdpSocketUrl("t 4"));
  ok(a instanceof TermSocket && real.length === 0, "URL de la session : notre socket");
  const b = new WS(rdpSocketUrl("t 4"));
  ok(!(b instanceof TermSocket) && real.length === 1, "une seule socket par session");
  const c = new WS("wss://example.test/ws", ["p"]);
  ok(c instanceof FakeWS && c.url === "wss://example.test/ws", "autres URL : vraie WebSocket");
  off();
  a.close();
}

if (failures) {
  console.error(`${failures} échec(s)`);
  process.exit(1);
}

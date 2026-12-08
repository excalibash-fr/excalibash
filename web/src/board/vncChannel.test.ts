// Unit tests of the VNC channel over a terminal stream (pure, no framework):
//   node --experimental-strip-types web/src/board/vncChannel.test.ts
import { TermChannel, VNC_INPUT_CHUNK } from "./vncChannel.ts";

let failures = 0;
const ok = (cond: unknown, msg: string) => {
  console.log(`${cond ? "✔" : "✘"} ${msg}`);
  if (!cond) failures++;
};
const tick = () => new Promise((r) => setTimeout(r, 5));
const text = (b: ArrayBuffer) => new TextDecoder().decode(b);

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

const enc = (s: string) => new TextEncoder().encode(s);

{
  const f = fakePort();
  const ch = new TermChannel(f.port, "t1");
  ok(ch.readyState === 1, "ouvert dès la création (noVNC démarre aussitôt)");
  for (const p of ["send", "close", "binaryType", "onerror", "onmessage", "onopen", "protocol", "readyState"])
    ok(p in ch || Object.getOwnPropertyNames(Object.getPrototypeOf(ch)).includes(p), `propriété ${p} présente (exigée par noVNC)`);
  f.listener.onReplay(enc("RFB 003.008\n"));
  const got: string[] = [];
  ch.onmessage = (e) => got.push(text(e.data));
  ok(got.length === 0, "rien n'est livré pendant l'attachement de noVNC");
  await tick();
  ok(got.join("") === "RFB 003.008\n", "le début du flux (rejoué) est livré une fois le gestionnaire posé");
  f.listener.onData(enc("abc"));
  f.listener.onReplay(enc("RFB 003.008\nabc"));
  await tick();
  ok(got.join("") === "RFB 003.008\nabc", "un second rejeu (reconnexion au serveur) est ignoré");

  const buf = new Uint8Array(8);
  buf.set(enc("12345678"));
  ch.send(new Uint8Array(buf.buffer, 2, 3));
  buf.fill(0);
  ok(f.sent.length === 1 && text(f.sent[0].slice().buffer) === "345", "envoi copié avant le chiffrement (noVNC réutilise son tampon)");
  ch.send(new Uint8Array(VNC_INPUT_CHUNK * 2 + 1));
  ok(f.sent.length === 4 && f.sent[3].length === 1, "les gros envois sont découpés");

  let closed: any = null;
  let local = 0;
  const ch2 = new TermChannel(f.port, "t2", () => local++);
  ch2.onclose = (e) => (closed = e);
  ch2.close();
  ok(closed === null && ch2.readyState === 3, "close() n'appelle onclose qu'après coup, comme un vrai WebSocket (minuteur de noVNC)");
  ch2.close();
  await tick();
  ok(closed?.code === 1000 && local === 1 && f.unsubscribed && ch2.readyState === 3, "fermeture locale : désabonné, session arrêtée une seule fois");
  ch2.send(enc("x"));
  ok(f.sent.length === 4, "plus d'envoi après la fermeture");

  const ch3 = new TermChannel(f.port, "t3");
  let reason = "";
  ch3.onclose = (e) => (reason = e.reason);
  ch3.remoteClosed("fin");
  await tick();
  ok(reason === "fin" && ch3.readyState === 3, "fin de la session côté agent signalée à noVNC");
}

if (failures) {
  console.log(`\n${failures} échec(s)`);
  process.exit(1);
}
console.log("\nTout est vert");

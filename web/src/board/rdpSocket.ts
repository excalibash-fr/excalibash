// An RDP session rides on an "rdp" terminal session: the agent is the RDCleanPath gateway (it opens
// the TCP connection, does the TLS handshake with the server and relays), sealed end to end like a
// shell. IronRDP (WebAssembly) wants a WebSocket URL to its gateway: it gets a special one, and the
// WebSocket constructor hands back, for that URL only, a socket over the terminal stream.
//
// The stream starts with the gateway's RDCleanPath answer (one DER structure) that IronRDP reads as
// one message: it is put back together before being delivered. Then the bytes go through as they
// come. Pure TypeScript: no React, and the DOM only for the events.
import type { TermPort } from "./kernelSession.ts";

/** The host of the special gateway URLs: `.invalid` never resolves, nothing can leak to the network. */
export const RDP_SOCKET_HOST = "excalibash-rdp.invalid";
/** Input frames stay well below what the server relays (256 KiB of base64). */
export const RDP_INPUT_CHUNK = 64 * 1024;
/** Upper bound of the gateway's first answer (the server's certificate chain is its bulk). */
const MAX_FIRST_PDU = 64 * 1024;

const CONNECTING = 0;
const OPEN = 1;
const CLOSING = 2;
const CLOSED = 3;

export function rdpSocketUrl(term: string): string {
  return `wss://${RDP_SOCKET_HOST}/${encodeURIComponent(term)}`;
}

/**
 * Length of the DER element at the start of `b` (header included), or 0 while the header is
 * incomplete; -1 if it is not a DER SEQUENCE or is too large.
 */
export function derLength(b: Uint8Array): number {
  if (b.length < 2) return 0;
  if (b[0] !== 0x30) return -1;
  let n = b[1];
  let head = 2;
  if (n & 0x80) {
    const size = n & 0x7f;
    if (size === 0 || size > 3) return -1;
    if (b.length < 2 + size) return 0;
    n = 0;
    for (let i = 0; i < size; i++) n = n * 256 + b[2 + i];
    head += size;
  }
  return head + n > MAX_FIRST_PDU ? -1 : head + n;
}

/**
 * Whether the gateway's answer says the server chose NLA (CredSSP), read from its X.224 Connection Confirm:
 * PROTOCOL_HYBRID or HYBRID_EX. Without it the password goes to whoever answered, over an unchecked TLS link.
 * An answer without a Connection Confirm (an error of the gateway) has nothing to protect: true.
 */
export function answerUsesNla(pdu: Uint8Array): boolean {
  const element = (at: number) => {
    let n = pdu[at + 1] ?? 0;
    let body = at + 2;
    if (n & 0x80) {
      const size = n & 0x7f;
      n = 0;
      for (let i = 0; i < size; i++) n = n * 256 + (pdu[body + i] ?? 0);
      body += size;
    }
    return { tag: pdu[at], body, end: body + n };
  };
  const seq = element(0);
  let error = false;
  for (let at = seq.body; at < seq.end; ) {
    const field = element(at);
    if (field.end <= at) return false;
    if (field.tag === 0xa1) error = true;
    if (field.tag === 0xa6) {
      const x = element(field.body);
      const cc = pdu.subarray(x.body, x.end);
      // TPKT (4) + X.224 CC (7), then RDP_NEG_RSP: type 2, flags, length, protocol. None at all: old RDP security.
      return error || (cc.length >= 19 && cc[11] === 2 && (cc[15] & 0x0a) !== 0);
    }
    at = field.end;
  }
  return error;
}

function concat(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length + b.length);
  out.set(a);
  out.set(b, a.length);
  return out;
}

const toBuffer = (c: Uint8Array): ArrayBuffer => c.buffer.slice(c.byteOffset, c.byteOffset + c.byteLength) as ArrayBuffer;

function closeEvent(code: number, reason: string): Event {
  if (typeof CloseEvent === "function") return new CloseEvent("close", { code, reason, wasClean: code === 1000 });
  return Object.assign(new Event("close"), { code, reason, wasClean: code === 1000 });
}

type Handler = ((ev: any) => void) | null;

/** What IronRDP uses of a WebSocket, over a terminal session. */
export class TermSocket extends EventTarget {
  static readonly CONNECTING = CONNECTING;
  static readonly OPEN = OPEN;
  static readonly CLOSING = CLOSING;
  static readonly CLOSED = CLOSED;
  readonly CONNECTING = CONNECTING;
  readonly OPEN = OPEN;
  readonly CLOSING = CLOSING;
  readonly CLOSED = CLOSED;

  binaryType: BinaryType = "arraybuffer";
  readonly protocol = "";
  readonly extensions = "";
  readonly bufferedAmount = 0;
  readonly url: string;
  readyState = CONNECTING;
  onopen: Handler = null;
  onmessage: Handler = null;
  onerror: Handler = null;
  onclose: Handler = null;

  private port: TermPort;
  private term: string;
  private onLocalClose: () => void;
  private admit: (first: Uint8Array) => boolean | Promise<boolean>;
  private held = false;
  private off: (() => void) | null = null;
  private replayed = false;
  /** Bytes of the first answer, until it is complete; null once delivered. */
  private first: Uint8Array | null = new Uint8Array(0);

  /** `admit` sees the gateway's first answer before IronRDP does: false closes the connection, nothing more is sent. */
  constructor(url: string, port: TermPort, term: string, onLocalClose: () => void = () => {}, admit: (first: Uint8Array) => boolean | Promise<boolean> = () => true) {
    super();
    this.url = url;
    this.port = port;
    this.term = term;
    this.onLocalClose = onLocalClose;
    this.admit = admit;
    this.off = port.subscribe(term, {
      // A fresh session: the replay is the beginning of the stream. A second replay (after a
      // reconnection to the board server) repeats bytes already handed over: dropped.
      onReplay: (data) => {
        if (!this.replayed) this.receive(data);
        this.replayed = true;
      },
      onData: (data) => {
        this.replayed = true;
        this.receive(data);
      },
    });
    // Open once the caller has attached its listeners, as a real socket would.
    setTimeout(() => {
      if (this.readyState !== CONNECTING) return;
      this.readyState = OPEN;
      this.emit(new Event("open"));
      this.receive(new Uint8Array(0));
    }, 0);
  }

  send(data: string | ArrayBuffer | ArrayBufferView | Blob) {
    if (this.readyState !== OPEN) return;
    if (typeof data === "string") data = new TextEncoder().encode(data);
    if (data instanceof Blob) {
      void data.arrayBuffer().then((b) => this.send(b));
      return;
    }
    // The buffer may be WebAssembly memory, reused right after: copy before the asynchronous encryption.
    const bytes =
      data instanceof ArrayBuffer ? new Uint8Array(data.slice(0)) : new Uint8Array(data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength));
    for (let i = 0; i < bytes.length; i += RDP_INPUT_CHUNK) this.port.input(this.term, bytes.subarray(i, i + RDP_INPUT_CHUNK));
  }

  close(code = 1000, reason = "") {
    if (this.readyState === CLOSED) return;
    this.end(code, reason);
    this.onLocalClose();
  }

  /** True once the gateway's first answer went through (the server was reached). */
  get answered(): boolean {
    return this.gotAnswer;
  }
  private gotAnswer = false;

  /** The session ended on the agent's side (server closed, unreachable, machine offline). */
  remoteClosed(reason: string) {
    if (this.readyState === CLOSED) return;
    this.end(1006, reason);
  }

  private end(code: number, reason: string) {
    this.readyState = CLOSED;
    this.off?.();
    this.off = null;
    this.first = null;
    this.pending = [];
    this.emit(closeEvent(code, reason));
  }

  /** Data that arrived before the socket was open. */
  private pending: Uint8Array[] = [];

  private receive(data: Uint8Array) {
    if (this.readyState === CONNECTING || (this.held && this.readyState === OPEN)) {
      if (data.length) this.pending.push(data);
      return;
    }
    if (this.readyState !== OPEN) return;
    if (this.pending.length) {
      const all = this.pending;
      this.pending = [];
      for (const d of all) this.receive(d);
    }
    if (!data.length) return;
    if (this.first) {
      const buf = concat(this.first, data);
      const n = derLength(buf);
      if (n < 0) {
        this.emit(new Event("error"));
        this.close(1002, "réponse de la passerelle illisible");
        return;
      }
      if (n === 0 || buf.length < n) {
        this.first = buf;
        return;
      }
      this.first = null;
      this.gotAnswer = true;
      const pdu = buf.subarray(0, n);
      const rest = buf.subarray(n);
      const go = () => {
        this.message(pdu);
        if (rest.length) this.message(rest);
      };
      const verdict = this.admit(pdu);
      if (verdict === true) return go();
      this.held = true;
      void Promise.resolve(verdict)
        .catch(() => false)
        .then((yes) => {
          if (this.readyState !== OPEN) return;
          this.held = false;
          if (!yes) return this.close(1000, "connexion refusée");
          go();
          this.receive(new Uint8Array(0));
        });
      return;
    }
    this.message(data);
  }

  private message(c: Uint8Array) {
    this.emit(new MessageEvent("message", { data: toBuffer(c) }));
  }

  private emit(ev: Event) {
    this.dispatchEvent(ev);
    const h = (this as unknown as Record<string, Handler>)[`on${ev.type}`];
    h?.call(this, ev);
  }
}

type Factory = (url: string) => TermSocket;
const factories = new Map<string, Factory>();

/**
 * Route the WebSocket constructor's gateway URLs to `factory` while the session lives; every other
 * URL still opens a real WebSocket. Returns the unregistration.
 */
export function registerRdpSocket(term: string, factory: Factory): () => void {
  installWebSocketHook();
  const url = rdpSocketUrl(term);
  factories.set(url, factory);
  return () => {
    if (factories.get(url) === factory) factories.delete(url);
  };
}

let installed = false;

function installWebSocketHook() {
  if (installed || typeof globalThis.WebSocket !== "function") return;
  installed = true;
  const Real = globalThis.WebSocket;
  globalThis.WebSocket = new Proxy(Real, {
    construct(target, args, newTarget) {
      const url = String(args[0] instanceof URL ? args[0].href : args[0]);
      const f = factories.get(url);
      if (f) {
        factories.delete(url); // one socket per session
        return f(url);
      }
      return Reflect.construct(target, args, newTarget === globalThis.WebSocket ? target : newTarget);
    },
  });
}

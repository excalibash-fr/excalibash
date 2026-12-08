// A VNC session rides on a "vnc" terminal session: the agent connects to the VNC server (port 5900
// by default) and relays its bytes, sealed end to end like a shell's. noVNC accepts any object that
// looks like a WebSocket ("raw channel"): this is one, over the terminal stream.
//
// The stream is the RFB protocol from its first byte, so the session belongs to ONE client: the
// window that created it. It starts with the scrollback replay (the server's greeting may already
// be there) and ends with the window. Pure TypeScript: no DOM, no React.
import type { TermPort } from "./kernelSession.ts";

/** WebSocket readyState values, which noVNC checks. */
const CONNECTING = 0;
const OPEN = 1;
const CLOSED = 3;

/** Input frames stay well below what the server relays (256 KiB of base64). */
export const VNC_INPUT_CHUNK = 64 * 1024;

type Handler = ((ev: any) => void) | null;

export class TermChannel {
  binaryType = "arraybuffer";
  protocol = "";
  readyState = CONNECTING;
  onopen: Handler = null;
  onerror: Handler = null;
  onclose: Handler = null;
  private handler: Handler = null;
  private queue: Uint8Array[] = [];
  private flushing = false;
  private off: (() => void) | null = null;
  private replayed = false;

  private port: TermPort;
  private term: string;
  private onLocalClose: () => void;

  /** `onLocalClose` runs once when the channel closes from this side (the window stops the session). */
  constructor(port: TermPort, term: string, onLocalClose: () => void = () => {}) {
    this.port = port;
    this.term = term;
    this.onLocalClose = onLocalClose;
    this.off = port.subscribe(term, {
      // A fresh session: the replay is the beginning of the stream. A second replay (after a
      // reconnection to the board server) repeats bytes already handed over: dropped.
      onReplay: (data) => {
        if (!this.replayed) this.deliver(data);
        this.replayed = true;
      },
      onData: (data) => {
        this.replayed = true;
        this.deliver(data);
      },
    });
    this.readyState = OPEN;
  }

  /** noVNC sets its handler when it attaches: bytes received earlier are handed over right after. */
  get onmessage(): Handler {
    return this.handler;
  }
  set onmessage(fn: Handler) {
    this.handler = fn;
    this.scheduleFlush();
  }

  send(data: ArrayBuffer | ArrayBufferView) {
    if (this.readyState !== OPEN) return;
    // noVNC reuses its send buffer: copy before the asynchronous encryption.
    const bytes =
      data instanceof ArrayBuffer ? new Uint8Array(data.slice(0)) : new Uint8Array(data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength));
    for (let i = 0; i < bytes.length; i += VNC_INPUT_CHUNK) this.port.input(this.term, bytes.subarray(i, i + VNC_INPUT_CHUNK));
  }

  close() {
    if (this.readyState === CLOSED) return;
    this.end(1000, "");
    this.onLocalClose();
  }

  /** The session ended on the agent's side (target closed, unreachable, machine offline). */
  remoteClosed(reason: string) {
    if (this.readyState === CLOSED) return;
    this.end(1006, reason);
  }

  private end(code: number, reason: string) {
    this.readyState = CLOSED;
    this.off?.();
    this.off = null;
    this.queue = [];
    // Asynchronous, like a real WebSocket: noVNC's disconnect() closes the socket and only then arms
    // its 3 s "Disconnection timed out" timer, which the close event must find armed to clear it.
    setTimeout(() => this.onclose?.({ code, reason, wasClean: code === 1000 }), 0);
  }

  private deliver(data: Uint8Array) {
    if (this.readyState !== OPEN || !data.length) return;
    this.queue.push(data);
    this.scheduleFlush();
  }

  private scheduleFlush() {
    if (this.flushing || !this.handler || !this.queue.length) return;
    this.flushing = true;
    // Never synchronously: noVNC finishes attaching (and opening) before it reads.
    setTimeout(() => {
      this.flushing = false;
      const fn = this.handler;
      if (!fn || this.readyState !== OPEN) return;
      const chunks = this.queue;
      this.queue = [];
      for (const c of chunks) fn({ data: c.buffer.slice(c.byteOffset, c.byteOffset + c.byteLength) });
    }, 0);
  }
}

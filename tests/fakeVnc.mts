// A minimal VNC server for the tests: RFB 3.8, no authentication, a 64×48 framebuffer of one color,
// and a record of the keys it receives. Enough for noVNC to connect, draw and type.
//   node --experimental-strip-types tests/fakeVnc.mts [port]    (standalone, for a manual check)
import { createServer, type Server, type Socket } from "node:net";

export type FakeVnc = { server: Server; port: number; keys: number[]; clients: number; close(): void };

export const FB_W = 64;
export const FB_H = 48;
/** The framebuffer color (red), as the browser canvas reads it back. */
export const FB_RGB: [number, number, number] = [220, 30, 40];

export function startFakeVnc(port = 0): Promise<FakeVnc> {
  const state: FakeVnc = { server: null as unknown as Server, port: 0, keys: [], clients: 0, close: () => state.server.close() };
  const server = createServer((sock) => {
    state.clients++;
    serve(sock, state);
  });
  state.server = server;
  return new Promise((resolve) =>
    server.listen(port, "127.0.0.1", () => {
      state.port = (server.address() as { port: number }).port;
      resolve(state);
    }),
  );
}

function serve(sock: Socket, state: FakeVnc) {
  let buf = Buffer.alloc(0);
  let stage: "version" | "security" | "init" | "messages" = "version";
  // Pixel format the client asked for (noVNC: 32 bpp true color); shifts say where each color goes.
  let shifts = { r: 16, g: 8, b: 0 };
  let sentFrame = false;
  sock.on("error", () => {});
  sock.write("RFB 003.008\n");
  sock.on("data", (d) => {
    buf = Buffer.concat([buf, d]);
    for (;;) {
      if (stage === "version") {
        if (buf.length < 12) return;
        buf = buf.subarray(12);
        sock.write(Buffer.from([1, 1])); // one security type: None
        stage = "security";
      } else if (stage === "security") {
        if (buf.length < 1) return;
        buf = buf.subarray(1);
        sock.write(Buffer.from([0, 0, 0, 0])); // SecurityResult: OK
        stage = "init";
      } else if (stage === "init") {
        if (buf.length < 1) return;
        buf = buf.subarray(1); // ClientInit (shared flag)
        const name = Buffer.from("Excalibash test");
        const init = Buffer.alloc(24);
        init.writeUInt16BE(FB_W, 0);
        init.writeUInt16BE(FB_H, 2);
        // bpp 32, depth 24, little endian, true color, max 255 each, shifts 16/8/0
        Buffer.from([32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0]).copy(init, 4);
        init.writeUInt32BE(name.length, 20);
        sock.write(Buffer.concat([init, name]));
        stage = "messages";
      } else {
        if (buf.length < 1) return;
        const type = buf[0];
        const need =
          type === 0 ? 20 : type === 2 ? (buf.length >= 4 ? 4 + 4 * buf.readUInt16BE(2) : Infinity) : type === 3 ? 10 : type === 4 ? 8 : type === 5 ? 6 : type === 6 ? (buf.length >= 8 ? 8 + buf.readUInt32BE(4) : Infinity) : 1;
        if (buf.length < need) return;
        const msg = buf.subarray(0, need);
        buf = buf.subarray(need);
        if (type === 0) shifts = { r: msg[14], g: msg[15], b: msg[16] };
        if (type === 4 && msg[1] === 1) state.keys.push(msg.readUInt32BE(4)); // key down: keysym
        if (type === 3 && !sentFrame) {
          sentFrame = true;
          sock.write(frame(shifts));
        }
      }
    }
  });
}

/** One FramebufferUpdate: the whole screen, raw encoding, in the client's pixel format. */
function frame(shifts: { r: number; g: number; b: number }): Buffer {
  const head = Buffer.alloc(16);
  head.writeUInt8(0, 0); // FramebufferUpdate
  head.writeUInt16BE(1, 2); // one rectangle
  head.writeUInt16BE(FB_W, 8);
  head.writeUInt16BE(FB_H, 10);
  head.writeInt32BE(0, 12); // raw encoding
  const px = (FB_RGB[0] << shifts.r) | (FB_RGB[1] << shifts.g) | (FB_RGB[2] << shifts.b);
  const pixels = Buffer.alloc(FB_W * FB_H * 4);
  for (let i = 0; i < FB_W * FB_H; i++) pixels.writeUInt32LE(px >>> 0, i * 4);
  return Buffer.concat([head, pixels]);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const v = await startFakeVnc(Number(process.argv[2] ?? 5999));
  console.log(`faux serveur VNC sur 127.0.0.1:${v.port}`);
  setInterval(() => v.keys.length && console.log("touches reçues :", v.keys.splice(0).map((k) => String.fromCharCode(k)).join("")), 500);
}

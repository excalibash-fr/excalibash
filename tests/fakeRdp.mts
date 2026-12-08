// A minimal RDP server for the tests: it answers the X.224 Connection Request (choosing CredSSP),
// does the TLS handshake with a throwaway certificate, then records what the client sends inside
// TLS (the first CredSSP message, a DER TSRequest) and stops there. Enough to check the whole path
// browser (IronRDP) → encrypted stream → agent (RDCleanPath gateway) → TLS → server.
//   node --experimental-strip-types tests/fakeRdp.mts [port]    (standalone, for a manual check)
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer, type Server } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { TLSSocket } from "node:tls";

export type FakeRdp = {
  server: Server;
  port: number;
  /** X.224 requests received (hex). */
  requests: string[];
  /** First bytes received inside TLS (CredSSP), per connection. */
  credssp: Buffer[];
  close(): void;
};

function throwawayCert(): { key: Buffer; cert: Buffer } {
  const dir = mkdtempSync(join(tmpdir(), "fake-rdp-"));
  try {
    execFileSync(
      "openssl",
      ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1", "-subj", "/CN=fake-rdp", "-keyout", join(dir, "k.pem"), "-out", join(dir, "c.pem")],
      { stdio: "ignore" },
    );
    return { key: readFileSync(join(dir, "k.pem")), cert: readFileSync(join(dir, "c.pem")) };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

export function startFakeRdp(port = 0): Promise<FakeRdp> {
  const { key, cert } = throwawayCert();
  const state: FakeRdp = { server: null as unknown as Server, port: 0, requests: [], credssp: [], close: () => state.server.close() };
  const server = createServer((sock) => {
    sock.on("error", () => {});
    let buf = Buffer.alloc(0);
    const onData = (d: Buffer) => {
      buf = Buffer.concat([buf, d]);
      if (buf.length < 4 || buf.length < buf.readUInt16BE(2)) return;
      sock.off("data", onData);
      state.requests.push(buf.subarray(0, buf.readUInt16BE(2)).toString("hex"));
      // Connection Confirm + RDP_NEG_RSP: PROTOCOL_HYBRID (CredSSP over TLS).
      sock.write(Buffer.from([3, 0, 0, 19, 14, 0xd0, 0, 0, 0, 0, 0, 2, 0, 8, 0, 2, 0, 0, 0]));
      const tls = new TLSSocket(sock, { isServer: true, key, cert });
      tls.on("error", () => {});
      tls.once("data", (d: Buffer) => {
        state.credssp.push(Buffer.from(d));
        tls.destroy(); // a real server would go on with NTLM / Kerberos
      });
    };
    sock.on("data", onData);
  });
  state.server = server;
  return new Promise((resolve) =>
    server.listen(port, "127.0.0.1", () => {
      state.port = (server.address() as { port: number }).port;
      resolve(state);
    }),
  );
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const r = await startFakeRdp(Number(process.argv[2] ?? 3390));
  console.log(`faux serveur RDP sur 127.0.0.1:${r.port}`);
  let seen = 0;
  setInterval(() => {
    for (; seen < r.credssp.length; seen++) console.log(`X.224 ${r.requests[seen]} ; CredSSP reçu dans TLS : ${r.credssp[seen].subarray(0, 24).toString("hex")}…`);
  }, 500);
}

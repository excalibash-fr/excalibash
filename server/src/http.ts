import { isIP, isIPv6 } from "node:net";
import type { IncomingMessage } from "node:http";
import type { NextFunction, Request, Response } from "express";
import { config } from "./config.ts";
import { knownHostnames } from "./tls.ts";
import type { MailLink } from "./mailTemplate.ts";
import { isB64Url } from "./validate.ts";

export class HttpError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

export const str = (v: unknown, max = 200): string => (typeof v === "string" ? v.trim().slice(0, max) : "");

/** A display name on one line: no control character, no invisible or direction-changing one. */
export const displayName = (v: unknown): string => str(typeof v === "string" ? v.replace(/[\p{Cc}\p{Zl}\p{Zp}\u200b\u200e\u200f\u202a-\u202e\u2066-\u2069\ufeff]+/gu, " ") : v, 60);

/** Someone's name inside an email to somebody else: it must not turn into a link there. */
export const mailName = (name: string): string => displayName(name).replace(/[./:@\\]+/g, " ").trim() || "Quelqu'un";

/** Error text for the server log, without email addresses. */
export const logText = (e: unknown): string => String((e as Error)?.message ?? e).replace(/[^\s<>"']+@[^\s<>"']+/g, "<email>").replace(/\s+/g, " ").slice(0, 300);

/** Opaque client-produced blob (ciphertext, key, wrapped key): must be a non-empty base64url string. */
export function blob(v: unknown, max = 8192): string {
  if (!isB64Url(v, max)) throw new HttpError(400, "Données chiffrées invalides");
  return v;
}

/** Answers `fields` plus a board's stored content, already JSON: parsing a large one again would hold everybody up. */
export function sendWithContent(res: Response, content: { elements: string; files: string }, fields: object): void {
  res.type("application/json").send(`${JSON.stringify(fields).slice(0, -1)},"elements":${content.elements},"files":${content.files}}`);
}

export const pid = (req: Request, name = "id"): string => String(req.params[name]);

export function publicUrl(req: Request): string {
  if (config.publicUrl) return config.publicUrl.replace(/\/$/, "");
  return `${req.protocol}://${req.get("host")}`;
}

/** An address served in clear to other machines. */
export function isPlainHttp(url: string): boolean {
  const u = new URL(url);
  return u.protocol === "http:" && !/^(localhost|127\.[\d.]+|\[::1\])$/.test(u.hostname);
}

let warnedHost = false;

/**
 * A link for an email sent to someone else. Without PUBLIC_URL the address comes from the Host
 * header, which the sender controls: only a name this instance knows as its own is used, otherwise
 * the email goes without the link (a forged Host would send the recipient elsewhere).
 */
export function mailLink(req: Request, path: string, label: string): MailLink | undefined {
  if (config.publicUrl) return { label, url: config.publicUrl.replace(/\/$/, "") + path };
  const host = req.hostname?.replace(/^\[|\]$/g, "").toLowerCase();
  // The URL is built from the very value checked (req.host follows X-Forwarded-Host like req.hostname).
  if (host && knownHostnames().map((n) => n.toLowerCase()).includes(host)) return { label, url: `${req.protocol}://${req.host}${path}` };
  if (!warnedHost) {
    warnedHost = true;
    console.warn(`[mail] hôte « ${host} » inconnu : liens retirés des emails. Définir PUBLIC_URL.`);
  }
  return undefined;
}

/** "2001:db8:1:2:a:b:c:d" → "2001:db8:1:2::" (still an address, for ipPrefix and the logs). */
function ipv6Net64(ip: string): string {
  const [head, tail = ""] = ip.split("%")[0]!.split("::");
  const h = head ? head.split(":") : [];
  const t = tail ? tail.split(":") : [];
  const groups = ip.includes("::") ? [...h, ...Array(Math.max(0, 8 - h.length - t.length)).fill("0"), ...t] : h;
  return groups.slice(0, 4).join(":") + "::";
}

/**
 * The address rate limits count: IPv6 clients are grouped by /64 (one subscriber usually holds a whole one).
 * A forwarded value that is no address (some proxies add the port) never becomes a key of its own.
 */
export function clientNet(ip: string): string {
  const v = ip.length > 64 ? "" : (/^\[([^\]]+)\](?::\d+)?$/.exec(ip)?.[1] ?? /^(\d+\.\d+\.\d+\.\d+):\d+$/.exec(ip)?.[1] ?? ip);
  if (!isIP(v)) return "?";
  return isIPv6(v) && !/^::ffff:/i.test(v) ? ipv6Net64(v) : v;
}

/** The client of a request Express does not handle (upgrades), by the same rule as `req.ip`. */
export function clientAddress(req: IncomingMessage, trusts: (addr: string, hop: number) => boolean): string {
  const fwd = String(req.headers["x-forwarded-for"] ?? "");
  const hops = [req.socket.remoteAddress ?? "?", ...(fwd ? fwd.split(",").map((s) => s.trim()).reverse() : [])];
  return hops.find((a, i) => i === hops.length - 1 || !trusts(a, i))!;
}

// Large bodies are held whole in memory: what is in flight is bounded, for one sender and overall.
const BIG_BODY = 1024 * 1024;
const MAX_IN_FLIGHT = 512 * 1024 * 1024;
const inFlight = new Map<string, number>();
let inFlightTotal = 0;

/** Goes before a parser accepting `limit` bytes. `who`: whom the bytes are counted for (`limit` at most each). */
export function bodyBudget(limit: number, who: (req: Request) => string) {
  return (req: Request, res: Response, next: NextFunction): void => {
    const declared = Number(req.headers["content-length"] ?? limit);
    if (declared <= BIG_BODY) return next();
    if (!(declared <= limit)) {
      res.status(413).json({ error: "Contenu trop volumineux" });
      return;
    }
    const key = who(req);
    const mine = inFlight.get(key) ?? 0;
    if (mine + declared > limit || inFlightTotal + declared > MAX_IN_FLIGHT) {
      res.status(503).set("Retry-After", "2").json({ error: "Trop d'envois volumineux en même temps, réessaie dans un instant" });
      return;
    }
    inFlight.set(key, mine + declared);
    inFlightTotal += declared;
    res.once("close", () => {
      inFlightTotal -= declared;
      const left = inFlight.get(key)! - declared;
      if (left > 0) inFlight.set(key, left);
      else inFlight.delete(key);
    });
    next();
  };
}

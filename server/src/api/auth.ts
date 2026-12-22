import { Router, type NextFunction, type Request, type Response } from "express";
import { randomBytes, randomInt, timingSafeEqual } from "node:crypto";
import { db, getSetting, isClientId, tx } from "../db.ts";
import {
  createSession,
  currentSessionHash,
  destroySession,
  fakeSalt,
  findUserByEmail,
  findUserForLogin,
  getUserRow,
  hashSecret,
  knowsEmail,
  pickColor,
  type UserRow,
  rateLimit,
  requireUser,
  sha256,
  toUser,
  userCount,
  userFromRequest,
  verifySecret,
  verifySecretAsync,
  burnVerifyAsync,
  hashSecretAsync,
} from "../auth.ts";
import { HttpError, blob, displayName, logText, mailLink, str } from "../http.ts";
import { config } from "../config.ts";
import { emailEnabled, sendVerificationCode, verificationRequired } from "../mailer.ts";
import { notify } from "../notify.ts";
import { createChallenge, verifyPow } from "../pow.ts";
import { assertNotLocked, failed, succeeded } from "../lockout.ts";
import { backupRemaining, checkSecondFactor, dropMfaToken, dropMfaTokensOf, issueMfaToken, mfaTokenUser, strikeMfaToken } from "../mfa.ts";
import { securityEvent } from "../securityLog.ts";
import { kickUser } from "../rooms.ts";
import { dropUserTunnelSessions } from "../tunnelSessions.ts";
import { isEmail } from "../validate.ts";

export const authApi = Router();

// First account: whoever registers first becomes admin, so a fresh instance asks for a code
// printed in the server log. A stranger who finds the instance before its owner can't take it.
const SETUP_ALPHABET = "23456789ABCDEFGHJKMNPQRSTUVWXYZ";
let setupCode: string | null = null;

const normalizeCode = (code: unknown) =>
  String(code ?? "")
    .toUpperCase()
    .replace(/[^A-Z0-9]/g, "");

/** Prints the setup code while the instance has no account (called at startup). */
export function announceSetup() {
  if (userCount() > 0) return;
  const chosen = normalizeCode(config.setupCode);
  if (chosen && chosen.length < 8 && !setupCode) console.warn("[config] SETUP_CODE trop court (8 lettres ou chiffres au moins) : ignoré, un code aléatoire le remplace");
  setupCode ??= (chosen.length >= 8 && chosen) || Array.from({ length: 8 }, () => SETUP_ALPHABET[randomInt(SETUP_ALPHABET.length)]).join("");
  console.log(`Code d'installation (création du compte administrateur) : ${setupCode.slice(0, 4)}-${setupCode.slice(4)}`);
}

function setupCodeMatches(code: unknown): boolean {
  if (!setupCode) announceSetup();
  const given = Buffer.from(normalizeCode(code));
  const want = Buffer.from(setupCode ?? "");
  return given.length === want.length && timingSafeEqual(given, want);
}

function registrationOpen(): boolean {
  return userCount() === 0 || getSetting("registration_open", "false") === "true";
}

function limit(key: string, max = 10, windowMs = 60_000) {
  if (!rateLimit(key, max, windowMs)) throw new HttpError(429, "Trop de tentatives, réessaie dans une minute");
}

type Flags = { email_verified: number; suspended: number; verify_code_hash: string | null; verify_expires: number | null; verify_attempts: number };
const flags = (id: string) => db.prepare("SELECT email_verified, suspended, verify_code_hash, verify_expires, verify_attempts FROM users WHERE id = ?").get(id) as Flags;

function coded(status: number, error: string, code: string): never {
  throw Object.assign(new HttpError(status, error), { code });
}

function checkSuspended(id: string) {
  if (flags(id).suspended) coded(403, "Ce compte est suspendu.", "SUSPENDED");
}

const CODE_TTL = 15 * 60_000;

async function issueCode(id: string, email: string) {
  const code = String(randomInt(0, 1_000_000)).padStart(6, "0");
  db.prepare("UPDATE users SET verify_code_hash = ?, verify_expires = ?, verify_attempts = 0 WHERE id = ?").run(sha256(code), Date.now() + CODE_TTL, id);
  await sendVerificationCode(email, code);
}

/** Forgets an account whose email was never verified (it never opened a session): its invite can be used again. */
function dropPending(id: string) {
  tx(() => {
    db.prepare("UPDATE invites SET used_by = NULL, used_at = NULL WHERE used_by = ?").run(id);
    db.prepare("DELETE FROM users WHERE id = ? AND email_verified = 0").run(id);
  });
}

// Unverified accounts are not kept for more than a day.
setInterval(() => {
  const old = Date.now() - 24 * 3600_000;
  for (const { id } of db.prepare("SELECT id FROM users WHERE email_verified = 0 AND created_at < ?").all(old) as { id: string }[]) dropPending(id);
}, 3600_000).unref();

authApi.get("/challenge", (req, res) => {
  limit(`chal:${req.ip}`, 30);
  res.json(createChallenge());
});

authApi.get("/status", (_req, res) => {
  res.json({ needsSetup: userCount() === 0, registrationOpen: registrationOpen() });
});

/** KDF salt for an email or a name; unknown (or shared) ones get a stable fake one. */
authApi.post("/prelogin", (req, res) => {
  limit(`pre:${req.ip}`, 30);
  const login = str(req.body.email);
  const found = findUserForLogin(login);
  res.json({ salt: found ? (found.byName ? found.row.name_salt : found.row.kdf_salt) : fakeSalt(login) });
});

type InviteRow = { token_hash: string; expires_at: number; used_by: string | null; used_at: number | null };

authApi.get("/invite/:token", (req, res) => {
  const inv = db.prepare("SELECT * FROM invites WHERE token_hash = ?").get(sha256(String(req.params.token))) as InviteRow | undefined;
  res.json({ valid: !!inv && !inv.used_at && inv.expires_at > Date.now() });
});

authApi.post("/register", async (req, res) => {
  const b = req.body;
  if (b.website) throw new HttpError(400, "Requête invalide");
  if (!verifyPow(b.pow)) throw new HttpError(400, "Vérification anti-robot échouée, réessaie");
  const email = str(b.email);
  // Waiting for its code: whoever signs up with this address now takes its place (it may be a stranger's attempt).
  const pendingOf = () => {
    const r = findUserByEmail(email);
    return r && !flags(r.id).email_verified ? r : undefined;
  };
  let invite: InviteRow | undefined;
  if (userCount() === 0) {
    limit(`setup:${req.ip}`, 10, 600_000);
    assertNotLocked("login", { ip: req.ip! });
    if (!setupCodeMatches(b.setupCode)) {
      await failed("login", { ip: req.ip! });
      throw new HttpError(403, "Code d'installation invalide : il est affiché dans les logs du serveur");
    }
  } else if (b.invite) {
    invite = db.prepare("SELECT * FROM invites WHERE token_hash = ?").get(sha256(String(b.invite))) as InviteRow | undefined;
    if (!invite || (invite.used_at && (!invite.used_by || invite.used_by !== pendingOf()?.id)) || invite.expires_at < Date.now()) throw new HttpError(403, "Invitation invalide ou expirée");
  } else if (!registrationOpen()) {
    throw new HttpError(403, "Les inscriptions sont fermées : il faut une invitation");
  }
  // Counted only for sign-ups that are allowed: refused attempts can't use up these caps.
  limit(`reg:${req.ip}`, 5);
  if (!rateLimit("reg:global", config.registrationsPerHour, 3600_000)) throw new HttpError(429, "Trop d'inscriptions en ce moment, réessaie plus tard");
  const name = displayName(b.name);
  if (!isEmail(email)) throw new HttpError(400, "Email invalide");
  if (emailEnabled()) limit(`mailto:${email.toLowerCase()}`, 10, 600_000);
  if (!name) throw new HttpError(400, "Nom requis");
  if (!isClientId(b.id)) throw new HttpError(400, "Identifiant invalide");
  // Hashed first (off the main thread): from the checks to the insert, nothing awaits, so two
  // registrations can't both pass them (nor both become the first, admin, account).
  const authHash = await hashSecretAsync(blob(b.authKey, 100));
  const recoveryHash = await hashSecretAsync(blob(b.recoveryAuth, 100));
  const byName = await nameCreds(b);
  const waiting = pendingOf();
  // The first account was made with the setup code: only that code (or a day's wait) makes another.
  if (waiting?.is_admin) throw new HttpError(409, "Ce compte attend déjà la vérification de son email : utilise « Renvoyer le code » ou réessaie dans 24 h");
  if (waiting && waiting.id !== b.id) dropPending(waiting.id);
  if (findUserByEmail(email) || getUserRow(b.id)) throw new HttpError(409, "Cet email est déjà utilisé");
  const verify = verificationRequired();
  const first = userCount() === 0;
  const insert = () => db.prepare(
    `INSERT INTO users (id, email, name, auth_hash, kdf_salt, public_key, enc_private_key, recovery_enc_private_key, recovery_auth_hash, is_admin, color, created_at, name_since)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    b.id,
    email,
    name,
    authHash,
    blob(b.salt, 64),
    blob(b.publicKey, 100),
    blob(b.encPrivateKey, 400),
    blob(b.recoveryEncPrivateKey, 400),
    recoveryHash,
    first ? 1 : 0,
    pickColor(userCount()),
    Date.now(),
    Date.now(),
  );
  tx(() => {
    insert();
    // Other sign-ups may have run since the invite was read: it is spent here, once.
    if (invite && !db.prepare("UPDATE invites SET used_by = ?, used_at = ? WHERE token_hash = ? AND used_at IS NULL").run(b.id, Date.now(), invite.token_hash).changes) {
      throw new HttpError(403, "Invitation invalide ou expirée");
    }
  });
  if (byName) setNameCreds(b.id, byName);
  if (first) setupCode = null;
  if (verify) {
    db.prepare("UPDATE users SET email_verified = 0 WHERE id = ?").run(b.id);
    try {
      await issueCode(b.id, email);
    } catch (e) {
      console.error("[mail] code de vérification :", logText(e));
      dropPending(b.id);
      throw new HttpError(502, "Impossible d'envoyer l'email de vérification, réessaie plus tard");
    }
    res.json({ needsVerification: true });
    return;
  }
  createSession(req, res, b.id);
  res.json({ user: toUser(getUserRow(b.id)!) });
});

/** The code alone is not enough: whoever reads that mailbox may not be who signed up, so the password is proven too. */
authApi.post("/verify", async (req, res) => {
  const email = str(req.body.email);
  const code = str(req.body.code, 12);
  limit(`verify:${req.ip}`, 20);
  limit(`verify:${email.toLowerCase()}`, 10);
  const keys = { account: email, ip: req.ip! };
  assertNotLocked("login", keys);
  const row = findUserByEmail(email);
  const bad = async () => {
    await failed("login", keys, row ? { account: row.id } : {});
    return new HttpError(400, "Code incorrect ou expiré");
  };
  const proof = String(req.body.authKey ?? "");
  if (!row) await burnVerifyAsync(proof);
  if (!row || !(await verifySecretAsync(proof, row.auth_hash)) || !getUserRow(row.id)) throw await bad();
  const f = flags(row.id);
  if (f.email_verified || !f.verify_code_hash || !f.verify_expires || f.verify_expires < Date.now()) throw await bad();
  if (f.verify_attempts >= 5) {
    db.prepare("UPDATE users SET verify_code_hash = NULL, verify_expires = NULL WHERE id = ?").run(row.id);
    throw await bad();
  }
  db.prepare("UPDATE users SET verify_attempts = verify_attempts + 1 WHERE id = ?").run(row.id);
  const a = Buffer.from(sha256(code));
  const b = Buffer.from(f.verify_code_hash);
  if (a.length !== b.length || !timingSafeEqual(a, b)) throw await bad();
  succeeded("login", keys);
  db.prepare("UPDATE users SET email_verified = 1, verify_code_hash = NULL, verify_expires = NULL, verify_attempts = 0 WHERE id = ?").run(row.id);
  checkSuspended(row.id);
  createSession(req, res, row.id);
  res.json({ user: toUser(row) });
});

authApi.post("/resend", async (req, res) => {
  const email = str(req.body.email);
  limit(`resend:${req.ip}`, 10);
  limit(`resend:${email.toLowerCase()}`, 3, 600_000);
  const row = emailEnabled() ? findUserByEmail(email) : undefined;
  if (row && !flags(row.id).email_verified) {
    try {
      await issueCode(row.id, row.email);
    } catch (e) {
      console.error("[mail] code de vérification :", logText(e));
    }
  }
  res.json({ ok: true });
});

authApi.post("/login", async (req, res) => {
  // `email` is an email or a name. Limits and lock count what was typed, never the account it leads to: a lock
  // shared by a name and its email would tell which email goes with a name.
  const login = str(req.body.email);
  const found = findUserForLogin(login);
  const row = found?.row;
  const account = login.trim().toLowerCase();
  limit(`login:${req.ip}`, 20);
  limit(`login:${account}`, 8);
  const keys = { account, ip: req.ip! };
  assertNotLocked("login", keys);
  const authKey = String(req.body.authKey ?? "");
  if (!row || !(await verifySecretAsync(authKey, found!.byName ? row.name_auth_hash! : row.auth_hash))) {
    if (!row) await burnVerifyAsync(authKey);
    await failed("login", keys, row ? { account: row.id } : {});
    throw new HttpError(
      401,
      login.includes("@") ? "Email ou mot de passe incorrect" : "Nom ou mot de passe incorrect (la première fois, ou si un autre compte porte le même nom, utilise ton email)",
    );
  }
  succeeded("login", keys);
  if (!flags(row.id).email_verified) coded(403, "Vérifie ton email pour te connecter.", "EMAIL_NOT_VERIFIED");
  checkSuspended(row.id);
  // Password right, second factor on: no session and no keys until the code is given (POST /mfa).
  if (row.totp_enabled) {
    res.json({ mfaRequired: true, mfaToken: issueMfaToken(row.id, found!.byName ? "login-name" : "login") });
    return;
  }
  finishLogin(req, res, row, found!.byName);
});

/** Name login credentials from a request body (all three, or none). */
function nameCreds(b: any): Promise<[string, string, string] | null> | null {
  if (b?.nameSalt === undefined && b?.nameAuthKey === undefined && b?.nameEncPrivateKey === undefined) return null;
  return hashSecretAsync(blob(b.nameAuthKey, 100)).then((h) => [blob(b.nameSalt, 64), h, blob(b.nameEncPrivateKey, 400)]);
}

function setNameCreds(id: string, c: [string, string, string] | null) {
  db.prepare("UPDATE users SET name_salt = ?, name_auth_hash = ?, name_enc_private_key = ? WHERE id = ?").run(c?.[0] ?? null, c?.[1] ?? null, c?.[2] ?? null, id);
}

/** Opens the session and answers a login: the user and the encrypted private key. */
function finishLogin(req: Request, res: Response, row: UserRow, byName = false) {
  createSession(req, res, row.id);
  const when = new Date().toLocaleString("fr-FR", { dateStyle: "full", timeStyle: "short" });
  notify(req, [row.id], "newLogin", "Excalibash : nouvelle connexion à ton compte", () => ({
    title: "Nouvelle connexion à ton compte",
    lines: [`Quelqu'un vient de se connecter à ton compte Excalibash le **${when}**, depuis l'adresse **${req.ip}**.`],
    button: mailLink(req, "/account", "Changer mon mot de passe"),
    note: "Si c'est toi, tu n'as rien à faire. Sinon, change ton mot de passe tout de suite : les autres appareils seront déconnectés.",
  }));
  res.json({ user: toUser(row), keys: { publicKey: row.public_key, encPrivateKey: byName ? row.name_enc_private_key : row.enc_private_key } });
}

const BAD_CODE = "Code incorrect";

/** Counts a wrong second-factor code (journal, delay, lock) and answers: always the same 401. */
async function badCode(userId: string | undefined, ip: string): Promise<HttpError> {
  await failed("mfa", { account: userId, ip });
  return new HttpError(401, BAD_CODE);
}

/**
 * Step 2 of a login with a second factor: the token from /login plus a TOTP or a backup code. A wrong code, an
 * unknown or expired token all look the same; the token is destroyed at its 5th wrong code.
 */
authApi.post("/mfa", async (req, res) => {
  limit(`mfa:${req.ip}`, 60);
  const token = typeof req.body.mfaToken === "string" ? req.body.mfaToken.slice(0, 100) : "";
  // The token remembers whether the password was the name's: the answer then carries the name's copy of the key.
  const byName = !mfaTokenUser(token) && !!mfaTokenUser(token, "login-name");
  const userId = mfaTokenUser(token, byName ? "login-name" : "login");
  const keys = { account: userId, ip: req.ip! };
  assertNotLocked("mfa", keys);
  const row = userId ? getUserRow(userId) : undefined;
  if (!row) throw await badCode(userId, req.ip!);
  const used = checkSecondFactor(row, String(req.body.code ?? "").slice(0, 40));
  if (!used) {
    strikeMfaToken(token);
    throw await badCode(row.id, req.ip!);
  }
  dropMfaToken(token);
  succeeded("mfa", keys);
  if (used === "backup") securityEvent("mfa_backup_used", { account: row.id, remaining: backupRemaining(row.id) });
  if (!flags(row.id).email_verified) coded(403, "Vérifie ton email pour te connecter.", "EMAIL_NOT_VERIFIED");
  checkSuspended(row.id);
  finishLogin(req, res, row, byName);
});

/** The account whose recovery key the request proves (401 otherwise); failures are counted like logins. */
async function checkRecoveryKey(req: Request): Promise<UserRow> {
  const email = str(req.body.email);
  limit(`recover:${req.ip}`, 5);
  const keys = { account: email, ip: req.ip! };
  assertNotLocked("recover", keys);
  const row = findUserByEmail(email);
  const proof = String(req.body.recoveryAuth ?? "");
  if (!row || !(await verifySecretAsync(proof, row.recovery_auth_hash))) {
    if (!row) await burnVerifyAsync(proof);
    await failed("recover", keys, row ? { account: row.id } : {});
    throw new HttpError(401, "Email ou clé de récupération incorrecte");
  }
  succeeded("recover", keys);
  return row;
}

/**
 * Step 1 of account recovery: prove the recovery key, receive the private key encrypted under it. With a second
 * factor, nothing but `mfaRequired` comes back until a valid `mfaCode` is given; the answer then also carries a
 * one-time token that step 2 requires.
 */
authApi.post("/recover", async (req, res) => {
  const row = await checkRecoveryKey(req);
  checkSuspended(row.id);
  let mfaToken: string | undefined;
  if (row.totp_enabled) {
    const code = typeof req.body.mfaCode === "string" ? req.body.mfaCode.slice(0, 40) : "";
    if (!code) {
      res.json({ mfaRequired: true });
      return;
    }
    const keys = { account: row.id, ip: req.ip! };
    assertNotLocked("mfa", keys);
    const used = checkSecondFactor(row, code);
    if (!used) throw await badCode(row.id, req.ip!);
    succeeded("mfa", keys);
    if (used === "backup") securityEvent("mfa_backup_used", { account: row.id, remaining: backupRemaining(row.id) });
    mfaToken = issueMfaToken(row.id, "recover");
  }
  res.json({ userId: row.id, publicKey: row.public_key, recoveryEncPrivateKey: row.recovery_enc_private_key, mfaToken });
});

/** Step 2: set a new password (re-encrypted private key), logging out every other session. */
authApi.post("/recover/finish", async (req, res) => {
  const row = await checkRecoveryKey(req);
  checkSuspended(row.id);
  // The recovery key alone must not get around the second factor: step 1 gave a token for a valid code.
  const mfaToken = typeof req.body.mfaToken === "string" ? req.body.mfaToken.slice(0, 100) : "";
  if (row.totp_enabled) {
    const keys = { account: row.id, ip: req.ip! };
    assertNotLocked("mfa", keys);
    if (mfaTokenUser(mfaToken, "recover") !== row.id) {
      strikeMfaToken(mfaToken);
      throw await badCode(row.id, req.ip!);
    }
    dropMfaToken(mfaToken);
  }
  const nameAfter = await nameCreds(req.body);
  db.prepare("UPDATE users SET auth_hash = ?, kdf_salt = ?, enc_private_key = ? WHERE id = ?").run(
    await hashSecretAsync(blob(req.body.authKey, 100)),
    blob(req.body.salt, 64),
    blob(req.body.encPrivateKey, 400),
    row.id,
  );
  // The name's credentials follow the password: replaced, or dropped.
  setNameCreds(row.id, nameAfter);
  db.prepare("DELETE FROM sessions WHERE user_id = ?").run(row.id);
  dropUserTunnelSessions(row.id);
  dropMfaTokensOf(row.id);
  // Live boards opened with the old sessions are cut too (the client reconnects if it still can).
  kickUser(row.id, 4001, "session terminée");
  createSession(req, res, row.id);
  res.json({ user: toUser(row), keys: { publicKey: row.public_key, encPrivateKey: blob(req.body.encPrivateKey, 400) } });
});

authApi.post("/logout", (req, res) => {
  const user = userFromRequest(req);
  destroySession(req, res);
  if (user) kickUser(user.id, 4001, "session terminée");
  res.json({ ok: true });
});

authApi.use(requireUser);

authApi.get("/me", (req, res) => {
  const row = getUserRow(req.user!.id)!;
  res.json({ user: req.user, encVault: row.enc_vault });
});

/** Material needed to unlock the private key on a device that has a session but no key yet. */
authApi.get("/keys", (req, res) => {
  const row = getUserRow(req.user!.id)!;
  res.json({ salt: row.kdf_salt, publicKey: row.public_key, encPrivateKey: row.enc_private_key });
});

authApi.patch("/me", (req, res) => {
  const name = displayName(req.body.name);
  if (name) {
    const same = name.toLowerCase() === req.user!.name.toLowerCase();
    db.prepare("UPDATE users SET name = ?, name_since = CASE WHEN ? THEN name_since ELSE ? END WHERE id = ?").run(name, same ? 1 : 0, Date.now(), req.user!.id);
  }
  res.json({ user: { ...req.user, name: name || req.user!.name } });
});

authApi.put("/vault", (req, res) => {
  db.prepare("UPDATE users SET enc_vault = ? WHERE id = ?").run(blob(req.body.encVault, 2_000_000), req.user!.id);
  res.json({ ok: true });
});

authApi.post("/password", async (req, res) => {
  limit(`pw:${req.user!.id}`, 5);
  const keys = { account: req.user!.id, ip: req.ip! };
  assertNotLocked("reauth", keys);
  const row = getUserRow(req.user!.id)!;
  if (!verifySecret(String(req.body.authKey ?? ""), row.auth_hash)) {
    await failed("reauth", keys);
    throw new HttpError(400, "Mot de passe actuel incorrect");
  }
  succeeded("reauth", keys);
  const nameAfter = await nameCreds(req.body);
  db.prepare("UPDATE users SET auth_hash = ?, kdf_salt = ?, enc_private_key = ? WHERE id = ?").run(
    hashSecret(blob(req.body.newAuthKey, 100)),
    blob(req.body.newSalt, 64),
    blob(req.body.newEncPrivateKey, 400),
    row.id,
  );
  setNameCreds(row.id, nameAfter);
  // Every other device must log in again with the new password.
  db.prepare("DELETE FROM sessions WHERE user_id = ? AND token_hash != ?").run(row.id, currentSessionHash(req) ?? "");
  dropUserTunnelSessions(row.id, currentSessionHash(req) ?? "");
  dropMfaTokensOf(row.id);
  kickUser(row.id, 4001, "session terminée");
  res.json({ ok: true });
});

/**
 * Sets up logging in with the name (accounts made before it, or after it was dropped). The current password
 * must be proven: a stolen session alone can't add a second password.
 */
authApi.post("/name-login", async (req, res) => {
  limit(`pw:${req.user!.id}`, 5);
  const keys = { account: req.user!.id, ip: req.ip! };
  assertNotLocked("reauth", keys);
  const row = getUserRow(req.user!.id)!;
  if (!(await verifySecretAsync(String(req.body.authKey ?? ""), row.auth_hash))) {
    await failed("reauth", keys);
    throw new HttpError(400, "Mot de passe incorrect");
  }
  succeeded("reauth", keys);
  const c = await nameCreds(req.body);
  if (!c) throw new HttpError(400, "Requête invalide");
  setNameCreds(row.id, c);
  res.json({ ok: true });
});

/**
 * Public key lookup for sharing. With an "@": exact email, found only if they allow it (or we already found
 * them that way). Otherwise: name search (exact or prefix) among accounts findable by name (or co-members). Misses all look alike, and an
 * email is only returned to people allowed to know it.
 */
authApi.get("/lookup", (req, res) => {
  const me = req.user!.id;
  limit(`lookup:${me}`, 30);
  const q = str(req.query.q ?? req.query.email, 100);
  const out = (r: UserRow) => ({
    id: r.id,
    name: r.name,
    publicKey: r.public_key,
    color: r.color,
    ...(knowsEmail(me, r) ? { email: r.email } : {}),
  });
  if (q.includes("@")) {
    const row = findUserByEmail(q);
    // An unverified account may use someone else's address; a suspended one can't receive anything.
    const usable = row && (row.id === me || (flags(row.id).email_verified && !flags(row.id).suspended));
    if (!row || !usable || !knowsEmail(me, row)) throw new HttpError(404, "Aucun compte trouvé");
    if (row.id !== me) db.prepare("INSERT OR IGNORE INTO known_emails (user_id, contact_id) VALUES (?, ?)").run(me, row.id);
    res.json({ users: [out(row)] });
    return;
  }
  if (q.length < 2) {
    res.json({ users: [] });
    return;
  }
  const like = q.toLowerCase().replace(/[\\%_]/g, "\\$&") + "%";
  const rows = db
    .prepare(
      `SELECT * FROM users u WHERE u.id != ? AND u.suspended = 0 AND u.email_verified = 1 AND lower(u.name) LIKE ? ESCAPE '\\'
         AND (u.findable_name = 1 OR EXISTS (SELECT 1 FROM grants g1 JOIN grants g2 ON g2.item_id = g1.item_id WHERE g1.user_id = ? AND g2.user_id = u.id))
       ORDER BY (lower(u.name) = ?) DESC, lower(u.name) LIMIT 8`,
    )
    .all(me, like, me, q.toLowerCase()) as UserRow[];
  res.json({ users: rows.map(out) });
});

export function newInviteToken(): string {
  return randomBytes(24).toString("base64url");
}

// Keeps the machine-readable `code` of errors thrown by `coded` (the global handler only sends the message).
authApi.use((err: any, _req: Request, res: Response, next: NextFunction) => {
  if (err instanceof HttpError && typeof (err as any).code === "string") {
    res.status(err.status).json({ error: err.message, code: (err as any).code });
    return;
  }
  next(err);
});

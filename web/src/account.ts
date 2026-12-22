// Account key management: the password never leaves the browser, the private key is only
// ever stored encrypted on the server and as a non-extractable CryptoKey in IndexedDB.
import { api, type User } from "./api.ts";
import { solveChallenge, type Challenge } from "./pow.ts";
import {
  AAD,
  box,
  deriveAccountKeys,
  formatRecoveryKey,
  generateKeyPair,
  importPrivateKey,
  parseRecoveryKey,
  publicKeyOf,
  randomBytes,
  randomId,
  recoveryKeys,
  toB64,
  unbox,
  type KeyPair,
} from "./crypto.ts";

const DB = "excalibash";
const STORE = "keys";

function idb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB, 1);
    req.onupgradeneeded = () => req.result.createObjectStore(STORE);
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function idbOp<T>(mode: IDBTransactionMode, fn: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  const db = await idb();
  return new Promise((resolve, reject) => {
    const req = fn(db.transaction(STORE, mode).objectStore(STORE));
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

export async function storeKeys(userId: string, kp: KeyPair): Promise<void> {
  await idbOp("readwrite", (s) => s.put({ priv: kp.priv, pub: kp.pub }, userId));
}

export async function loadKeys(userId: string): Promise<KeyPair | null> {
  try {
    const v = (await idbOp("readonly", (s) => s.get(userId))) as { priv: CryptoKey; pub: Uint8Array } | undefined;
    return v ? { priv: v.priv, pub: new Uint8Array(v.pub) } : null;
  } catch {
    return null;
  }
}

export async function forgetKeys(): Promise<void> {
  try {
    await idbOp("readwrite", (s) => s.clear());
  } catch {
    /* nothing stored */
  }
}

/**
 * Decrypts the private key and derives its public key locally. A public key supplied by the
 * server is never trusted: a substituted one would make us seal our own keys for someone else.
 */
async function openKeyPair(pkcs8: Uint8Array, claimedPublicKey: string): Promise<KeyPair> {
  const pub = await publicKeyOf(pkcs8);
  if (toB64(pub) !== claimedPublicKey) throw new Error("La clé publique fournie par le serveur ne correspond pas à ta clé privée : connexion refusée.");
  return { priv: await importPrivateKey(pkcs8), pub };
}


export type Session = { user: User; keys: KeyPair };

/**
 * What logging in with the name needs, for this password: its own salt (so it can't be matched with the
 * email's), proof and copy of the private key. One more key derivation, done where the password is known.
 */
async function nameLoginFields(password: string, userId: string, pkcs8: Uint8Array) {
  const nameSalt = toB64(randomBytes(16));
  const k = await deriveAccountKeys(password, nameSalt);
  return { nameSalt, nameAuthKey: k.authKey, nameEncPrivateKey: await box(k.masterKey, pkcs8, AAD.priv(userId)) };
}

export type Registered = Session & { recoveryKey: string };
/** Account created but the email is not verified yet: keys stay in memory until the code is accepted. */
export type PendingRegistration = { needsVerification: true; email: string; authKey: string; keys: KeyPair; recoveryKey: string };

export async function register(o: {
  email: string;
  name: string;
  password: string;
  invite?: string | null;
  setupCode?: string;
}): Promise<Registered | PendingRegistration> {
  const id = randomId();
  const salt = toB64(randomBytes(16));
  const { authKey, masterKey } = await deriveAccountKeys(o.password, salt);
  const kp = await generateKeyPair();
  const recoveryRaw = randomBytes(32);
  const rec = await recoveryKeys(recoveryRaw);
  const pow = await solveChallenge(await api.get<Challenge>("/auth/challenge"));
  const r = await api.post<{ user?: User; needsVerification?: boolean }>("/auth/register", {
    pow,
    website: "",
    id,
    email: o.email,
    name: o.name,
    invite: o.invite || undefined,
    setupCode: o.setupCode || undefined,
    salt,
    authKey,
    publicKey: toB64(kp.pub),
    encPrivateKey: await box(masterKey, kp.pkcs8, AAD.priv(id)),
    recoveryEncPrivateKey: await box(rec.recoveryEnc, kp.pkcs8, AAD.priv(id)),
    recoveryAuth: rec.recoveryAuth,
    ...(await nameLoginFields(o.password, id, kp.pkcs8)),
  });
  const keys = { priv: await importPrivateKey(kp.pkcs8), pub: kp.pub };
  if (r.needsVerification || !r.user) return { needsVerification: true, email: o.email, authKey, keys, recoveryKey: formatRecoveryKey(recoveryRaw) };
  await storeKeys(r.user.id, keys);
  return { user: r.user, keys, recoveryKey: formatRecoveryKey(recoveryRaw) };
}

/** Checks the emailed code, then keeps the keys on this device. */
export async function verifyEmail(email: string, code: string, authKey: string, keys: KeyPair): Promise<Session> {
  const r = await api.post<{ user: User }>("/auth/verify", { email, code, authKey });
  await storeKeys(r.user.id, keys);
  return { user: r.user, keys };
}

/** Verification for an account whose keys are not in memory (login path): the caller then logs in. */
export async function checkCode(email: string, code: string, password: string): Promise<void> {
  await api.post("/auth/verify", { email, code, authKey: await authKeyFor(email, password) });
}

export async function resendCode(email: string): Promise<void> {
  await api.post("/auth/resend", { email });
}

/** Password accepted but the account has a second factor: the code finishes the login (or the recovery). */
export type MfaStep = { mfaRequired: true; finish: (code: string) => Promise<Session> };

export async function login(email: string, password: string): Promise<Session | MfaStep> {
  const { salt } = await api.post<{ salt: string }>("/auth/prelogin", { email });
  const { authKey, masterKey } = await deriveAccountKeys(password, salt);
  const r = await api.post<{ user?: User; keys?: { publicKey: string; encPrivateKey: string }; mfaRequired?: boolean; mfaToken?: string }>("/auth/login", { email, authKey });
  const open = async (r: { user: User; keys: { publicKey: string; encPrivateKey: string } }): Promise<Session> => {
    const pkcs8 = await unbox(masterKey, r.keys.encPrivateKey, AAD.priv(r.user.id));
    const keys = await openKeyPair(pkcs8, r.keys.publicKey);
    await storeKeys(r.user.id, keys);
    // Accounts from before name login get it at their next login with the email (in the background).
    if (email.includes("@") && !r.user.nameLogin) {
      void nameLoginFields(password, r.user.id, pkcs8)
        .then((f) => api.post("/auth/name-login", { authKey, ...f }))
        .catch(() => {});
    }
    return { user: r.user, keys };
  };
  if (r.mfaRequired) {
    return { mfaRequired: true, finish: async (code) => open(await api.post("/auth/mfa", { mfaToken: r.mfaToken, code })) };
  }
  return open(r as { user: User; keys: { publicKey: string; encPrivateKey: string } });
}

/** The password as the server wants it proven (for the actions that ask for it again). */
export async function authKeyFor(email: string, password: string): Promise<string> {
  const { salt } = await api.post<{ salt: string }>("/auth/prelogin", { email });
  return (await deriveAccountKeys(password, salt)).authKey;
}

/** A session cookie without keys on this device (cleared storage, new browser profile…). */
export async function unlock(user: User, password: string): Promise<KeyPair> {
  const k = await api.get<{ salt: string; publicKey: string; encPrivateKey: string }>("/auth/keys");
  const { masterKey } = await deriveAccountKeys(password, k.salt);
  let pkcs8: Uint8Array;
  try {
    pkcs8 = await unbox(masterKey, k.encPrivateKey, AAD.priv(user.id));
  } catch {
    throw new Error("Mot de passe incorrect");
  }
  const keys = await openKeyPair(pkcs8, k.publicKey);
  await storeKeys(user.id, keys);
  return keys;
}

export async function recover(email: string, recoveryKey: string, newPassword: string): Promise<Session | MfaStep> {
  const rec = await recoveryKeys(parseRecoveryKey(recoveryKey));
  type Step1 = { userId: string; publicKey: string; recoveryEncPrivateKey: string; mfaToken?: string; mfaRequired?: boolean };
  const step1 = (mfaCode?: string) => api.post<Step1>("/auth/recover", { email, recoveryAuth: rec.recoveryAuth, mfaCode });
  const finish = async (r: Step1): Promise<Session> => {
    const pkcs8 = await unbox(rec.recoveryEnc, r.recoveryEncPrivateKey, AAD.priv(r.userId));
    await openKeyPair(pkcs8, r.publicKey); // refuse before touching the account if the server lies
    const salt = toB64(randomBytes(16));
    const { authKey, masterKey } = await deriveAccountKeys(newPassword, salt);
    const done = await api.post<{ user: User }>("/auth/recover/finish", {
      email,
      recoveryAuth: rec.recoveryAuth,
      mfaToken: r.mfaToken,
      salt,
      authKey,
      encPrivateKey: await box(masterKey, pkcs8, AAD.priv(r.userId)),
      ...(await nameLoginFields(newPassword, r.userId, pkcs8)),
    });
    const keys = await openKeyPair(pkcs8, r.publicKey);
    await storeKeys(done.user.id, keys);
    return { user: done.user, keys };
  };
  const r = await step1();
  // With a second factor the server gives nothing until a code comes with the recovery key: ask for it, then go on.
  if (r.mfaRequired) return { mfaRequired: true, finish: async (code) => finish(await step1(code)) };
  return finish(r);
}

export async function changePassword(user: User, current: string, next: string): Promise<void> {
  const k = await api.get<{ salt: string; encPrivateKey: string }>("/auth/keys");
  const old = await deriveAccountKeys(current, k.salt);
  let pkcs8: Uint8Array;
  try {
    pkcs8 = await unbox(old.masterKey, k.encPrivateKey, AAD.priv(user.id));
  } catch {
    throw new Error("Mot de passe actuel incorrect");
  }
  const newSalt = toB64(randomBytes(16));
  const fresh = await deriveAccountKeys(next, newSalt);
  await api.post("/auth/password", {
    authKey: old.authKey,
    newSalt,
    newAuthKey: fresh.authKey,
    newEncPrivateKey: await box(fresh.masterKey, pkcs8, AAD.priv(user.id)),
    ...(await nameLoginFields(next, user.id, pkcs8)),
  });
}

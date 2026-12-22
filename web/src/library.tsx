// The user's decrypted view of folders and boards, and every operation that has to
// (re)encrypt something: create, rename, move, share, revoke (key rotation), duplicate.
import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { api, type Entry, type RawGrant, type RawItem, type Role, type User } from "./api.ts";
import { useKeys, useUser } from "./auth.tsx";
import {
  AAD,
  boxText,
  fromB64,
  fromUtf8,
  newSymKey,
  randomId,
  sealKey,
  unboxText,
  unsealKey,
  unwrapKey,
  wrapKey,
  box,
  boxJson,
  toB64,
  unbox,
  unboxJson,
  type KeyPair,
  type SymKey,
} from "./crypto.ts";
import { checkContact, listMachines, loadPlacements, pinContact, rekeyLinkedHere, setPlacement as savePlacement } from "./vault.ts";
import { decryptEntry, decryptFile, encryptEntry, encryptPreview, reencryptFile } from "./board/boardCrypto.ts";
import { isRemoteLabel } from "./board/shellLabel.ts";
import { copyDocState, reencryptDoc, sceneDocIds, sealDoc, type StoredDoc } from "./board/docCrypto.ts";

export type Node = Omit<RawItem, "encName" | "keyWrap"> & {
  name: string;
  key: SymKey | null;
  role: Role;
  /** Reached through a grant on this very item. */
  direct: boolean;
  /** Its key also comes from its parent's wrap: whoever holds the parent's key already holds this one. */
  wrapped: boolean;
  /**
   * Its folder's key should open it and does not: an editor broke the link, or the server put it there to
   * have us use a key of its own. It can be read, never written to (and its owner can still rotate its keys).
   */
  suspect: boolean;
  /** Its parent is not visible to us: a top-level entry (own root or shared with us). */
  root: boolean;
  grantedBy: string | null;
};

const RANK: Record<Role, number> = { viewer: 1, editor: 2, owner: 3 };

export async function decryptTree(user: User, keys: KeyPair, items: RawItem[], grants: RawGrant[]): Promise<Map<string, Node>> {
  const raw = new Map(items.map((i) => [i.id, i]));
  const grantOf = new Map(grants.map((g) => [g.itemId, g]));
  const out = new Map<string, Node>();
  const pending = new Map<string, Promise<Node>>();

  const resolve = (id: string): Promise<Node> => {
    let p = pending.get(id);
    if (p) return p;
    p = (async () => {
      const it = raw.get(id)!;
      const grant = grantOf.get(id);
      const parent = it.parentId && raw.has(it.parentId) ? await resolve(it.parentId) : null;
      let key: SymKey | null = null;
      let underParent = false;
      let suspect = false;
      try {
        // An editor can move an item and write its wrap: a bad one must not hide a valid grant.
        const wrapped = parent?.key && it.keyWrap ? await unwrapKey(parent.key, it.keyWrap, AAD.wrap(id, it.parentId!)).catch(() => null) : null;
        // A grant is sealed anonymously: the server could add one under a key of its own. When the
        // parent's wrap (which the server can't forge) also gives the key, both must agree.
        underParent = !!wrapped;
        const granted = grant ? await unsealKey(keys, grant.wrappedKey, AAD.grant(id, user.id)).catch(() => null) : null;
        if (granted && wrapped && !sameBytes(granted.raw, wrapped.raw)) {
          console.warn("[excalibash] clé d'accès contredite par celle du dossier parent : ignorée", id);
          key = wrapped;
        } else key = wrapped ?? granted;
        suspect = !!parent?.key && !wrapped;
      } catch {
        key = null;
      }
      let name = "⚠ illisible";
      if (key) name = await unboxText(key, it.encName, AAD.name(id)).catch(() => "⚠ illisible");
      let role: Role = grant?.role ?? parent?.role ?? "viewer";
      if (grant && parent && RANK[parent.role] > RANK[grant.role]) role = parent.role;
      if (suspect) role = "viewer";
      const { encName: _n, keyWrap: _k, ...rest } = it;
      const node: Node = { ...rest, name, key, role, direct: !!grant, wrapped: underParent, suspect, root: !parent, grantedBy: grant?.grantedBy ?? null };
      out.set(id, node);
      return node;
    })();
    pending.set(id, p);
    return p;
  };

  await Promise.all(items.map((i) => resolve(i.id)));
  return out;
}

// ---- Context ---------------------------------------------------------------------------

type Library = {
  nodes: Map<string, Node>;
  loading: boolean;
  refresh: () => Promise<void>;
  /** My private filing of shared items into my own folders (see vault.ts). */
  placements: Record<string, string | null>;
  place: (itemId: string, folderId: string | null) => Promise<void>;
};

const LibraryContext = createContext<Library>({ nodes: new Map(), loading: true, refresh: async () => {}, placements: {}, place: async () => {} });

export function LibraryProvider({ children }: { children: ReactNode }) {
  const user = useUser();
  const keys = useKeys();
  const [nodes, setNodes] = useState<Map<string, Node>>(new Map());
  const [placements, setPlacements] = useState<Record<string, string | null>>({});
  const [loading, setLoading] = useState(true);

  const refresh = useCallback(async () => {
    const r = await api.get<{ items: RawItem[]; grants: RawGrant[] }>("/tree");
    setNodes(await decryptTree(user, keys, r.items, r.grants));
    setPlacements(await loadPlacements(user, keys).catch(() => ({})));
    setLoading(false);
  }, [user, keys]);

  const place = useCallback(
    async (itemId: string, folderId: string | null) => {
      await savePlacement(user, keys, itemId, folderId);
      setPlacements(await loadPlacements(user, keys));
    },
    [user, keys],
  );

  useEffect(() => {
    refresh().catch((e) => {
      console.error(e);
      setLoading(false);
    });
  }, [refresh]);

  const value = useMemo(() => ({ nodes, loading, refresh, placements, place }), [nodes, loading, refresh, placements, place]);
  return <LibraryContext.Provider value={value}>{children}</LibraryContext.Provider>;
}

export const useLibrary = () => useContext(LibraryContext);

/** Children of a folder (or top-level own items for null), trash excluded. */
export function childrenOf(nodes: Map<string, Node>, parentId: string | null, userId: string): Node[] {
  return [...nodes.values()].filter((n) =>
    parentId === null ? n.root && n.ownerId === userId && n.role === "owner" && !n.deletedAt : n.parentId === parentId && !n.deletedAt,
  );
}

/** Something shared with me (a share or anything inside one): I can only link it into my own folders. */
export const isShared = (n: Node, userId: string) => n.ownerId !== userId;

/** Placement value for the top of "Mes fichiers". */
export const MY_ROOT = "~";

/**
 * Links to shared items I filed in my own folders, by item id -> folder id (null: top of "Mes fichiers").
 * A link whose folder is gone or trashed, or whose item is no longer reachable, is ignored.
 */
export function placedShares(nodes: Map<string, Node>, placements: Record<string, string | null>, userId: string): Map<string, string | null> {
  const out = new Map<string, string | null>();
  for (const [id, folderId] of Object.entries(placements)) {
    const n = nodes.get(id);
    if (!n || !isShared(n, userId) || isInTrash(nodes, n)) continue;
    if (folderId === MY_ROOT) {
      out.set(id, null);
      continue;
    }
    const f = folderId ? nodes.get(folderId) : undefined;
    if (!f || f.kind !== "folder" || f.ownerId !== userId || isInTrash(nodes, f)) continue;
    out.set(id, f.id);
  }
  return out;
}

export function isInTrash(nodes: Map<string, Node>, n: Node): boolean {
  for (let cur: Node | undefined = n, d = 0; cur && d < 128; cur = cur.parentId ? nodes.get(cur.parentId) : undefined, d++) {
    if (cur.deletedAt) return true;
  }
  return false;
}

export function pathOf(nodes: Map<string, Node>, id: string): Node[] {
  const path: Node[] = [];
  for (let cur = nodes.get(id), d = 0; cur && d < 128; cur = cur.parentId ? nodes.get(cur.parentId) : undefined, d++) path.unshift(cur);
  return path;
}

export const sortNodes = (list: Node[], sort: string) =>
  [...list].sort((a, b) => {
    if (a.kind !== b.kind) return a.kind === "folder" ? -1 : 1;
    if (sort === "name") return a.name.localeCompare(b.name, "fr", { sensitivity: "base" });
    if (sort === "created") return b.createdAt - a.createdAt;
    return b.updatedAt - a.updatedAt;
  });

// ---- Operations ------------------------------------------------------------------------

type Ctx = { user: User; keys: KeyPair; nodes: Map<string, Node> };

/** The key to write under, or to hand to someone. */
function trustedKeyOf(ctx: Ctx, id: string): SymKey {
  if (ctx.nodes.get(id)?.suspect) throw new Error("La clé de cet élément n'est pas confirmée par celle de son dossier : rien n'y est écrit par sécurité.");
  return keyOf(ctx, id);
}

function keyOf(ctx: Ctx, id: string): SymKey {
  const k = ctx.nodes.get(id)?.key;
  if (!k) throw new Error("Clé indisponible pour cet élément");
  return k;
}

/** Placement of a new/moved item under `parentId`, or at the user's root. */
async function placement(ctx: Ctx, id: string, key: SymKey, parentId: string | null) {
  if (parentId) return { parentId, keyWrap: await wrapKey(trustedKeyOf(ctx, parentId), key, AAD.wrap(id, parentId)) };
  return { parentId: null, ownerKey: await sealKey(ctx.keys.pub, key, AAD.grant(id, ctx.user.id)) };
}

/** `docs`: shared documents (code, notebooks) as plaintext Yjs states, sealed under the new board's key at creation. */
export type BoardContent = { elements: any[]; files: Record<string, any>; preview?: string | null; docs?: { doc: string; state: Uint8Array }[] };

export async function createItem(ctx: Ctx, kind: "folder" | "board", parentId: string | null, name: string, content?: BoardContent): Promise<string> {
  const id = randomId();
  const key = await newSymKey();
  const board = content
    ? {
        elements: await Promise.all(content.elements.filter((e) => !e.customData?.terminalId).map((e) => encryptEntry(key, id, e))),
        files: Object.fromEntries(
          await Promise.all(Object.entries(content.files ?? {}).map(async ([fid, f]) => [fid, await reencryptFile(null, key, id, fid, f)])),
        ),
        preview: content.preview ? await encryptPreview(key, id, content.preview) : undefined,
        // Epoch 0: the key of a new board is its first generation.
        docs: content.docs?.length ? await Promise.all(content.docs.map((d) => sealDoc(d.doc, d.state, { boardId: id, key, epoch: 0 }))) : undefined,
      }
    : undefined;
  await api.post("/items", { id, kind, encName: await boxText(key, name, AAD.name(id)), ...(await placement(ctx, id, key, parentId)), board });
  return id;
}

export async function renameItem(ctx: Ctx, id: string, name: string) {
  const key = trustedKeyOf(ctx, id);
  await api.patch(`/items/${id}`, { encName: await boxText(key, name, AAD.name(id)) });
}

export async function moveItem(ctx: Ctx, id: string, parentId: string | null) {
  await api.post(`/items/${id}/move`, await placement(ctx, id, keyOf(ctx, id), parentId));
}

export async function fetchBoardContent(key: SymKey, boardId: string): Promise<BoardContent> {
  const c = await api.get<{ elements: Entry[]; files: Record<string, string> }>(`/items/${boardId}/content`);
  const elements = await Promise.all(c.elements.map((e) => decryptEntry(key, boardId, e)));
  const files: Record<string, any> = {};
  for (const [fid, data] of Object.entries(c.files)) files[fid] = await decryptFile(key, boardId, fid, data);
  return { elements, files };
}

export type VersionInfo = { id: number; createdAt: number; count: number; epoch: number };

export const fetchVersions = (boardId: string) => api.get<VersionInfo[]>(`/items/${boardId}/versions`);

/** One history version, decrypted here. Only the images the scene actually shows are decrypted. */
export async function fetchVersionContent(key: SymKey, boardId: string, versionId: number): Promise<BoardContent> {
  const c = await api.get<{ elements: Entry[]; files: Record<string, string> }>(`/items/${boardId}/versions/${versionId}`);
  const elements = await Promise.all(c.elements.map((e) => decryptEntry(key, boardId, e)));
  const files: Record<string, any> = {};
  for (const el of elements) {
    const fid = el.type === "image" && !el.isDeleted ? el.fileId : null;
    if (fid && c.files[fid] && !files[fid]) files[fid] = await decryptFile(key, boardId, fid, c.files[fid]);
  }
  return { elements, files };
}

/**
 * The shared documents (code, notebooks) the scene of a board refers to, decrypted with its key and cleaned of
 * live kernel references, ready to be sealed under another board's key.
 */
export async function fetchBoardDocs(key: SymKey, boardId: string, elements: any[]): Promise<{ doc: string; state: Uint8Array }[]> {
  const wanted = new Set(sceneDocIds(elements));
  if (!wanted.size) return [];
  const stored = await api.get<StoredDoc[]>(`/items/${boardId}/docs`);
  return Promise.all(stored.filter((d) => wanted.has(d.doc)).map((d) => copyDocState(d, { boardId, key })));
}

export async function duplicateBoard(ctx: Ctx, id: string): Promise<string> {
  const node = ctx.nodes.get(id)!;
  const content = await fetchBoardContent(keyOf(ctx, id), id);
  content.preview = await fetchPreview(keyOf(ctx, id), id).catch(() => null);
  // The copy gets its own documents: same ids, re-sealed under its own key (the old key can't read them).
  content.docs = await fetchBoardDocs(keyOf(ctx, id), id, content.elements);
  const parent = node.parentId && ctx.nodes.get(node.parentId);
  // The server says where the board is: its copy only goes under a folder whose key already opens the
  // board, or a made-up parent would receive the content of the copy.
  const target = parent && node.wrapped && RANK[parent.role] >= RANK.editor ? parent.id : null;
  return createItem(ctx, "board", target, `${node.name} (copie)`, content);
}

export async function fetchPreview(key: SymKey, boardId: string): Promise<string | null> {
  const r = await api.get<{ preview: string | null }>(`/items/${boardId}/preview`);
  return r.preview ? unboxText(key, r.preview, AAD.preview(boardId)) : null;
}

// ---- Sharing ---------------------------------------------------------------------------

export type Member = { userId: string; role: Role; name: string; email?: string | null; publicKey: string; color: string };

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((x, i) => x === b[i]);
}

/**
 * Seals the item key for someone. A key that differs from the one pinned for that person
 * (or that email) is refused unless the user explicitly verified the new fingerprint.
 * `existing`: the person already has access (role change), so their key must already be pinned.
 */
export async function shareItem(ctx: Ctx, id: string, target: { id: string; name?: string; email?: string | null; publicKey: string }, role: Role, verifiedChange = false, existing = false) {
  const check = verifiedChange ? "match" : await checkContact(ctx.user, ctx.keys, target.id, target.email, target.publicKey);
  if (check === "changed" || (existing && check === "new")) {
    throw new Error(`La clé de ${target.name ?? target.email ?? "cette personne"} a changé ou n'est pas connue de ce navigateur : vérifie son empreinte avant de continuer.`);
  }
  const wrappedKey = await sealKey(fromB64(target.publicKey), trustedKeyOf(ctx, id), AAD.grant(id, target.id));
  await api.put(`/items/${id}/grants/${target.id}`, { role, wrappedKey });
  await pinContact(ctx.user, ctx.keys, target.id, target.email, target.publicKey, target.name);
}

export { checkContact };

type RotatedSession = { id: string; boardId: string; machineId: string; machineOwnerId: string | null; keyForBoard: string; keyForAgent?: string; encLabel: string };

type RotationSnapshot = {
  snapshotAt: number;
  items: { id: string; kind: string; parentId: string | null; encName: string; keyWrap: string | null; epoch: number }[];
  boards: { id: string; elements: Entry[]; files: Record<string, string>; preview: string | null }[];
  terminals: RotatedSession[];
  webs?: RotatedSession[];
  grants: { itemId: string; userId: string; role: Role; name: string; email: string | null; publicKey: string }[];
};

/**
 * What the agent was given for a session (its key, and its target if it has one), read back from the
 * payload sealed under the machine auth key. Null unless the session's board key wrap holds the same
 * key: the server lists the sessions, and must not get one of another board or machine re-keyed here.
 */
async function agentPayload(auth: SymKey, boardKey: SymKey, s: RotatedSession, agentAad: string, boardAad: string): Promise<{ k: string; [field: string]: unknown } | null> {
  try {
    const plain = await unbox(auth, s.keyForAgent!, agentAad);
    const payload = plain.length === 32 ? { k: toB64(plain) } : JSON.parse(fromUtf8(plain));
    const onBoard = await unwrapKey(boardKey, s.keyForBoard, boardAad);
    return sameBytes(fromB64(payload.k), onBoard.raw) ? payload : null;
  } catch {
    return null;
  }
}

/**
 * Revokes access and rotates every key below `rootId`: names, wraps, elements, files,
 * previews, grants and terminal keys are all re-encrypted under fresh keys.
 *
 * Anything that can't be read with the old keys (corrupted, or planted by an editor to block this
 * revocation) is left out instead of stopping it: otherwise one bad element, file, name or key wrap
 * would let a member keep their access for good. Resolves to the number of such parts.
 */
export async function revokeAccess(ctx: Ctx, rootId: string, userId: string, onProgress?: (msg: string) => void): Promise<{ skipped: number }> {
  for (let attempt = 0; attempt < 3; attempt++) {
    let skipped = 0;
    /** Old ciphertext that doesn't decrypt: counted and left out (or replaced), never fatal. */
    const readable = async <T,>(p: Promise<T>): Promise<T | undefined> => {
      try {
        return await p;
      } catch {
        skipped++;
        return undefined;
      }
    };
    onProgress?.("Récupération du contenu chiffré…");
    const snap = await api.get<RotationSnapshot>(`/items/${rootId}/rotation`);
    const root = snap.items.find((i) => i.id === rootId)!;

    // The person being removed must not get the new keys through another door: a second account with the
    // same key or email, or a share of their own on something inside.
    const gone = snap.grants.find((g) => g.itemId === rootId && g.userId === userId);
    const same = (g: RotationSnapshot["grants"][number]) => g.userId === userId || (!!gone && (g.publicKey === gone.publicKey || (!!g.email && g.email.toLowerCase() === gone.email?.toLowerCase())));
    const other = snap.grants.find((g) => !(g.itemId === rootId && g.userId === userId) && g.userId !== ctx.user.id && same(g));
    if (other) {
      const where = ctx.nodes.get(other.itemId)?.name ?? "un élément de ce dossier";
      throw new Error(`${other.name} a aussi un accès direct à « ${where} »${other.userId === userId ? "" : " (même clé ou même email, autre compte)"} : retire-le d'abord, puis recommence.`);
    }

    // Old keys, re-derived from the snapshot itself (not from a possibly stale cache). An item whose
    // wrap doesn't open (nor, then, anything below it) has no old key: its content is unreadable to
    // every member anyway, and it starts over empty under its new key.
    const oldKeys = new Map<string, SymKey>([[rootId, keyOf(ctx, rootId)]]);
    const children = new Map<string, typeof snap.items>();
    for (const i of snap.items) if (i.parentId) children.set(i.parentId, [...(children.get(i.parentId) ?? []), i]);
    const queue = [rootId];
    while (queue.length) {
      const pid = queue.shift()!;
      const pk = oldKeys.get(pid);
      for (const c of children.get(pid) ?? []) {
        if (pk && !oldKeys.has(c.id)) {
          const k = await readable(unwrapKey(pk, c.keyWrap!, AAD.wrap(c.id, pid)));
          if (k) oldKeys.set(c.id, k);
        }
        queue.push(c.id);
      }
    }
    // The snapshot names the parent folder, whose key wraps our new root key. The server could name one
    // whose key it knows: only a folder that already opens the item is used. Otherwise (or if an editor
    // broke the wrap) nobody gets the key that way, and we keep access through our own grant.
    let parentKey: SymKey | null = null;
    if (root.parentId) {
      const pk = ctx.nodes.get(root.parentId)?.key;
      const cur = pk && root.keyWrap ? await unwrapKey(pk, root.keyWrap, AAD.wrap(rootId, root.parentId)).catch(() => null) : null;
      if (pk && cur && sameBytes(cur.raw, keyOf(ctx, rootId).raw)) parentKey = pk;
      else {
        if (!snap.grants.some((g) => g.itemId === rootId && g.userId === ctx.user.id)) {
          throw new Error("Le dossier parent n'ouvre pas cet élément : rotation annulée par sécurité.");
        }
        skipped++;
        parentKey = await newSymKey();
      }
    }
    const newKeys = new Map<string, SymKey>();
    for (const i of snap.items) newKeys.set(i.id, await newSymKey());
    const oldKeyOf = (id: string) => oldKeys.get(id);

    onProgress?.("Re-chiffrement des noms et des clés…");
    const items = await Promise.all(
      snap.items.map(async (i) => {
        const ok = oldKeyOf(i.id);
        const name = (ok && (await readable(unboxText(ok, i.encName, AAD.name(i.id))))) || "Sans nom (illisible)";
        let keyWrap: string | null = null;
        if (i.id === rootId) {
          if (parentKey) keyWrap = await wrapKey(parentKey, newKeys.get(i.id)!, AAD.wrap(i.id, root.parentId!));
        } else {
          keyWrap = await wrapKey(newKeys.get(i.parentId!)!, newKeys.get(i.id)!, AAD.wrap(i.id, i.parentId!));
        }
        return { id: i.id, encName: await boxText(newKeys.get(i.id)!, name, AAD.name(i.id)), keyWrap };
      }),
    );

    onProgress?.(`Re-chiffrement de ${snap.boards.length} tableau(x)…`);
    const boards = await Promise.all(
      snap.boards.map(async (b) => {
        const nk = newKeys.get(b.id)!;
        // No old key (its wrap didn't open): everything in it is unreadable, a throwaway key says so.
        const ok = oldKeyOf(b.id) ?? (await newSymKey());
        const elements: Entry[] = [];
        for (const e of b.elements) {
          const plain = await readable(decryptEntry(ok, b.id, e));
          if (plain) elements.push(await encryptEntry(nk, b.id, plain));
        }
        const files: Record<string, string> = {};
        for (const [fid, c] of Object.entries(b.files)) {
          const r = await readable(reencryptFile(ok, nk, b.id, fid, c));
          if (r !== undefined) files[fid] = r;
        }
        const svg = b.preview ? await readable(unboxText(ok, b.preview, AAD.preview(b.id))) : undefined;
        const preview = svg !== undefined ? await boxText(nk, svg, AAD.preview(b.id)) : null;
        // Shared documents (code, notebooks) are merged and re-encrypted as one snapshot each, never dropped.
        // The server refuses the rotation if one of them was written since (409: we start over).
        const stored = await api.get<StoredDoc[]>(`/items/${b.id}/docs`);
        const epoch = snap.items.find((i) => i.id === b.id)!.epoch + 1;
        // Unreadable parts are left out rather than blocking the revocation (counted, reported below).
        const docs = await Promise.all(
          stored.map(async (d) => {
            const { skipped: n, ...r } = await reencryptDoc(b.id, d, ok, nk, epoch);
            skipped += n;
            return r;
          }),
        );
        return { id: b.id, elements, files, preview, docs };
      }),
    );

    if (skipped) {
      console.warn("[excalibash] rotation: unreadable parts were left out", skipped);
      onProgress?.(`${skipped} élément(s) illisible(s) écarté(s)…`);
    }
    onProgress?.("Nouvelles clés pour les membres restants…");
    const grants = [];
    for (const g of snap.grants) {
      if (g.itemId === rootId && g.userId === userId) continue;
      // New keys only go to keys we pinned when sharing: a member (or key) slipped in by the server gets nothing.
      if (g.userId !== ctx.user.id && (await checkContact(ctx.user, ctx.keys, g.userId, g.email, g.publicKey)) !== "match") {
        throw new Error(`Clé non vérifiée pour ${g.name} : rotation annulée par sécurité.`);
      }
      const pub = g.userId === ctx.user.id ? ctx.keys.pub : fromB64(g.publicKey);
      grants.push({ itemId: g.itemId, userId: g.userId, wrappedKey: await sealKey(pub, newKeys.get(g.itemId)!, AAD.grant(g.itemId, g.userId)) });
    }

    // Terminals on machines whose auth key we hold (ours, or shared with us directly) get a fresh
    // key, and keep their target (a device stays a device); the others are closed by the server.
    const machines = new Map((await listMachines(ctx.keys)).filter((m) => m.access !== "board").map((m) => [m.id, m]));
    const terminals = [];
    for (const t of snap.terminals) {
      const m = machines.get(t.machineId);
      if (!m) continue;
      const tk = oldKeyOf(t.boardId);
      const old = tk && (await agentPayload(m.auth, tk, t, AAD.termAgent(t.id), AAD.termKey(t.boardId, t.id)));
      if (!tk || !old) continue;
      const label = (await unboxText(tk, t.encLabel, AAD.termLabel(t.boardId, t.id)).catch(() => null)) || m.name;
      // Sessions rotated before targets were kept lost theirs: restarting one would open a local shell.
      if (!old.target && isRemoteLabel(label)) continue;
      const kt = await newSymKey();
      const nk = newKeys.get(t.boardId)!;
      terminals.push({
        id: t.id,
        keyForBoard: await wrapKey(nk, kt, AAD.termKey(t.boardId, t.id)),
        keyForAgent: old.target
          ? await boxJson(m.auth, { ...old, k: toB64(kt.raw) }, AAD.termAgent(t.id))
          : await box(m.auth, kt.raw, AAD.termAgent(t.id)),
        encLabel: await boxText(nk, label, AAD.termLabel(t.boardId, t.id)),
      });
    }

    // Web tunnels on our machines too. What the agent opens comes from its own payload, never from the
    // label, which any editor can write.
    const webs = [];
    for (const w of snap.webs ?? []) {
      const m = machines.get(w.machineId);
      if (!m) continue;
      const wk = oldKeyOf(w.boardId);
      const old = wk && (await agentPayload(m.auth, wk, w, AAD.webAgent(w.id), AAD.webKey(w.boardId, w.id)));
      const target = wk ? await unboxJson(wk, w.encLabel, AAD.webLabel(w.boardId, w.id)).catch(() => null) : null;
      if (!old || !target) continue;
      const kw = await newSymKey();
      const nk = newKeys.get(w.boardId)!;
      webs.push({
        id: w.id,
        keyForBoard: await wrapKey(nk, kw, AAD.webKey(w.boardId, w.id)),
        keyForAgent: await boxJson(m.auth, { ...old, k: toB64(kw.raw) }, AAD.webAgent(w.id)),
        encLabel: await boxJson(nk, target, AAD.webLabel(w.boardId, w.id)),
      });
    }

    onProgress?.("Envoi…");
    try {
      await api.post(`/items/${rootId}/revoke`, { userId, snapshotAt: snap.snapshotAt, items, boards, grants, terminals, webs });
      for (const b of snap.boards) {
        const ok = oldKeyOf(b.id);
        if (ok) await rekeyLinkedHere(b.id, ok, newKeys.get(b.id)!);
      }
      return { skipped };
    } catch (e: any) {
      if (e?.status !== 409 || attempt === 2) throw e;
    }
  }
  throw new Error("Rotation impossible");
}

export function useLibraryCtx(): Ctx {
  const user = useUser();
  const keys = useKeys();
  const { nodes } = useLibrary();
  return { user, keys, nodes };
}


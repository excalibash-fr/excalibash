// Folders of the machine list: their names and which machine goes in which. Stored server-side
// encrypted under the user's vault key (like the personal library): the server sees neither.
// The grouping itself is pure (machineFolders.test.ts).

export type Folder = { id: string; name: string };
export type MachineFolders = { folders: Folder[]; of: Record<string, string> };

export const EMPTY_FOLDERS: MachineFolders = { folders: [], of: {} };

const collator = new Intl.Collator("fr", { numeric: true, sensitivity: "base" });
/** Natural order: pc2 before pc10. */
export const byName = <T extends { name: string }>(a: T, b: T) => collator.compare(a.name, b.name);

/** Accepts only a well-formed value (the blob is ours, but a bad one must not break the page). */
export function sanitize(v: unknown): MachineFolders {
  const raw = v as Partial<MachineFolders> | null;
  const folders = Array.isArray(raw?.folders)
    ? raw.folders.filter((f): f is Folder => !!f && typeof f.id === "string" && typeof f.name === "string").map((f) => ({ id: f.id.slice(0, 64), name: f.name.slice(0, 200) }))
    : [];
  const ids = new Set(folders.map((f) => f.id));
  const of: Record<string, string> = {};
  if (raw?.of && typeof raw.of === "object") for (const [m, f] of Object.entries(raw.of)) if (typeof f === "string" && ids.has(f)) of[m] = f;
  return { folders, of };
}

/** A machine matches the search by its name, its host name or its owner's name. */
export function matches(m: { name: string; hostname?: string | null; ownerName?: string | null }, query: string): boolean {
  const q = query.trim().toLocaleLowerCase("fr");
  if (!q) return true;
  return [m.name, m.hostname, m.ownerName].some((s) => !!s && s.toLocaleLowerCase("fr").includes(q));
}

export type Group<M> = { folder: Folder | null; machines: M[] };

/**
 * The machines in their folders (by name), then those in none. Empty folders are kept when
 * `keepEmpty` (to drop machines into them), except while searching.
 */
export function groupMachines<M extends { id: string; name: string; hostname?: string | null; ownerName?: string | null }>(
  machines: M[],
  data: MachineFolders,
  query = "",
  keepEmpty = true,
): Group<M>[] {
  const shown = machines.filter((m) => matches(m, query)).sort(byName);
  const groups: Group<M>[] = [...data.folders].sort(byName).map((folder) => ({ folder, machines: shown.filter((m) => data.of[m.id] === folder.id) }));
  const loose = shown.filter((m) => !data.folders.some((f) => f.id === data.of[m.id]));
  return [...groups.filter((g) => g.machines.length || (keepEmpty && !query.trim())), ...(loose.length ? [{ folder: null, machines: loose }] : [])];
}

/** `data` with machine `machineId` moved into `folderId` (null: out of any folder). */
export function moveTo(data: MachineFolders, machineId: string, folderId: string | null): MachineFolders {
  const of = { ...data.of };
  if (folderId) of[machineId] = folderId;
  else delete of[machineId];
  return { ...data, of };
}

/** `data` without folder `folderId`: its machines go back to no folder. */
export function removeFolder(data: MachineFolders, folderId: string): MachineFolders {
  return { folders: data.folders.filter((f) => f.id !== folderId), of: Object.fromEntries(Object.entries(data.of).filter(([, f]) => f !== folderId)) };
}

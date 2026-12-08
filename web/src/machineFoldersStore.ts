// Loading and saving the machine folders (see machineFolders.ts), encrypted under the vault key.
import { useCallback, useEffect, useState } from "react";
import { api, type User } from "./api.ts";
import { AAD, boxJson, unboxJson, vaultKey, type KeyPair } from "./crypto.ts";
import { EMPTY_FOLDERS, sanitize, type MachineFolders } from "./machineFolders.ts";

let cache: { userId: string; data: MachineFolders } | null = null;
const listeners = new Set<(d: MachineFolders) => void>();

async function load(user: User, keys: KeyPair): Promise<MachineFolders> {
  if (cache?.userId === user.id) return cache.data;
  const r = await api.get<{ encFolders: string | null }>("/machine-folders");
  const data = r.encFolders ? sanitize(await unboxJson(await vaultKey(keys), r.encFolders, AAD.machineFolders(user.id))) : EMPTY_FOLDERS;
  cache = { userId: user.id, data };
  return data;
}

async function save(user: User, keys: KeyPair, data: MachineFolders) {
  cache = { userId: user.id, data };
  for (const fn of listeners) fn(data);
  await api.put("/machine-folders", { encFolders: await boxJson(await vaultKey(keys), data, AAD.machineFolders(user.id)) });
}

/** The user's machine folders, and a setter that saves them (the page updates at once). */
export function useMachineFolders(user: User, keys: KeyPair): [MachineFolders | null, (next: MachineFolders) => Promise<void>] {
  const [data, setData] = useState<MachineFolders | null>(cache?.userId === user.id ? cache.data : null);
  useEffect(() => {
    let live = true;
    // On a failure, stay at null (no folder actions): saving from an empty fallback would erase the
    // real folders on the server.
    load(user, keys).then(
      (d) => live && setData(d),
      () => undefined,
    );
    listeners.add(setData);
    return () => {
      live = false;
      listeners.delete(setData);
    };
  }, [user, keys]);
  const update = useCallback((next: MachineFolders) => save(user, keys, next), [user, keys]);
  return [data, update];
}

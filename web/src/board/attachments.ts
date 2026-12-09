// Files attached to a board (PDF, images, text, anything else). The bytes ride in the board's
// Excalidraw files (end-to-end encrypted and synced like pasted images); the scene holds a small
// tile (an embed) that names the file. A double-click opens PDF, images and text in a viewer;
// other files are downloaded.
import { CaptureUpdateAction, convertToExcalidrawElements, viewportCoordsToSceneCoords } from "@excalidraw/excalidraw";
import type { ExcalidrawElement } from "@excalidraw/excalidraw/element/types";
import type { ExcalidrawImperativeAPI } from "@excalidraw/excalidraw/types";
import { LINK_BASE } from "./nodes.ts";

export const ATTACH_LINK = `${LINK_BASE}file/`;
/** Largest attachment: once encrypted (base64 twice) it must fit the server's 32 MB per file. */
export const MAX_ATTACH = 15 * 1024 * 1024;
export const ATTACH_W = 200;
export const ATTACH_H = 150;

export type Attachment = { fileId: string; name: string; mime: string; size: number };
export type ViewKind = "pdf" | "image" | "text";

const FILE_ID_RE = /^att-[0-9a-f]{32}$/;

/** The attachment a scene element shows (board data: read defensively). */
export function attachmentOf(el: ExcalidrawElement | null | undefined): Attachment | null {
  const a = (el?.customData as any)?.attachment;
  if (!a || typeof a !== "object" || typeof a.fileId !== "string" || !FILE_ID_RE.test(a.fileId)) return null;
  return {
    fileId: a.fileId,
    name: typeof a.name === "string" && a.name ? a.name.slice(0, 255) : "fichier",
    mime: typeof a.mime === "string" ? a.mime.slice(0, 128) : "",
    size: Number.isSafeInteger(a.size) && a.size >= 0 ? a.size : 0,
  };
}

const IMAGE_TYPES: Record<string, string> = { png: "image/png", jpg: "image/jpeg", jpeg: "image/jpeg", gif: "image/gif", webp: "image/webp", bmp: "image/bmp", svg: "image/svg+xml", avif: "image/avif" };
const TEXT_EXT = new Set(["txt", "md", "log", "csv", "tsv", "json", "yaml", "yml", "xml", "ini", "conf", "cfg", "toml", "sh", "ps1", "py", "js", "ts", "c", "h", "go", "rs", "java", "sql", "html", "css", "env"]);

const extOf = (name: string) => (/\.([a-z0-9]+)$/i.exec(name)?.[1] ?? "").toLowerCase();

/** How the viewer shows a file, from its name and declared type; null: download only. */
export function viewKind(a: Pick<Attachment, "name" | "mime">): ViewKind | null {
  const ext = extOf(a.name);
  if (ext === "pdf" || a.mime === "application/pdf") return "pdf";
  if (IMAGE_TYPES[ext] || /^image\/(png|jpeg|gif|webp|bmp|svg\+xml|avif)$/.test(a.mime)) return "image";
  if (TEXT_EXT.has(ext) || a.mime.startsWith("text/") || a.mime === "application/json") return "text";
  return null;
}

/**
 * The type the viewer gives the bytes. It never comes from the uploader as is: a file named
 * .pdf whose bytes are HTML is still handed to the browser as a PDF, never rendered as a page.
 */
export function viewType(a: Pick<Attachment, "name" | "mime">): string {
  const k = viewKind(a);
  if (k === "pdf") return "application/pdf";
  if (k === "image") return IMAGE_TYPES[extOf(a.name)] ?? (/^image\/(png|jpeg|gif|webp|bmp|svg\+xml|avif)$/.test(a.mime) ? a.mime : "application/octet-stream");
  if (k === "text") return "text/plain;charset=utf-8";
  return "application/octet-stream";
}

function newFileId(): string {
  const b = crypto.getRandomValues(new Uint8Array(16));
  return `att-${[...b].map((x) => x.toString(16).padStart(2, "0")).join("")}`;
}

const readDataURL = (file: File) =>
  new Promise<string>((resolve, reject) => {
    const r = new FileReader();
    r.onload = () => resolve(r.result as string);
    r.onerror = () => reject(r.error ?? new Error("Lecture du fichier impossible"));
    r.readAsDataURL(file);
  });

/** The bytes of an attachment, once the board's files have arrived (null before, or if missing). */
export function attachmentBlob(api: ExcalidrawImperativeAPI, a: Attachment, type = "application/octet-stream"): Blob | null {
  const f = api.getFiles()[a.fileId as any];
  const url = typeof f?.dataURL === "string" ? f.dataURL : "";
  const comma = url.indexOf(",");
  if (!url.startsWith("data:") || comma < 0) return null;
  const bin = atob(url.slice(comma + 1));
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return new Blob([bytes], { type });
}

/**
 * Adds files to the board as tiles, side by side from `at` (scene coordinates; default: the
 * middle of the view). Returns how many were added; too large ones are reported in `skipped`.
 */
export async function attachFiles(api: ExcalidrawImperativeAPI, files: File[], at?: { x: number; y: number }): Promise<{ added: number; skipped: string[] }> {
  const skipped: string[] = [];
  const st = api.getAppState();
  const origin = at ?? viewportCoordsToSceneCoords({ clientX: st.offsetLeft + st.width / 2, clientY: st.offsetTop + st.height / 2 }, st);
  const tiles: ExcalidrawElement[] = [];
  for (const file of files) {
    if (file.size > MAX_ATTACH) {
      skipped.push(file.name);
      continue;
    }
    const fileId = newFileId();
    const dataURL = await readDataURL(file);
    api.addFiles([{ id: fileId, mimeType: (file.type || "application/octet-stream") as any, dataURL: dataURL as any, created: Date.now() } as any]);
    const [base] = convertToExcalidrawElements([
      {
        type: "rectangle",
        x: origin.x - ATTACH_W / 2 + tiles.length * (ATTACH_W + 20),
        y: origin.y - ATTACH_H / 2,
        width: ATTACH_W,
        height: ATTACH_H,
        strokeColor: "transparent",
        backgroundColor: "transparent",
        roughness: 0,
      },
    ]);
    const attachment: Attachment = { fileId, name: file.name.slice(0, 255) || "fichier", mime: file.type.slice(0, 128), size: file.size };
    tiles.push({ ...base, type: "embeddable", link: `${ATTACH_LINK}${fileId}`, customData: { attachment }, index: null, roundness: null } as unknown as ExcalidrawElement);
  }
  if (tiles.length) {
    api.updateScene({
      elements: [...api.getSceneElementsIncludingDeleted(), ...tiles],
      appState: { selectedElementIds: Object.fromEntries(tiles.map((t) => [t.id, true])) } as any,
      captureUpdate: CaptureUpdateAction.IMMEDIATELY,
    });
  }
  return { added: tiles.length, skipped };
}

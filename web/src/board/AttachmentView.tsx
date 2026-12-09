import { useEffect, useRef, useState } from "react";
import { Download, File as FileIcon, FileImage, FileText, X } from "lucide-react";
import { Modal } from "../components/ui.tsx";
import { fmtBytes } from "../format.ts";
import { viewKind, type Attachment } from "./attachments.ts";

/** An attached file on the board: its type's icon (or the image itself), name and size. */
export function AttachmentTile({ a, thumb, onActivate, active }: { a: Attachment; thumb: string | null; active: boolean; onActivate: () => void }) {
  // Excalidraw activates an embed on a quick click near its center: that stays a selection
  // (opening is a double-click), as for machine icons.
  const was = useRef(false);
  const cb = useRef(onActivate);
  cb.current = onActivate;
  useEffect(() => {
    if (active && !was.current) cb.current();
    was.current = active;
  }, [active]);
  const kind = viewKind(a);
  const Icon = kind === "image" ? FileImage : kind === "pdf" || kind === "text" ? FileText : FileIcon;
  return (
    <div className="term collapsed">
      <div className="term-tile attach-tile" data-testid="attachment-tile" title={`${a.name} (${fmtBytes(a.size)}). Double-clic pour ${kind ? "l'ouvrir" : "le télécharger"}.`}>
        {thumb ? (
          <img className="attach-thumb" src={thumb} alt="" draggable={false} />
        ) : (
          <div className="tile-icon">
            <Icon size={40} strokeWidth={1.6} />
            {kind === "pdf" && <span className="attach-ext">PDF</span>}
          </div>
        )}
        <div className="tile-name">{a.name}</div>
        <div className="tile-status">{fmtBytes(a.size)}</div>
      </div>
    </div>
  );
}

/** Shows a PDF, an image or a text file; every file can be downloaded from here. */
export function AttachmentViewer({ a, blob, onDownload, onClose }: { a: Attachment; blob: Blob; onDownload: () => void; onClose: () => void }) {
  const kind = viewKind(a);
  const [url, setUrl] = useState<string | null>(null);
  const [text, setText] = useState<string | null>(null);
  useEffect(() => {
    if (kind === "text") {
      let live = true;
      // Very large logs stay readable: the viewer shows the first 2 MB.
      void blob
        .slice(0, 2 * 1024 * 1024)
        .text()
        .then((t) => live && setText(t));
      return () => {
        live = false;
      };
    }
    const u = URL.createObjectURL(blob);
    setUrl(u);
    return () => URL.revokeObjectURL(u);
  }, [blob, kind]);

  return (
    <Modal onClose={onClose} width={1100}>
      <div className="attach-viewer" data-testid="attachment-viewer">
        <div className="attach-head">
          <strong title={a.name}>{a.name}</strong>
          <span className="tile-status">{fmtBytes(a.size)}</span>
          <span style={{ flex: 1 }} />
          <button className="btn btn-sm" onClick={onDownload}>
            <Download size={16} /> Télécharger
          </button>
          <button className="btn btn-icon btn-sm" title="Fermer" onClick={onClose}>
            <X size={16} />
          </button>
        </div>
        <div className="attach-body">
          {kind === "pdf" && url && <iframe title={a.name} src={url} />}
          {kind === "image" && url && <img src={url} alt={a.name} />}
          {kind === "text" && (
            <pre>
              {text ?? "Chargement…"}
              {text !== null && a.size > 2 * 1024 * 1024 && "\n\n… (fichier tronqué : télécharge-le pour tout voir)"}
            </pre>
          )}
        </div>
      </div>
    </Modal>
  );
}

import { Suspense, lazy, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { CaptureUpdateAction, Excalidraw, MainMenu, newElementWith, sceneCoordsToViewportCoords, useHandleLibrary, viewportCoordsToSceneCoords } from "@excalidraw/excalidraw";
import "@excalidraw/excalidraw/index.css";
import type { AppState, BinaryFiles, ExcalidrawImperativeAPI } from "@excalidraw/excalidraw/types";
import type { ExcalidrawElement, NonDeleted, ExcalidrawEmbeddableElement, OrderedExcalidrawElement } from "@excalidraw/excalidraw/element/types";
import { ArrowLeft, Cable, Check, Cloud, CloudOff, Download, Eye, FileCode, FileCode2, FileInput, FilePlus2, FolderOpen, Globe, NotebookPen, NotebookText, History, ListChecks, Loader2, Lock, LockOpen, Maximize2, Paperclip, Minimize2, MonitorUp, Moon, Palette, Plus, RefreshCw, Server, Share2, Spline, Sun, TerminalSquare } from "lucide-react";
import { useKeys, useUser } from "../auth.tsx";
import { BoardSession, isRemoteLabel, terminalIdOf, type ConnState, type Peer } from "../board/collab.ts";
import { TerminalEmbed } from "../board/TerminalEmbed.tsx";
import { HistoryPanel } from "../board/HistoryPanel.tsx";
import { ConfigModal } from "../board/ConfigModal.tsx";
import { savePreview } from "../board/files.ts";
import { isInTrash, renameItem, useLibrary, useLibraryCtx, type Node } from "../library.tsx";
import { UpdateDialog, useLatestRelease } from "../components/AgentUpdate.tsx";
import { classify } from "../agentUpdate.ts";
import { linkMachine, listMachines, setMachineBoard, syncBoardLinks, type Machine } from "../vault.ts";
import { ShareModal } from "../components/ShareModal.tsx";
import { libraryAdapter, type TileIcon } from "../board/personalLibrary.ts";
import { TileCustomizer, type TilePatch } from "../board/TileCustomizer.tsx";
import { Avatar, Menu, Modal, confirmDialog, toast, useTheme, type MenuAnchor } from "../components/ui.tsx";
import { NodeTile } from "../board/NodeTile.tsx";
import { HelpDialog } from "../board/HelpDialog.tsx";
import { groupMachines } from "../machineFolders.ts";
import { useMachineFolders } from "../machineFoldersStore.ts";
import { drawioElements } from "../board/files.ts";
import { WebEmbed } from "../board/WebEmbed.tsx";
import { FilesPanel } from "../board/FilesPanel.tsx";
import { newDocId } from "../board/sharedDoc.ts";
import { queueInit, splitPath } from "../board/codeDoc.ts";
import { MAX_NOTEBOOK_BYTES, NotebookFormatError, parseIpynb, queueNotebookInit } from "../board/notebookDoc.ts";
import { discardDocs } from "../board/docGc.ts";
import type { NotebookHost } from "../board/NotebookEmbed.tsx";
import { localShellIds, openMachineFile, pickLocalShell } from "../board/machineFiles.ts";
import { MAX_CODES, MAX_NOTEBOOKS } from "../board/nodeData.ts";
// Monaco weighs several MB: the code window is only fetched when a board shows one. That chunk
// must not import the app's UI kit (components/ui.tsx): a second lazy importer of it makes the
// bundler fold Excalidraw into the entry chunk. It gets what it needs through its `host` prop.
const CodeEmbed = lazy(() => import("../board/CodeEmbed.tsx"));
// Same for notebooks (Monaco again, plus the Markdown converter): same rule, same `host` prop.
const NotebookEmbed = lazy(() => import("../board/NotebookEmbed.tsx"));
import { WindowDock, type DockGroup } from "../board/WindowDock.tsx";
import { capturesOf } from "../board/captureManager.ts";
import { CaptureDock } from "../board/CapturePanel.tsx";
import { saveBlob } from "../download.ts";
import { attachFiles, attachmentBlob, attachmentOf, MAX_ATTACH, viewKind, viewType, type Attachment } from "../board/attachments.ts";
import { AttachmentTile, AttachmentViewer } from "../board/AttachmentView.tsx";
import { cableEnds, cableOf, finishCable, maintainCables, setCableEnd, type End } from "../board/cables.ts";
import { FileClient } from "../board/fileTransfer.ts";
import { CableEndForm, CableOverlay, type CableMark } from "../board/CableOverlay.tsx";
import { PointTrash } from "../board/PointTrash.tsx";
import { planKey, planProbes, runProbes, type LinkStates } from "../board/linkStatus.ts";
import { SchemaPanel, type SchemaReport } from "../board/SchemaPanel.tsx";
import { applyFix, endMessages, type EndResult, type Finding } from "../board/schemaCheck.ts";
import { planSchemaCheck, runSchemaCheck } from "../board/schemaRun.ts";
import { OutdatedError, supports } from "../agentCaps.ts";
import { reportOutdated } from "../outdatedBus.ts";
import { exportDiagram, exportTopology, type TopologyFormat } from "../board/exportDiagram.ts";
import { FormFrame, MachineField, RemoteForm, useMachineChoice } from "../board/RemoteForm.tsx";
import { DesktopForm, VncWindow, type DesktopProto, type VncTarget } from "../board/VncWindow.tsx";
import { RdpWindow } from "../board/RdpWindow.tsx";
import { HOST_HEADER_RE, HOST_RE, stripBrackets } from "../validators.ts";
import type { RemoteHop, RemoteTarget } from "../api.ts";

/** A device's target as a jump host, to bounce through it (its options carried over). */
const hopFrom = (t: RemoteTarget): RemoteHop => {
  const { kind: _k, via: _v, ...hop } = t;
  return hop;
};
import {
  LINK_BASE,
  TERM_H,
  TERM_W,
  activate,
  addShell,
  addWeb,
  bringToFront,
  createNode,
  deactivate,
  deleteElements,
  findEl,
  hideShell,
  nodeDataOf,
  openWeb,
  openCodeWindowOf,
  addCode,
  openCode,
  removeCode,
  toggleCode,
  openNotebookWindowOf,
  addNotebook,
  openNotebook,
  removeNotebook,
  toggleNotebook,
  setDocLabel,
  openShell,
  openWebWindowOf,
  openWindowOf,
  orphanWindows,
  removeShell,
  removeWeb,
  setNodeLook,
  setWindowLocked,
  toggleAll,
  toggleShell,
  toggleWeb,
  windowNodeId,
  migrateLegacyTerminals,
  type RemoteRef,
} from "../board/nodes.ts";
import { readStorage, writeStorage } from "../storage.ts";

const TILE = 120;
/** Height of the terminal's title bar, in scene units (the window is scaled with the zoom). */
const TERM_HEAD = 32;

type TileData = {
  terminalId?: string;
  collapsed?: boolean;
  expanded?: { w: number; h: number };
  tile?: { w: number; h: number };
  title?: string | null;
  icon?: TileIcon | null;
};
const PREVIEW_DELAY = 4000;
const LAST_MACHINE = "eb-last-machine";
/** Sessions opened from this page, and on which machine: the one thing the server can't lie about. */
const openedHere = new Map<string, string>();

export default function BoardPage() {
  const { id = "" } = useParams();
  const navigate = useNavigate();
  const { nodes, loading } = useLibrary();
  const node = nodes.get(id);

  if (loading) return <div className="board-overlay">Déchiffrement…</div>;
  const error = !node
    ? "Ce tableau n'existe pas ou n'est pas partagé avec toi."
    : node.kind !== "board"
      ? "Ce n'est pas un tableau."
      : isInTrash(nodes, node)
        ? "Ce tableau est dans la corbeille."
        : !node.key
          ? "Impossible de déchiffrer ce tableau avec tes clés."
          : null;
  if (error)
    return (
      <div className="auth">
        <div className="auth-card" style={{ textAlign: "center" }}>
          <h1 className="display">Oups</h1>
          <p className="hint">{error}</p>
          <button className="btn btn-primary" style={{ marginTop: 20 }} onClick={() => navigate("/")}>
            Retour
          </button>
        </div>
      </div>
    );
  // A new key epoch or role means a fresh session with the new keys.
  return <Editor key={`${node!.id}:${node!.epoch}:${node!.role}`} node={node!} />;
}

function Editor({ node }: { node: Node }) {
  const user = useUser();
  const keys = useKeys();
  const ctx = useLibraryCtx();
  const { refresh } = useLibrary();
  const navigate = useNavigate();
  const { theme, toggle } = useTheme();
  // Excalidraw's own theme switch (its menu) changes ours. Only a change of Excalidraw's theme
  // counts: right after our button, Excalidraw still reports the old one for a moment, and
  // comparing it with ours would switch straight back (issue #33).
  const themeRef = useRef(theme);
  themeRef.current = theme;
  const excalidrawTheme = useRef<string>(theme);
  const session = useMemo(() => new BoardSession(node.id, node.key!, node.epoch, node.role), [node.id, node.key, node.epoch, node.role]);
  // Packet captures belong to the board, not to the cable-end window: closing it leaves them running.
  const captures = useMemo(() => capturesOf(session, saveBlob, (text, error) => (error ? toast.error(text) : toast(text))), [session]);
  const [excalidraw, setExcalidraw] = useState<ExcalidrawImperativeAPI | null>(null);
  const [conn, setConn] = useState<ConnState>("connecting");
  const [peers, setPeers] = useState<Peer[]>([]);
  const [closed, setClosed] = useState<string | null>(null);
  const [sharing, setSharing] = useState(false);
  const [terminalSelected, setTerminalSelected] = useState(false);
  /** The single selected (not active) terminal: gets a floating toolbar so it can be reduced without typing in it. */
  const [selTerm, setSelTerm] = useState<{
    id: string;
    kind: "node" | "window" | "legacy";
    left: number;
    top: number;
    collapsed: boolean;
    shells: { id: string; open: boolean }[];
    webs: { id: string; open: boolean }[];
    codes: { id: string; open: boolean; label?: string }[];
    notebooks: { id: string; open: boolean; label?: string }[];
    /** A Telnet / SSH device: no agent on it, no site through it. */
    remote: boolean;
    /** An SSH device: other devices can be reached by bouncing through it. */
    bounce: boolean;
  } | null>(null);
  const selTermRef = useRef(selTerm);
  selTermRef.current = selTerm;
  /** « Générer la config » : the node (tile, shape or group) whose dialog is open. */
  const [configNode, setConfigNode] = useState<string | null>(null);
  /** The single selected shape / group that has cables, for its floating « Config » button. */
  const [cfgSel, setCfgSel] = useState<{ key: string; left: number; top: number } | null>(null);
  const [customizing, setCustomizing] = useState<string | null>(null);
  /** Every machine icon with its shells and sites, for the side dock. */
  const [dock, setDock] = useState<DockGroup[]>([]);
  /** Cable tool: the arrow tool with cable styling; the next arrow drawn becomes a cable. */
  const [cableMode, setCableMode] = useState(false);
  const cableModeRef = useRef(false);
  const pendingCable = useRef<string | null>(null);
  /** Arrow styling to give back when the cable tool ends. */
  const savedArrow = useRef<Partial<AppState> | null>(null);
  const cableFrame = useRef<number | null>(null);
  const cableKey = useRef(-1);
  /** Ends of the cables with something to show (or of the selected cable), in viewport coordinates. */
  const [cableMarks, setCableMarks] = useState<CableMark[]>([]);
  const [cableEdit, setCableEdit] = useState<{ cableId: string; end: End } | null>(null);
  const [cableZoom, setCableZoom] = useState(1);
  /** Reachability of the IPs at the cable ends, and where each cable's state badge goes. */
  const [links, setLinks] = useState<LinkStates>({});
  /** "Exporter" menu (PNG / SVG of the diagram, labels included). */
  const [exportMenu, setExportMenu] = useState<MenuAnchor | null>(null);
  const [historyOpen, setHistoryOpen] = useState(false);
  // Machines with a shell or a site on this board that this user can use, to offer updating their agents.
  const latestRelease = useLatestRelease();
  const [boardMachines, setBoardMachines] = useState<Machine[]>([]);
  const [updatingAgents, setUpdatingAgents] = useState(false);
  const refreshBoardMachines = useRef<() => void>(() => {});
  /** "Vérifier le schéma": the last report (never stored in the scene), and whether there is anything to check. */
  const [schema, setSchema] = useState<SchemaReport | null>(null);
  const [schemaPossible, setSchemaPossible] = useState(false);
  // Display name of a machine icon, as drawn on the diagram (image and topology exports).
  const exportNameOf = (x: NonNullable<typeof excalidrawRef.current>) => (id: string) => {
    const nd = nodeDataOf(findEl(x, id));
    const shell = nd?.shells[0] && session.terminals.get(nd.shells[0].terminalId)?.label;
    return nd?.title?.split("\n")[0] || nd?.machineName || shell || "Machine";
  };
  const [cableMids, setCableMids] = useState<{ cableId: string; x: number; y: number }[]>([]);
  /** Last window raised, so it is raised once per focus and not on every change. */
  const frontRef = useRef<string | null>(null);
  const termButton = useRef<HTMLButtonElement>(null);
  const previewTimer = useRef<number | undefined>(undefined);
  const editor = node.role !== "viewer";
  // Navigation mode (an editor's own lock, in this browser only): the drawing can't be changed by
  // mistake (no moving, deleting or adding), while machines, shells and windows stay usable.
  const navKey = `eb-nav:${node.id}`;
  const [navMode, setNavMode] = useState(() => readStorage(navKey) === "1");
  const drawing = editor && !navMode;

  const excalidrawRef = useRef(excalidraw);
  excalidrawRef.current = excalidraw;
  const flushPreview = useCallback(() => {
    previewTimer.current = undefined;
    const x = excalidrawRef.current;
    if (x && editor) savePreview(node.id, node.key!, node.epoch, x.getSceneElements(), x.getFiles()).catch(() => {});
  }, [node.id, node.key, node.epoch, editor]);

  useEffect(() => {
    const offs = [
      session.on("state", setConn),
      session.on("peers", setPeers),
      session.on("error", (m) => toast.error(m)),
      session.on("closed", (code) => {
        if (code === 4409 || code === 4410) {
          // Keys rotated or rights changed: reload the tree, the editor remounts with the new keys.
          toast(code === 4409 ? "Les clés de ce tableau ont été renouvelées" : "Tes droits sur ce tableau ont changé");
          refresh().catch(() => setClosed("Tu n'as plus accès à ce tableau."));
        } else setClosed(code === 4404 ? "Ce tableau a été supprimé." : "Tu n'as plus accès à ce tableau.");
      }),
      session.on("localChange", () => {
        clearTimeout(previewTimer.current);
        previewTimer.current = window.setTimeout(flushPreview, PREVIEW_DELAY);
      }),
    ];
    return () => {
      offs.forEach((off) => off());
      session.dispose();
    };
  }, [session, flushPreview, refresh]);

  useEffect(
    () => () => {
      if (previewTimer.current) {
        clearTimeout(previewTimer.current);
        flushPreview();
      }
    },
    [flushPreview],
  );

  useEffect(() => {
    session.setApi(excalidraw);
  }, [session, excalidraw]);

  // Machines their owners linked to this board are offered to its editors too (see vault.ts).
  useEffect(() => {
    setMachineBoard(editor ? { id: node.id, key: node.key! } : null);
    return () => setMachineBoard(null);
  }, [node.id, node.key, editor]);

  useEffect(() => {
    if (!latestRelease?.signed) {
      setBoardMachines([]);
      return;
    }
    let alive = true;
    const tick = async () => {
      const inUse = new Set([...session.terminals.values()].map((t) => t.machineId).concat([...session.webs.values()].map((w) => w.machineId)));
      if (!inUse.size) return alive && setBoardMachines([]);
      const all = await listMachines(keys).catch(() => null);
      if (alive && all) setBoardMachines(all.filter((m) => inUse.has(m.id)));
    };
    refreshBoardMachines.current = () => void tick();
    void tick();
    const timer = setInterval(tick, 15_000);
    return () => {
      alive = false;
      clearInterval(timer);
    };
  }, [latestRelease, session, keys, editor]);
  const outdatedAgents = latestRelease ? boardMachines.filter((m) => classify(m, latestRelease) === "outdated").length : 0;

  // Our machines get linked to this board when we open a shell or a site on them (linkMachine);
  // here the links are kept in step: removed once the machine has no session here, refreshed
  // after a rename, restored after a key rotation.
  useEffect(() => {
    if (!editor || !excalidraw || conn !== "online") return;
    let last = "";
    let running = false;
    const sync = async () => {
      if (running) return;
      const mine = (m: { machineOwnerId: string | null; machineId: string }) => m.machineOwnerId === user.id;
      const used = new Set([...session.terminals.values()].filter(mine).map((t) => t.machineId).concat([...session.webs.values()].filter(mine).map((w) => w.machineId)));
      const key = JSON.stringify([...used].sort());
      if (key === last) return;
      running = true;
      try {
        await syncBoardLinks(keys, { id: node.id, key: node.key! }, used);
        last = key;
      } catch {
        // Try again on the next change or tick.
      } finally {
        running = false;
      }
    };
    const off = session.on("terminals", () => void sync());
    const timer = setInterval(sync, 30_000);
    void sync();
    return () => {
      off();
      clearInterval(timer);
    };
  }, [editor, excalidraw, conn, session, keys, user.id, node.id, node.key]);

  // Once the scene is in, convert terminals from before machine icons existed (editors only).
  const migrated = useRef(false);
  useEffect(() => {
    if (!editor || !excalidraw || conn !== "online" || migrated.current) return;
    const t = setTimeout(() => {
      migrated.current = true;
      const n = migrateLegacyTerminals(excalidraw);
      if (n) toast(`${n} ancien${n > 1 ? "s" : ""} terminal${n > 1 ? "aux" : ""} converti${n > 1 ? "s" : ""} : l'icône reste maintenant en place.`);
    }, 300);
    return () => clearTimeout(t);
  }, [editor, excalidraw, conn]);

  // Personal library: loaded/saved encrypted, and "Browse libraries" installs work.
  const adapter = useMemo(() => libraryAdapter(user, keys), [user, keys]);
  useHandleLibrary({
    excalidrawAPI: excalidraw,
    adapter,
    validateLibraryUrl: (url) => new URL(url).origin === "https://libraries.excalidraw.com",
  });

  /** Machine picker: for a brand-new node (header button, Alt+T) or a new shell on a node. */
  const [picker, setPicker] = useState<{ anchor: MenuAnchor; nodeId?: string } | null>(null);
  /** The remote desktop open in this tab (one at a time: its session is ours alone). */
  const [desktop, setDesktop] = useState<{ key: string; proto: DesktopProto; machine: Machine; target: VncTarget } | null>(null);
  const openDesktop = (machine: Machine, proto: DesktopProto, target: VncTarget) => {
    if (!supports(machine.agentCaps, proto)) {
      const e = new OutdatedError(machine.name, proto);
      reportOutdated(e);
      return toast(e.message);
    }
    writeStorage(LAST_MACHINE, machine.id);
    setDesktop({ key: crypto.randomUUID(), proto, machine, target });
  };
  /** Shell list of a node with several shells, opened by clicking its icon. */
  const [nodeMenu, setNodeMenu] = useState<{ anchor: MenuAnchor; nodeId: string } | null>(null);
  /** Excalibash's help, shown instead of Excalidraw's (whose dialog stays for drawing shortcuts). */
  const [helpOpen, setHelpOpen] = useState(false);
  const drawioInput = useRef<HTMLInputElement>(null);
  const attachInput = useRef<HTMLInputElement>(null);
  /** The attached file shown in the viewer. */
  const [viewing, setViewing] = useState<{ a: Attachment; blob: Blob } | null>(null);
  const drawingHelp = useRef(false);
  /**
   * "Add" dialog: a Telnet / SSH session, a web view or a remote desktop. On a node all three are tabs; from
   * the machine picker (no node yet) only the Telnet / SSH form, since it creates its node.
   */
  const [access, setAccess] = useState<{
    nodeId?: string;
    kind: AccessKind;
    /** A new session to a device icon's own device: the Telnet / SSH form alone, prefilled. */
    device?: RemoteRef;
    /** A session bouncing through an SSH device icon: the form with its hops prefilled. */
    bounce?: RemoteRef;
  } | null>(null);

  /**
   * The "add" button of an icon: Telnet / SSH or a site for a machine; for an SSH device, a
   * session that bounces through it (its own hops, then the device). Nothing for other devices.
   */
  const addOnNode = (nodeId: string) => {
    const x = excalidrawRef.current;
    const rem = x ? nodeDataOf(findEl(x, nodeId))?.remote : undefined;
    if (!rem) setAccess({ nodeId, kind: "remote" });
    else if (rem.target.kind === "ssh") setAccess({ nodeId, kind: "remote", bounce: rem });
  };

  /** The node whose "open a file of the machine" picker is showing. */
  const [codePicker, setCodePicker] = useState<string | null>(null);

  /** A blank shared code file on a node (the window fills the document once it is synced). */
  const newCodeFile = (nodeId: string) => {
    const x = excalidrawRef.current;
    const data = x && nodeDataOf(findEl(x, nodeId));
    if (!x || !data) return;
    if ((data.codes ?? []).length >= MAX_CODES) return toast(`Cette machine a déjà ${MAX_CODES} fichiers de code : retirez-en un`);
    const docId = newDocId();
    queueInit(docId, "blank");
    addCode(x, nodeId, docId);
  };

  /** A file read from the node's machine, opened as a new shared code window. */
  const openMachineCode = async (nodeId: string, path: string) => {
    const x = excalidrawRef.current;
    const data = x && nodeDataOf(findEl(x, nodeId));
    if (!x || !data) return;
    if ((data.codes ?? []).length >= MAX_CODES) return toast(`Cette machine a déjà ${MAX_CODES} fichiers de code : retirez-en un`);
    const shell = pickLocalShell(session, data);
    if (!shell) return toast("Aucun shell local en cours sur cette machine");
    try {
      const f = await openMachineFile(shell.client, path);
      const docId = newDocId();
      queueInit(docId, { path, name: splitPath(path).name, text: f.text, sha: f.sha });
      codePaths.current.set(docId, path);
      addCode(x, nodeId, docId);
    } catch (e: any) {
      toast(e?.message ?? "Impossible d'ouvrir ce fichier");
    }
  };

  /** Machine file of each code window: those opened here, and those every mounted window reports (onPath). */
  const codePaths = useRef(new Map<string, string>());

  /** A file picked in the explorer of a code window: focus the window already showing it, else open it in a new one. */
  const openExplorerFile = (nodeId: string, path: string) => {
    const x = excalidrawRef.current;
    const data = x && nodeDataOf(findEl(x, nodeId));
    if (!x || !data) return;
    const known = (data.codes ?? []).find((c) => codePaths.current.get(c.docId) === path);
    if (known) return openCode(x, nodeId, known.docId);
    void openMachineCode(nodeId, path);
  };

  /** The node whose "open a notebook of the machine" picker is showing. */
  const [notebookPicker, setNotebookPicker] = useState<string | null>(null);

  /** A blank shared notebook on a node (the window fills the document once it is synced). */
  const newNotebook = (nodeId: string) => {
    const x = excalidrawRef.current;
    const data = x && nodeDataOf(findEl(x, nodeId));
    if (!x || !data) return;
    if ((data.notebooks ?? []).length >= MAX_NOTEBOOKS) return toast(`Cette machine a déjà ${MAX_NOTEBOOKS} notebooks : retirez-en un`);
    const docId = newDocId();
    queueNotebookInit(docId, "blank");
    addNotebook(x, nodeId, docId);
  };

  /** An .ipynb read from the node's machine, opened as a new shared notebook window. */
  const openMachineNotebook = async (nodeId: string, path: string) => {
    const x = excalidrawRef.current;
    const data = x && nodeDataOf(findEl(x, nodeId));
    if (!x || !data) return;
    if ((data.notebooks ?? []).length >= MAX_NOTEBOOKS) return toast(`Cette machine a déjà ${MAX_NOTEBOOKS} notebooks : retirez-en un`);
    if (!/\.ipynb$/i.test(path)) return toast("Ce fichier n'est pas un notebook (.ipynb)");
    const shell = pickLocalShell(session, data);
    if (!shell) return toast("Aucun shell local en cours sur cette machine");
    try {
      const f = await openMachineFile(shell.client, path, MAX_NOTEBOOK_BYTES);
      parseIpynb(f.text); // refuse it here, before a window is created
      const docId = newDocId();
      queueNotebookInit(docId, { path, name: splitPath(path).name, text: f.text, sha: f.sha });
      addNotebook(x, nodeId, docId);
    } catch (e: any) {
      toast(e instanceof NotebookFormatError ? e.message : (e?.message ?? "Impossible d'ouvrir ce notebook"));
    }
  };

  const newShell = useCallback(
    async (machine: Machine, nodeId?: string, target?: RemoteTarget) => {
      const x = excalidrawRef.current;
      if (!x) return;
      setPicker(null);
      if (target?.kind === "jupyter" && !supports(machine.agentCaps, "kernel")) {
        const e = new OutdatedError(machine.name, "kernel");
        reportOutdated(e);
        return toast(e.message);
      }
      try {
        const info = await session.createTerminal(machine, 100, 30, target);
        openedHere.set(info.id, machine.id);
        linkMachine({ id: session.boardId, key: session.key }, machine).catch(() => {});
        writeStorage(LAST_MACHINE, machine.id);
        const near = nodeId ? findEl(x, nodeId) : undefined;
        const owner = near && !near.isDeleted ? near : undefined;
        if (target) {
          // A device gets an icon of its own, like a machine with an agent; sessions to the
          // same device (another port, user or protocol) gather on that icon.
          const rem = nodeDataOf(owner)?.remote;
          const route = (t: RemoteTarget) => JSON.stringify([...(t.via ?? []).map((h) => [h.host, h.port]), t.host]);
          if (owner && rem && rem.machineId === machine.id && route(rem.target) === route(target)) addShell(x, owner.id, info.id);
          else createNode(x, info.id, { near: owner, title: target.host, remote: { machineId: machine.id, target } });
        } else if (owner) addShell(x, owner.id, info.id, machine.id, machine.name);
        else createNode(x, info.id, { machineId: machine.id, machineName: machine.name });
      } catch (e) {
        toast.error(e);
      }
    },
    [session],
  );

  /** Where to anchor a menu below an element (viewport coordinates). */
  const anchorBelow = useCallback((id: string): MenuAnchor | null => {
    const x = excalidrawRef.current;
    const el = x && findEl(x, id);
    if (!x || !el) return null;
    const p = sceneCoordsToViewportCoords({ sceneX: el.x, sceneY: el.y + el.height }, x.getAppState());
    return { x: p.x, y: p.y + 6 };
  }, []);

  /**
   * Excalidraw "activates" an icon on any quick click near its center. That used to open or close
   * its shells, so selecting or moving an icon toggled its windows by surprise. An activated icon
   * is now only selected (its toolbar shows); opening is a double-click or the toolbar's button.
   */
  const onNodeActivate = useCallback((nodeId: string) => {
    const x = excalidrawRef.current;
    if (!x) return;
    deactivate(x);
    if (editor) x.updateScene({ appState: { selectedElementIds: { [nodeId]: true } } as any, captureUpdate: CaptureUpdateAction.NEVER });
  }, [editor]);

  /**
   * Opening a node (double-click, toolbar): never closes anything. Its only window opens (or comes
   * to the front if already open); with several, a menu lists them; with none, a new shell.
   */
  const openNode = useCallback(
    (nodeId: string) => {
      const x = excalidrawRef.current;
      if (!x || !editor) return;
      const data = nodeDataOf(findEl(x, nodeId));
      if (!data) return;
      const anchor = anchorBelow(nodeId);
      const webs = data.webs ?? [];
      const codes = data.codes ?? [];
      const notebooks = data.notebooks ?? [];
      const count = data.shells.length + webs.length + codes.length + notebooks.length;
      // Already open: only raise it, and the icon stays selected. Taking the focus here would
      // deselect the icon, so clicking it fast (each pair a double-click) would make its toolbar
      // vanish and pop in again.
      const show = (win: ExcalidrawElement | undefined, open: () => void) => (win ? bringToFront(x, win.id) : open());
      // No shell yet: an icon that knows its machine (or its device) opens its own menu, whose
      // "new shell" goes there; only an icon with no known machine asks which one.
      if (count === 0) anchor && (nodeMachineId(nodeId) ? setNodeMenu({ anchor, nodeId }) : setPicker({ anchor, nodeId }));
      else if (count > 1) anchor && setNodeMenu({ anchor, nodeId });
      else if (data.shells.length) show(openWindowOf(x, data.shells[0].terminalId), () => openShell(x, nodeId, data.shells[0].terminalId));
      else if (webs.length) show(openWebWindowOf(x, webs[0].webId), () => openWeb(x, nodeId, webs[0].webId));
      else if (codes.length) show(openCodeWindowOf(x, codes[0].docId), () => openCode(x, nodeId, codes[0].docId));
      else show(openNotebookWindowOf(x, notebooks[0].docId), () => openNotebook(x, nodeId, notebooks[0].docId));
    },
    [editor, anchorBelow],
  );
  /** The machine a node already talks to (through its shells or sites), so new views default to it. */
  /** The machine name of a local shell (its label), for an icon about to lose its last shell. */
  const shellMachineName = (terminalId: string) => {
    const label = session.terminals.get(terminalId)?.label;
    return label && !isRemoteLabel(label) ? label : undefined;
  };
  /** The machine of a node's running shells or sites, as the server reports them. */
  const liveMachineId = (nodeId: string): string | null => {
    const x = excalidrawRef.current;
    const data = x && nodeDataOf(findEl(x, nodeId));
    if (!data) return null;
    for (const sh of data.shells) {
      const t = session.terminals.get(sh.terminalId);
      if (t) return t.machineId;
    }
    for (const w of data.webs ?? []) {
      const v = session.webs.get(w.webId);
      if (v) return v.machineId;
    }
    return null;
  };
  const nodeMachineRef = useRef<(nodeId: string) => string | null>(() => null);
  const liveMachineRef = useRef(liveMachineId);
  liveMachineRef.current = liveMachineId;
  /**
   * The machine a node talks to: its live shells' or sites', else the one it remembers. What it
   * remembers is board data, which any editor can write: a default for forms the user submits,
   * never a machine to open a session on without asking.
   */
  const nodeMachineId = (nodeId: string): string | null => {
    const x = excalidrawRef.current;
    const data = x && nodeDataOf(findEl(x, nodeId));
    if (!data) return null;
    return liveMachineId(nodeId) ?? data.remote?.machineId ?? data.machineId ?? null;
  };
  nodeMachineRef.current = nodeMachineId;
  /**
   * New shell on a node, on the machine it already uses. A device's icon opens the Telnet / SSH
   * form prefilled with its device (the target comes from the board, so the user checks and
   * submits it). A machine known only from the icon or from someone else's session is confirmed first, named from the
   * user's own machine list. The picker opens when the node has no machine, or it is offline.
   */
  const newShellOnNode = async (nodeId: string, anchor: MenuAnchor) => {
    const x = excalidrawRef.current;
    const data = x ? nodeDataOf(findEl(x, nodeId)) : undefined;
    if (data?.remote) return setAccess({ nodeId, kind: "remote", device: data.remote });
    // Which machine a session runs on is the server's word, unless we opened it ourselves.
    const mine = data?.shells.map((s) => openedHere.get(s.terminalId)).find((id) => id);
    const machineId = mine ?? liveMachineId(nodeId) ?? data?.machineId;
    if (machineId) {
      try {
        const m = (await listMachines(keys)).find((x) => x.id === machineId);
        if (m?.online) {
          const ok =
            !!mine ||
            (await confirmDialog({
              title: `Ouvrir un shell sur ${m.name} ?`,
              text:
                m.access === "owner"
                  ? `Le shell s'ouvre sur ta machine ${m.name}, et les éditeurs de ce tableau pourront s'en servir.`
                  : `Le shell s'ouvre sur ${m.name}, la machine de ${m.ownerName ?? "quelqu'un d'autre"}, et les éditeurs de ce tableau pourront s'en servir.`,
              confirm: "Ouvrir",
            }));
          if (ok) newShell(m, nodeId);
          return;
        }
        toast(m ? `${m.name} est hors ligne : choisis une autre machine` : "Machine introuvable : choisis-en une autre");
      } catch (e) {
        toast.error(e);
      }
    }
    setPicker({ anchor, nodeId });
  };
  const onNodeActivateRef = useRef(onNodeActivate);
  onNodeActivateRef.current = onNodeActivate;

  // Alt+T: new machine node + shell on the last machine used (or open the picker).
  useEffect(() => {
    if (!drawing) return;
    const onKey = async (e: KeyboardEvent) => {
      if (!e.altKey || e.code !== "KeyT" || e.ctrlKey || e.metaKey) return;
      if (inRemoteDesktop(e)) return; // the key belongs to the remote machine
      e.preventDefault();
      e.stopPropagation();
      const last = readStorage(LAST_MACHINE);
      const m = (await listMachines(keys)).find((x) => x.id === last && x.online);
      if (m) newShell(m);
      else if (termButton.current) setPicker({ anchor: termButton.current });
    };
    window.addEventListener("keydown", onKey, true);
    return () => window.removeEventListener("keydown", onKey, true);
  }, [newShell, drawing, keys]);

  /** Alt+R / toolbar / title double-click: the "reduce" action for whatever is selected. */
  const reduce = useCallback((id: string) => {
    const x = excalidrawRef.current;
    const el = x && findEl(x, id);
    if (!x || !el) return;
    if (nodeDataOf(el)) toggleAll(x, id);
    else if (windowNodeId(el)) hideShell(x, id);
    else updateTerminalRef.current?.(id, null, true);
  }, []);

  useEffect(() => {
    if (!editor) return;
    const onKey = (e: KeyboardEvent) => {
      if (!e.altKey || e.code !== "KeyR" || e.ctrlKey || e.metaKey || !selTermRef.current || inRemoteDesktop(e)) return;
      e.preventDefault();
      e.stopPropagation();
      reduce(selTermRef.current.id);
    };
    window.addEventListener("keydown", onKey, true);
    return () => window.removeEventListener("keydown", onKey, true);
  }, [editor, reduce]);

  const startCable = useCallback(() => {
    const x = excalidrawRef.current;
    if (!x) return;
    const st = x.getAppState();
    if (!cableModeRef.current)
      savedArrow.current = { currentItemStartArrowhead: st.currentItemStartArrowhead, currentItemEndArrowhead: st.currentItemEndArrowhead, currentItemArrowType: st.currentItemArrowType, currentItemRoughness: st.currentItemRoughness };
    cableModeRef.current = true;
    pendingCable.current = null;
    setCableMode(true);
    x.updateScene({ appState: { currentItemStartArrowhead: null, currentItemEndArrowhead: null, currentItemArrowType: "round", currentItemRoughness: 0 } as any, captureUpdate: CaptureUpdateAction.NEVER });
    x.setActiveTool({ type: "arrow" });
  }, []);
  const stopCable = useCallback(() => {
    const x = excalidrawRef.current;
    cableModeRef.current = false;
    pendingCable.current = null;
    setCableMode(false);
    if (x && savedArrow.current) x.updateScene({ appState: savedArrow.current as any, captureUpdate: CaptureUpdateAction.NEVER });
    savedArrow.current = null;
  }, []);

  const onChange = useCallback(
    (elements: readonly OrderedExcalidrawElement[], appState: AppState, files: BinaryFiles) => {
      session.handleChange(elements, files);
      const xc = excalidrawRef.current;
      // The "?" button, the menu's Help and the "?" key all open Excalidraw's help dialog: show
      // Excalibash's instead, unless it asked for the drawing shortcuts.
      if (appState.openDialog?.name === "help") {
        if (!drawingHelp.current && xc) {
          xc.updateScene({ appState: { openDialog: null } as any, captureUpdate: CaptureUpdateAction.NEVER });
          setHelpOpen(true);
        }
      } else drawingHelp.current = false;
      if (cableModeRef.current && xc) {
        if (appState.newElement?.type === "arrow") pendingCable.current = appState.newElement.id;
        const idle = !appState.newElement && !appState.multiElement && appState.cursorButton === "up";
        if (idle && pendingCable.current) {
          const id = pendingCable.current;
          pendingCable.current = null;
          setTimeout(() => {
            const err = finishCable(xc, id);
            if (err) toast.error(err);
            stopCable();
          }, 0);
        } else if (idle && appState.activeTool.type !== "arrow") stopCable();
      }
      // Interface / IP / VLAN labels at the cable ends, and the "int" buttons of the selected cable.
      const zoom = appState.zoom.value;
      const marks: CableMark[] = [];
      if (zoom >= 0.35) {
        for (const e of elements) {
          const c = !e.isDeleted ? cableOf(e) : undefined;
          if (!c) continue;
          const sel = Object.keys(appState.selectedElementIds);
          const isSel = sel.length === 1 && sel[0] === e.id && !appState.newElement;
          for (const en of cableEnds(e)) {
            const info = c.ends?.[en.end];
            if (!info && !isSel) continue;
            marks.push({
              cableId: e.id,
              end: en.end,
              x: Math.round((en.p.x + appState.scrollX) * zoom),
              y: Math.round((en.p.y + appState.scrollY) * zoom),
              dir: { x: Math.round(en.dir.x * 1000) / 1000, y: Math.round(en.dir.y * 1000) / 1000 },
              info,
              selected: isSel,
            });
          }
        }
      }
      setCableMarks((prev) => (JSON.stringify(prev) === JSON.stringify(marks) ? prev : marks));
      setCableZoom(zoom);
      // The middle of each cable with an IP at one end: where its live state shows.
      const mids: { cableId: string; x: number; y: number }[] = [];
      if (zoom >= 0.35) {
        for (const e of elements) {
          const c = !e.isDeleted ? cableOf(e) : undefined;
          if (!c || !(c.ends?.a?.ip || c.ends?.b?.ip) || !("points" in e)) continue;
          const pts = e.points;
          const n = pts.length;
          const [px, py] = n % 2 ? pts[(n - 1) / 2] : [(pts[n / 2 - 1][0] + pts[n / 2][0]) / 2, (pts[n / 2 - 1][1] + pts[n / 2][1]) / 2];
          mids.push({ cableId: e.id, x: Math.round((e.x + px + appState.scrollX) * zoom), y: Math.round((e.y + py + appState.scrollY) * zoom) });
        }
      }
      setCableMids((prev) => (JSON.stringify(prev) === JSON.stringify(mids) ? prev : mids));
      // Cables follow their items (and go with them): settled once per frame, and only when the
      // scene (or the pointer, which ends a drag) changed since the last pass.
      let sceneKey = appState.cursorButton === "down" ? 1 : 0;
      for (const e of elements) sceneKey += e.version;
      const changedScene = sceneKey !== cableKey.current;
      cableKey.current = sceneKey;
      if (editor && xc && changedScene && cableFrame.current === null) {
        cableFrame.current = requestAnimationFrame(() => {
          cableFrame.current = null;
          maintainCables(xc);
        });
      }
      if (appState.theme !== excalidrawTheme.current) {
        excalidrawTheme.current = appState.theme;
        if (appState.theme !== themeRef.current) toggle();
      }
      const selected = Object.keys(appState.selectedElementIds);
      const el = selected.length === 1 ? elements.find((e) => e.id === selected[0]) : undefined;
      const tid = terminalIdOf(el) ?? ((el?.customData as any)?.webId as string | undefined) ?? ((el?.customData as any)?.codeId as string | undefined) ?? ((el?.customData as any)?.notebookId as string | undefined);
      const nd = nodeDataOf(el);
      setTerminalSelected(!!tid || !!nd || !!attachmentOf(el));
      const active = appState.activeEmbeddable?.element.id === el?.id && appState.activeEmbeddable?.state === "active";
      const x = excalidrawRef.current;
      const next =
        // An icon is only "active" for an instant (each click on it is turned back into a plain
        // selection): keep its toolbar, so it doesn't vanish and pop in again at every click.
        el && (tid || nd) && !el.isDeleted && (!active || nd) && !appState.isResizing && !appState.isRotating
          ? {
              id: el.id,
              kind: nd ? ("node" as const) : windowNodeId(el) ? ("window" as const) : ("legacy" as const),
              left: Math.round((el.x + el.width + appState.scrollX) * appState.zoom.value),
              top: Math.round((el.y + appState.scrollY) * appState.zoom.value),
              collapsed: !!(el.customData as TileData | undefined)?.collapsed,
              shells: nd ? nd.shells.map((s) => ({ id: s.terminalId, open: !!(x && openWindowOf(x, s.terminalId)) })) : [],
              webs: nd ? (nd.webs ?? []).map((w) => ({ id: w.webId, open: !!(x && openWebWindowOf(x, w.webId)) })) : [],
              codes: nd ? (nd.codes ?? []).map((c) => ({ id: c.docId, open: !!(x && openCodeWindowOf(x, c.docId)), label: c.label })) : [],
              notebooks: nd ? (nd.notebooks ?? []).map((c) => ({ id: c.docId, open: !!(x && openNotebookWindowOf(x, c.docId)), label: c.label })) : [],
              remote: !!nd?.remote,
              bounce: nd?.remote?.target.kind === "ssh",
            }
          : null;
      setSelTerm((prev) => (JSON.stringify(prev) === JSON.stringify(next) ? prev : next));
      // A shape or group with cables (a tile has its own toolbar): same key as in the topology export.
      let cfg: { key: string; left: number; top: number } | null = null;
      if (selected.length && !nd && !appState.newElement && !appState.isResizing && !appState.isRotating) {
        const sel = elements.filter((e) => appState.selectedElementIds[e.id] && !e.isDeleted);
        const target = (e: ExcalidrawElement) => (e.type === "text" && e.containerId ? (elements.find((c) => c.id === e.containerId) ?? e) : e);
        const first = sel[0] && target(sel[0]);
        const group = first?.groupIds.at(-1);
        const okSel = first && !cableOf(first) && !terminalIdOf(first) && !(first.customData as any)?.webId && !(first.customData as any)?.codeId && !(first.customData as any)?.notebookId && sel.every((e) => (group ? e.groupIds.at(-1) === group : target(e).id === first.id));
        if (okSel) {
          const members = group ? elements.filter((e) => !e.isDeleted && e.groupIds.includes(group) && !cableOf(e)) : [first];
          const tile = members.find((e) => nodeDataOf(e));
          const key = tile ? tile.id : group ? `group:${group}` : first.id;
          const hit = (a: { id?: string; group?: string }) => (a.group ? a.group === group : !!a.id && members.some((m) => m.id === a.id));
          if (elements.some((e) => !e.isDeleted && cableOf(e) && (hit(cableOf(e)!.a) || hit(cableOf(e)!.b)))) {
            const right = Math.max(...sel.map((e) => e.x + e.width));
            const top = Math.min(...sel.map((e) => e.y));
            cfg = { key, left: Math.round((right + appState.scrollX) * appState.zoom.value), top: Math.round((top + appState.scrollY) * appState.zoom.value) };
          }
        }
      }
      setCfgSel((prev) => (JSON.stringify(prev) === JSON.stringify(cfg) ? prev : cfg));
      // The window being used (active, or just selected) goes above the windows it overlaps.
      const isWindow = (e?: ExcalidrawElement) => !!e && !e.isDeleted && !nodeDataOf(e) && !!(terminalIdOf(e) || (e.customData as any)?.webId || (e.customData as any)?.codeId || (e.customData as any)?.notebookId);
      const activeEl = appState.activeEmbeddable?.state === "active" ? appState.activeEmbeddable.element : undefined;
      const focusId = isWindow(activeEl) ? activeEl!.id : isWindow(el) ? el!.id : null;
      if (focusId !== frontRef.current) {
        frontRef.current = focusId;
        if (editor && x && focusId) {
          const wasActive = activeEl?.id === focusId;
          setTimeout(() => {
            if (bringToFront(x, focusId) && wasActive) activate(x, focusId);
          }, 0);
        }
      }
      // The dock is for editors only (it opens, hides and closes windows).
      if (x && editor) {
        const groups: DockGroup[] = elements
          .filter((e) => !e.isDeleted && nodeDataOf(e))
          .map((e) => {
            const nd = nodeDataOf(e)!;
            return {
              nodeId: e.id,
              title: nd.title?.split("\n")[0] || null,
              shells: nd.shells.map((s) => ({ id: s.terminalId, open: !!openWindowOf(x, s.terminalId) })),
              webs: (nd.webs ?? []).map((w) => ({ id: w.webId, open: !!openWebWindowOf(x, w.webId) })),
              codes: (nd.codes ?? []).map((c) => ({ id: c.docId, open: !!openCodeWindowOf(x, c.docId), label: c.label })),
              notebooks: (nd.notebooks ?? []).map((c) => ({ id: c.docId, open: !!openNotebookWindowOf(x, c.docId), label: c.label })),
              remote: !!nd.remote,
              bounce: nd.remote?.target.kind === "ssh",
              machineName: nd.machineName,
            };
          })
          .filter((g) => g.shells.length + g.webs.length + g.codes.length + g.notebooks.length > 0);
        setDock((prev) => (JSON.stringify(prev) === JSON.stringify(groups) ? prev : groups));
      }
      // A node was deleted (here or by someone else): its windows go with it.
      if (editor && x) {
        const orphans = orphanWindows(elements);
        if (orphans.length) setTimeout(() => deleteElements(x, orphans), 0);
      }
    },
    [session, theme, toggle, editor, stopCable],
  );

  /**
   * Standalone (older) terminals: window ⇄ tile on the same element (size + customData: collapsed
   * flag, remembered sizes, label, library icon). Synced encrypted and undoable.
   */
  const updateTerminal = useCallback((elementId: string, patch: TilePatch | null, toggle: boolean) => {
    const x = excalidrawRef.current;
    if (!x) return;
    const el = x.getSceneElementsIncludingDeleted().find((e) => e.id === elementId);
    if (!el) return;
    const data = (el.customData ?? {}) as TileData;
    // Never let the canvas draw a frame under the (possibly transparent) tile.
    const frameless = { strokeColor: "transparent", backgroundColor: "transparent" } as const;
    let next = newElementWith(el, { ...frameless, customData: patch ? { ...data, ...patch } : data });
    const collapse = toggle && !data.collapsed;
    if (toggle) {
      const d = next.customData as TileData;
      next = collapse
        ? newElementWith(next, {
            width: d.tile?.w ?? TILE,
            height: d.tile?.h ?? TILE,
            customData: { ...d, collapsed: true, expanded: { w: next.width, h: next.height } },
          })
        : newElementWith(next, {
            width: d.expanded?.w ?? TERM_W,
            height: d.expanded?.h ?? TERM_H,
            customData: { ...d, collapsed: false, tile: { w: next.width, h: next.height } },
          });
    }
    x.updateScene({
      elements: x.getSceneElementsIncludingDeleted().map((e) => (e.id === elementId ? next : e)),
      appState: toggle ? ({ activeEmbeddable: null, selectedElementIds: {} } as any) : undefined,
      captureUpdate: CaptureUpdateAction.IMMEDIATELY,
    });
    if (toggle && !collapse) activate(x, elementId);
  }, []);

  /** Probes the interfaces of every machine behind a cable end and compares them with the drawing. */
  const runSchema = useCallback(async () => {
    const x = excalidrawRef.current;
    if (!x) return;
    setSchema((prev) => ({ running: true, machines: prev?.machines ?? [], remote: prev?.remote ?? [] }));
    try {
      const inUse = new Set([...session.terminals.values()].map((t) => t.machineId).concat([...session.webs.values()].map((w) => w.machineId)));
      const plan = planSchemaCheck(x, (id) => liveMachineRef.current(id), inUse, exportNameOf(x));
      const machines = plan.machines.size ? await listMachines(keys) : [];
      const machinesChecked = await runSchemaCheck(plan, machines, node.id);
      setSchema({ running: false, machines: machinesChecked, remote: plan.remote });
      const old = machinesChecked.find((c) => c.outdated);
      if (old) reportOutdated(new OutdatedError(old.name, "schema"));
    } catch (e) {
      toast.error(e);
      setSchema(null);
    }
  }, [keys, node.id, session]);

  const schemaEndLabel = (cableId: string, end: "a" | "b") => {
    const x = excalidrawRef.current;
    const info = x && cableOf(x.getSceneElements().find((e) => e.id === cableId))?.ends?.[end];
    return [info?.iface, info?.ip].filter(Boolean).join(" ") || "extrémité";
  };

  /** Quick fix from the panel: the drawing takes the real value (one undo step), then the check runs again. */
  const fixSchema = (r: EndResult, f: Finding) => {
    const x = excalidrawRef.current;
    const info = x && cableOf(x.getSceneElements().find((e) => e.id === r.cableId))?.ends?.[r.end];
    if (!x || !info || !f.fix) return;
    setCableEnd(x, r.cableId, r.end, applyFix(info, f.fix.patch));
    setTimeout(() => void runSchema(), 50);
  };

  /** Badges for the cable ends with a discrepancy. */
  const schemaMarks = useMemo(() => {
    const out: Record<string, string[]> = {};
    for (const m of schema?.machines ?? []) for (const e of m.ends ?? []) if (e.findings.length) out[e.key] = endMessages(e);
    return out;
  }, [schema]);

  // Whether "Vérifier le schéma" has anything to look at: a cable end with data on an icon backed by an agent machine.
  useEffect(() => {
    if (!excalidraw) return;
    const tick = () => {
      const inUse = new Set([...session.terminals.values()].map((t) => t.machineId).concat([...session.webs.values()].map((w) => w.machineId)));
      setSchemaPossible(planSchemaCheck(excalidraw, (id) => liveMachineRef.current(id), inUse, () => "").machines.size > 0);
    };
    const timer = setInterval(tick, 2000);
    tick();
    return () => clearInterval(timer);
  }, [excalidraw, session]);

  // Live state of the cables: the IPs at their ends are pinged from the user's own machines at
  // the other ends (see board/linkStatus.ts), as soon as cables or IPs change, else every 10 s,
  // and not while the tab is in the background.
  useEffect(() => {
    if (!excalidraw) return;
    let stopped = false;
    let running = false;
    let lastKey = "";
    let lastRun = 0;
    let machines: Machine[] | null = null;
    let machinesAt = 0;
    const tick = async () => {
      if (stopped || running || document.visibilityState === "hidden") return;
      const inUse = new Set([...session.terminals.values()].map((t) => t.machineId).concat([...session.webs.values()].map((w) => w.machineId)));
      const plan = planProbes(excalidraw, (id) => liveMachineRef.current(id), inUse);
      const key = planKey(plan);
      if (!plan.size) {
        if (lastKey) setLinks({});
        lastKey = "";
        return;
      }
      if (key === lastKey && Date.now() - lastRun < 10_000) return;
      running = true;
      try {
        if (!machines || Date.now() - machinesAt > 60_000) {
          machines = await listMachines(keys);
          machinesAt = Date.now();
        }
        const states = await runProbes(plan, machines, node.id);
        if (!stopped) setLinks((prev) => (JSON.stringify(prev) === JSON.stringify(states) ? prev : states));
        lastKey = key;
        lastRun = Date.now();
      } catch {
        // Machines unavailable: try again on the next tick.
      } finally {
        running = false;
      }
    };
    const timer = setInterval(tick, 2000);
    void tick();
    return () => {
      stopped = true;
      clearInterval(timer);
    };
  }, [excalidraw, keys, session]);

  // A click in a terminal's shell area (below its title bar) opens it for typing right away:
  // without this, Excalidraw only selects the window and wants a second click to activate it.
  // The title bar keeps selecting and moving the window.
  useEffect(() => {
    const onDown = (e: PointerEvent) => {
      const x = excalidrawRef.current;
      if (!x || e.button !== 0 || e.shiftKey || e.ctrlKey || e.metaKey || e.altKey) return;
      if (!(e.target instanceof HTMLCanvasElement) || !e.target.closest(".board-canvas")) return;
      const st = x.getAppState();
      if (st.activeTool.type !== "selection") return;
      const { x: sx, y: sy } = viewportCoordsToSceneCoords({ clientX: e.clientX, clientY: e.clientY }, st);
      // The topmost window under the pointer, as drawn.
      const hit = [...x.getSceneElements()]
        .reverse()
        .find((el) => el.type === "embeddable" && sx >= el.x && sx <= el.x + el.width && sy >= el.y && sy <= el.y + el.height);
      if (!hit || !(terminalIdOf(hit) || (hit.customData as any)?.codeId || (hit.customData as any)?.notebookId) || nodeDataOf(hit) || (hit.customData as TileData | undefined)?.collapsed) return;
      // The title bar selects and moves the window, except when it is locked (or the whole drawing,
      // in navigation mode): then any click opens the shell (and its title bar buttons), since the
      // window can't be selected.
      if (sy <= hit.y + TERM_HEAD && !hit.locked && drawing) return;
      if (st.activeEmbeddable?.element.id === hit.id && st.activeEmbeddable.state === "active") return;
      e.preventDefault();
      e.stopPropagation();
      if (editor) bringToFront(x, hit.id);
      activate(x, hit.id);
    };
    document.addEventListener("pointerdown", onDown, true);
    return () => document.removeEventListener("pointerdown", onDown, true);
  }, [editor, drawing]);

  /** A draw.io file dropped into this board: its pages side by side, centered in the view, selected. */
  const importDrawio = useCallback(async (file: File) => {
    const x = excalidrawRef.current;
    if (!x) return;
    try {
      const pages = await drawioElements(await file.text(), true);
      const added: any[] = [];
      let offset = 0;
      for (const p of pages) {
        const live = p.elements.filter((e) => !e.isDeleted);
        if (!live.length) continue;
        const minX = Math.min(...live.map((e) => e.x));
        // Group ids come from draw.io's cell ids, which repeat across pages and copies of a file:
        // fresh ones per page, or importing twice would tie the copies' groups together.
        const groups = new Map<string, string>();
        const fresh = (g: string) => groups.get(g) ?? (groups.set(g, crypto.randomUUID()), groups.get(g)!);
        added.push(...live.map((e) => ({ ...e, x: e.x - minX + offset, groupIds: (e.groupIds ?? []).map(fresh) })));
        offset += Math.max(...live.map((e) => e.x + e.width)) - minX + 120;
      }
      if (!added.length) return toast("Ce schéma draw.io est vide");
      const st = x.getAppState();
      const minX = Math.min(...added.map((e) => e.x));
      const minY = Math.min(...added.map((e) => e.y));
      const w = Math.max(...added.map((e) => e.x + e.width)) - minX;
      const h = Math.max(...added.map((e) => e.y + e.height)) - minY;
      const c = viewportCoordsToSceneCoords({ clientX: st.offsetLeft + st.width / 2, clientY: st.offsetTop + st.height / 2 }, st);
      const dx = c.x - w / 2 - minX;
      const dy = c.y - h / 2 - minY;
      const placed = added.map((e) => newElementWith(e, { x: e.x + dx, y: e.y + dy }));
      x.updateScene({
        elements: [...x.getSceneElementsIncludingDeleted(), ...placed],
        appState: { selectedElementIds: Object.fromEntries(placed.filter((e) => !(e as any).containerId).map((e) => [e.id, true])) } as any,
        captureUpdate: CaptureUpdateAction.IMMEDIATELY,
      });
      toast(pages.length > 1 ? `${pages.length} pages draw.io importées` : "Schéma draw.io importé");
    } catch (e) {
      toast.error(e instanceof Error && /draw\.io/.test(e.message) ? `${file.name} : ${e.message}` : e);
    }
  }, []);

  /** Opens an attached file in the viewer (PDF, image, text), or downloads it. */
  const openAttachment = useCallback((a: Attachment) => {
    const x = excalidrawRef.current;
    const blob = x && attachmentBlob(x, a, viewType(a));
    if (!blob) return toast.error("Ce fichier n'est pas encore arrivé (ou a été retiré du tableau)");
    if (viewKind(a)) setViewing({ a, blob });
    else saveBlob(blob, a.name);
  }, []);

  /** Adds files to the board as tiles (toolbar button, or files dropped on the canvas). */
  const addAttachments = useCallback(async (files: File[], at?: { x: number; y: number }) => {
    const x = excalidrawRef.current;
    if (!x || !files.length) return;
    try {
      const { added, skipped } = await attachFiles(x, files, at);
      if (skipped.length) toast.error(`Trop lourd (${Math.round(MAX_ATTACH / 1024 / 1024)} Mo max) : ${skipped.join(", ")}`);
      if (added) toast(added > 1 ? `${added} fichiers ajoutés` : "Fichier ajouté");
    } catch (e) {
      toast.error(e);
    }
  }, []);

  /**
   * Files dropped on the canvas: images and Excalidraw scenes stay Excalidraw's; anything else
   * (PDF, text, archives…) becomes an attached file where it was dropped.
   */
  const onCanvasDrop = useCallback(
    (e: React.DragEvent) => {
      const x = excalidrawRef.current;
      const files = [...(e.dataTransfer?.files ?? [])];
      // Only drops on the canvas itself: a file dropped on a shell window goes to its machine.
      if (!x || !drawing || !files.length || !(e.target instanceof HTMLCanvasElement)) return;
      if (files.every((f) => f.type.startsWith("image/") || /\.(excalidraw|excalidrawlib|json)$/i.test(f.name))) return;
      e.preventDefault();
      e.stopPropagation();
      const at = viewportCoordsToSceneCoords({ clientX: e.clientX, clientY: e.clientY }, x.getAppState());
      void addAttachments(files, at);
    },
    [drawing, addAttachments],
  );

  /**
   * Double-click on a node's icon opens it; on a terminal's title bar, hides / reduces it, whether
   * active or just selected. On an attached file, opens it (for viewers too).
   */
  const onCanvasDoubleClick = useCallback(
    (e: React.MouseEvent) => {
      const x = excalidrawRef.current;
      if (!x || (e.target as HTMLElement).closest("button")) return;
      const { x: sx, y: sy } = viewportCoordsToSceneCoords({ clientX: e.clientX, clientY: e.clientY }, x.getAppState());
      const file = [...x.getSceneElements()]
        .reverse()
        .find((el) => el.type === "embeddable" && sx >= el.x && sx <= el.x + el.width && sy >= el.y && sy <= el.y + el.height);
      const att = attachmentOf(file);
      if (att) {
        e.preventDefault();
        e.stopPropagation();
        openAttachment(att);
        return;
      }
      if (!editor) return;
      // The topmost embed under the pointer (icons and windows are embeds; drawings such as a
      // cable passing over an icon don't hide it). A window above the icon wins.
      const top = [...x.getSceneElements()]
        .reverse()
        .find((el) => !el.isDeleted && el.type === "embeddable" && sx >= el.x && sx <= el.x + el.width && sy >= el.y && sy <= el.y + el.height);
      if (top && nodeDataOf(top)) {
        e.preventDefault();
        e.stopPropagation(); // Excalidraw would activate it (or edit a label)
        // After Excalidraw's own delayed activation of the first click (100 ms), so the opened
        // shell keeps the focus.
        const id = top.id;
        setTimeout(() => openNode(id), 150);
        return;
      }
      const hit = [...x.getSceneElements()]
        .reverse()
        .find(
          (el) =>
            (terminalIdOf(el) || (el.customData as any)?.webId || (el.customData as any)?.codeId || (el.customData as any)?.notebookId) &&
            !(el.customData as TileData).collapsed &&
            sx >= el.x &&
            sx <= el.x + el.width &&
            sy >= el.y &&
            sy <= el.y + TERM_HEAD,
        );
      if (!hit) return;
      e.preventDefault();
      e.stopPropagation(); // keep Excalidraw from treating it as "edit / enter element"
      reduce(hit.id);
    },
    [editor, reduce, openNode, openAttachment],
  );

  const updateTerminalRef = useRef(updateTerminal);
  updateTerminalRef.current = updateTerminal;

  /** What a notebook window may ask of the app: the machine it could run a kernel on, and starting one (after asking). */
  const notebookHost = useMemo<NotebookHost>(() => {
    const machineOf = async (nodeId: string): Promise<Machine | null> => {
      const id = nodeMachineRef.current(nodeId);
      return (id && (await listMachines(keys)).find((m) => m.id === id)) || null;
    };
    return {
      theme,
      confirm: confirmDialog,
      toast,
      kernelMachine: async (nodeId) => {
        const m = await machineOf(nodeId);
        return m ? { name: m.name } : null;
      },
      startKernel: async (nodeId, cwd, purpose) => {
        const m = await machineOf(nodeId);
        if (!m) {
          toast("Machine introuvable, ou tu n'y as pas accès");
          return null;
        }
        if (!m.online) {
          toast(`${m.name} est hors ligne`);
          return null;
        }
        if (!supports(m.agentCaps, "kernel")) {
          const e = new OutdatedError(m.name, "kernel");
          reportOutdated(e);
          toast(e.message);
          return null;
        }
        const ok = await confirmDialog({
          title: `Démarrer un noyau Python sur ${m.name} ?`,
          text: `Le noyau exécute du code Python avec les droits de l'agent de ${m.name}${cwd ? `, dans ${cwd}` : ""}. Tous les éditeurs de ce tableau pourront y exécuter ${purpose === "code" ? "du code Python" : "des cellules"}, comme dans un shell partagé. Il faut ipykernel et jupyter_client sur la machine.`,
          confirm: "Démarrer",
        });
        if (!ok) return null;
        try {
          const info = await session.createTerminal(m, 80, 24, { kind: "jupyter", host: "", port: 0, ...(cwd ? { cwd } : {}) });
          return info.id;
        } catch (e) {
          toast.error(e);
          return null;
        }
      },
    };
  }, [theme, session, keys]);

  const renderEmbeddable = useCallback(
    (element: NonDeleted<ExcalidrawEmbeddableElement>, appState: AppState) => {
      const active = appState.activeEmbeddable?.element.id === element.id && appState.activeEmbeddable.state === "active";
      const x = excalidrawRef.current;
      const att = attachmentOf(element);
      if (att) {
        const f = viewKind(att) === "image" ? x?.getFiles()[att.fileId as any] : undefined;
        const thumb = typeof f?.dataURL === "string" && f.dataURL.startsWith("data:image/") ? f.dataURL : null;
        return <AttachmentTile a={att} thumb={thumb} active={active} onActivate={() => onNodeActivateRef.current(element.id)} />;
      }
      const nd = nodeDataOf(element);
      if (nd) {
        return (
          <NodeTile
            session={session}
            shells={nd.shells.map((s) => s.terminalId)}
            webCount={(nd.webs ?? []).length}
            codeCount={(nd.codes ?? []).length}
            notebookCount={(nd.notebooks ?? []).length}
            machineName={nd.machineName}
            remote={!!nd.remote}
            openCount={x ? nd.shells.filter((s) => openWindowOf(x, s.terminalId)).length + (nd.webs ?? []).filter((w) => openWebWindowOf(x, w.webId)).length + (nd.codes ?? []).filter((c) => openCodeWindowOf(x, c.docId)).length + (nd.notebooks ?? []).filter((c) => openNotebookWindowOf(x, c.docId)).length : 0}
            title={nd.title}
            icon={nd.icon}
            active={active}
            onActivate={() => onNodeActivateRef.current(element.id)}
          />
        );
      }
      const codeId = (element.customData as any)?.codeId as string | undefined;
      if (codeId) {
        const nid = windowNodeId(element);
        const owner = nodeDataOf(x && nid ? findEl(x, nid) : undefined);
        // The node's shells, open ones first: files go through the first running local one.
        const shells = (owner?.shells ?? []).map((sh) => sh.terminalId);
        if (x) shells.sort((a, b) => Number(!!openWindowOf(x, b)) - Number(!!openWindowOf(x, a)));
        return (
          <Suspense fallback={<div className="term code"><div className="term-body"><div className="term-veil">Chargement de l'éditeur…</div></div></div>}>
            <CodeEmbed
              host={notebookHost}
              nodeId={nid}
              session={session}
              docId={codeId}
              active={active}
              shells={shells}
              notebookDocs={(owner?.notebooks ?? []).map((n) => n.docId)}
              title={owner?.title?.split("\n")[0] ?? null}
              onHide={editor && nid ? () => hideShell(excalidrawRef.current!, element.id) : undefined}
              onLabel={editor && nid ? (n) => void setDocLabel(excalidrawRef.current!, "code", nid, codeId, n) : undefined}
              onOpenFile={nid ? (path) => openExplorerFile(nid, path) : undefined}
              onPath={(path) => void (path ? codePaths.current.set(codeId, path) : codePaths.current.delete(codeId))}
              onRemove={
                editor && nid
                  ? () => {
                      removeCode(excalidrawRef.current!, nid, codeId);
                      void discardDocs(session, [{ doc: codeId, notebook: false }]);
                    }
                  : undefined
              }
            />
          </Suspense>
        );
      }
      const notebookId = (element.customData as any)?.notebookId as string | undefined;
      if (notebookId) {
        const nid = windowNodeId(element);
        const owner = nodeDataOf(x && nid ? findEl(x, nid) : undefined);
        const shells = (owner?.shells ?? []).map((sh) => sh.terminalId);
        if (x) shells.sort((a, b) => Number(!!openWindowOf(x, b)) - Number(!!openWindowOf(x, a)));
        return (
          <Suspense fallback={<div className="term notebook"><div className="term-body"><div className="term-veil">Chargement du notebook…</div></div></div>}>
            <NotebookEmbed
              host={notebookHost}
              session={session}
              docId={notebookId}
              nodeId={nid ?? ""}
              active={active}
              shells={shells}
              title={owner?.title?.split("\n")[0] ?? null}
              onHide={editor && nid ? () => hideShell(excalidrawRef.current!, element.id) : undefined}
              onLabel={editor && nid ? (n) => void setDocLabel(excalidrawRef.current!, "notebook", nid, notebookId, n) : undefined}
              onRemove={
                editor && nid
                  ? () => {
                      removeNotebook(excalidrawRef.current!, nid, notebookId);
                      void discardDocs(session, [{ doc: notebookId, notebook: true }]);
                    }
                  : undefined
              }
            />
          </Suspense>
        );
      }
      const webId = (element.customData as any)?.webId as string | undefined;
      if (webId) {
        const nid = windowNodeId(element);
        const owner = nodeDataOf(x && nid ? findEl(x, nid) : undefined);
        return (
          <WebEmbed
            session={session}
            webId={webId}
            active={active}
            title={owner?.title?.split("\n")[0] ?? null}
            onHide={editor && nid ? () => hideShell(excalidrawRef.current!, element.id) : undefined}
            onRemove={
              editor
                ? () => {
                    session.closeWeb(webId);
                    if (nid) removeWeb(excalidrawRef.current!, nid, webId);
                  }
                : undefined
            }
          />
        );
      }
      const tid = terminalIdOf(element);
      if (!tid) return null;
      const nodeId = windowNodeId(element);
      if (nodeId) {
        const owner = nodeDataOf(x ? findEl(x, nodeId) : undefined);
        return (
          <TerminalEmbed
            session={session}
            terminalId={tid}
            active={active}
            collapsed={false}
            title={owner?.title?.split("\n")[0] ?? null}
            onToggleCollapsed={editor ? () => hideShell(excalidrawRef.current!, element.id) : undefined}
            toggleTitle="Masquer (le shell continue, l'icône reste sur le schéma)"
            locked={element.locked}
            onToggleLock={editor ? () => setWindowLocked(excalidrawRef.current!, element.id, !element.locked) : undefined}
            onKill={() => {
              session.closeTerminal(tid);
              if (excalidrawRef.current) removeShell(excalidrawRef.current, nodeId, tid, shellMachineName(tid));
            }}
          />
        );
      }
      const data = (element.customData ?? {}) as TileData;
      return (
        <TerminalEmbed
          session={session}
          terminalId={tid}
          active={active}
          collapsed={!!data.collapsed}
          title={data.title}
          icon={data.icon}
          onToggleCollapsed={editor ? () => updateTerminal(element.id, null, true) : undefined}
          onCustomize={editor ? (patch, collapse) => updateTerminal(element.id, patch, collapse && !data.collapsed) : undefined}
        />
      );
    },
    [session, editor, updateTerminal, notebookHost],
  );

  const validateEmbeddable = useCallback((link: string) => (link.startsWith(LINK_BASE) ? true : undefined), []);

  /** Whether the selected node has a running local shell (files can be read from it). */
  const selLocalShell = !!(selTerm && excalidraw && selTerm.kind === "node" && localShellIds(session, nodeDataOf(findEl(excalidraw, selTerm.id))).length);

  const everyone = useMemo(() => {
    const seen = new Map<string, Peer>();
    for (const p of peers) if (p.userId !== user.id) seen.set(p.userId, p);
    return [...seen.values()];
  }, [peers, user.id]);

  return (
    <div className="board-page">
      <header className="board-header">
        <button className="btn btn-icon btn-sm" title="Retour" onClick={() => navigate(node.parentId ? `/folder/${node.parentId}` : node.ownerId === user.id ? "/" : "/shared")}>
          <ArrowLeft size={18} />
        </button>
        <BoardTitle name={node.name} editable={drawing} onRename={(n) => renameItem(ctx, node.id, n).then(refresh).catch(toast.error)} />
        <span className="save-state" title="Chiffré de bout en bout">
          <Lock size={13} />
        </span>
        <ConnBadge state={conn} />
        {editor && (
          <button
            className={`btn btn-sm ${navMode ? "btn-primary" : ""}`}
            aria-pressed={navMode}
            data-testid="nav-mode"
            title={
              navMode
                ? "Mode navigation : la maquette est verrouillée (rien ne bouge ni ne s'efface), les terminaux restent utilisables. Clique pour repasser en édition."
                : "Mode navigation : verrouille la maquette pour toi (rien ne bouge ni ne s'efface par erreur) ; les terminaux restent utilisables"
            }
            onClick={() => {
              const next = !navMode;
              if (next && cableMode) {
                excalidrawRef.current?.setActiveTool({ type: "selection" });
                stopCable();
              }
              writeStorage(navKey, next ? "1" : "0");
              setNavMode(next);
            }}
          >
            {navMode ? <Lock size={16} /> : <LockOpen size={16} />} Navigation
          </button>
        )}
        {!editor && (
          <span className="badge">
            <Eye size={12} /> {node.suspect ? "Lecture seule : clé non confirmée par le dossier" : "Lecture seule"}
          </span>
        )}
        <div className="spacer" />
        <div className="peers">
          {everyone.slice(0, 5).map((p) => (
            <Avatar key={p.userId} name={p.name} color={p.color} title={`${p.name} est sur le tableau${p.role === "viewer" ? " (lecture)" : ""}`} />
          ))}
          {everyone.length > 5 && (
            <div className="avatar" style={{ background: "var(--muted)" }}>
              +{everyone.length - 5}
            </div>
          )}
        </div>
        {drawing && (
          <button
            className={`btn btn-sm ${cableMode ? "btn-primary" : ""}`}
            aria-pressed={cableMode}
            title="Câble : relie deux éléments (formes, éléments de bibliothèque, machines). Tire-le d'un élément à l'autre."
            onClick={() => (cableMode ? (excalidrawRef.current?.setActiveTool({ type: "selection" }), stopCable()) : startCable())}
          >
            <Spline size={16} /> Câble
          </button>
        )}
        {drawing && (
          <button ref={termButton} className="btn btn-primary btn-sm" title="Nouvelle machine + shell (Alt+T)" onClick={(e) => setPicker(picker ? null : { anchor: e.currentTarget })}>
            <TerminalSquare size={16} /> Terminal
          </button>
        )}
        {drawing && (
          <button className="btn btn-icon btn-sm" data-testid="attach-button" title={`Joindre un fichier (PDF, image, texte… ${Math.round(MAX_ATTACH / 1024 / 1024)} Mo max) : double-clic dessus pour l'ouvrir ou le télécharger`} onClick={() => attachInput.current?.click()}>
            <Paperclip size={16} />
          </button>
        )}
        {outdatedAgents > 0 && (
          <button
            className="btn btn-sm"
            data-testid="update-agents-button"
            title="Met à jour les agents des machines de ce tableau (version signée, redémarrage de l'agent)"
            onClick={() => setUpdatingAgents(true)}
          >
            <RefreshCw size={16} /> Mettre à jour les agents ({outdatedAgents})
          </button>
        )}
        <button className="btn btn-icon btn-sm" title="Exporter le schéma (image, topologie Containerlab, Mermaid, JSON)" onClick={(e) => setExportMenu(exportMenu ? null : e.currentTarget)}>
          <Download size={16} />
        </button>
        {schemaPossible && (
          <button
            className={`btn btn-icon btn-sm ${schema ? "btn-primary" : ""}`}
            aria-pressed={!!schema}
            title="Vérifier le schéma : compare les interfaces et IP dessinées aux machines (agent requis)"
            onClick={() => (schema ? setSchema(null) : void runSchema())}
          >
            <ListChecks size={16} />
          </button>
        )}
        <button className={`btn btn-icon btn-sm ${historyOpen ? "btn-primary" : ""}`} aria-pressed={historyOpen} title="Historique des versions" onClick={() => setHistoryOpen((o) => !o)}>
          <History size={16} />
        </button>
        {node.ownerId === user.id && (
          <button className="btn btn-sm" onClick={() => setSharing(true)}>
            <Share2 size={16} /> Partager
          </button>
        )}
        <button className="btn btn-icon btn-sm" title={theme === "dark" ? "Thème clair" : "Thème sombre"} onClick={toggle}>
          {theme === "dark" ? <Sun size={16} /> : <Moon size={16} />}
        </button>
      </header>

      <div className={`board-canvas ${terminalSelected ? "terminal-selected" : ""}`} onDoubleClickCapture={onCanvasDoubleClick} onDropCapture={onCanvasDrop}>
        <Excalidraw
          excalidrawAPI={setExcalidraw}
          theme={theme}
          langCode="fr-FR"
          name={node.name}
          isCollaborating
          viewModeEnabled={!drawing}
          onChange={onChange}
          onPointerUpdate={(p) => session.handlePointer(p as any)}
          renderEmbeddable={renderEmbeddable}
          validateEmbeddable={validateEmbeddable}
          onLinkOpen={(element, event) => {
            if (element.link?.startsWith(LINK_BASE)) event.preventDefault();
          }}
          UIOptions={{ canvasActions: { saveToActiveFile: false, toggleTheme: true, loadScene: drawing } }}
        >
          {/* Excalidraw's menu without its "Excalidraw links" section. */}
          <MainMenu>
            <MainMenu.DefaultItems.LoadScene />
            {drawing && (
              <MainMenu.Item icon={<FileInput size={16} />} onSelect={() => drawioInput.current?.click()}>
                Importer un schéma draw.io…
              </MainMenu.Item>
            )}
            <MainMenu.DefaultItems.Export />
            <MainMenu.DefaultItems.SaveAsImage />
            <MainMenu.DefaultItems.SearchMenu />
            <MainMenu.DefaultItems.Help />
            <MainMenu.DefaultItems.ClearCanvas />
            <MainMenu.Separator />
            <MainMenu.DefaultItems.ToggleTheme />
            <MainMenu.DefaultItems.ChangeCanvasBackground />
          </MainMenu>
        </Excalidraw>
        <input
          ref={drawioInput}
          type="file"
          hidden
          accept=".drawio,.dio,.xml"
          onChange={(e) => {
            const f = e.target.files?.[0];
            e.target.value = "";
            if (f) void importDrawio(f);
          }}
        />
        <input
          ref={attachInput}
          type="file"
          hidden
          multiple
          data-testid="attach-input"
          onChange={(e) => {
            const files = [...(e.target.files ?? [])];
            e.target.value = "";
            void addAttachments(files);
          }}
        />
        {viewing && (
          <AttachmentViewer
            a={viewing.a}
            blob={viewing.blob}
            onDownload={() => saveBlob(new Blob([viewing.blob], { type: "application/octet-stream" }), viewing.a.name)}
            onClose={() => setViewing(null)}
          />
        )}
        {helpOpen && (
          <HelpDialog
            onClose={() => setHelpOpen(false)}
            onDrawingHelp={() => {
              setHelpOpen(false);
              drawingHelp.current = true;
              excalidrawRef.current?.updateScene({ appState: { openDialog: { name: "help" } } as any, captureUpdate: CaptureUpdateAction.NEVER });
              // Focus inside it, or Escape would not close it (Excalidraw listens on the dialog).
              setTimeout(() => document.querySelector<HTMLElement>(".HelpDialog .Modal__content")?.focus(), 50);
            }}
          />
        )}
        <CaptureDock manager={captures} />
        {schema && <SchemaPanel report={schema} editor={drawing} labelOf={schemaEndLabel} onFix={fixSchema} onRecheck={() => void runSchema()} onClose={() => setSchema(null)} />}
        {updatingAgents && latestRelease && (
          <UpdateDialog machines={boardMachines} latest={latestRelease} boardId={node.id} onClose={() => setUpdatingAgents(false)} onChanged={() => refreshBoardMachines.current()} />
        )}
        {historyOpen && <HistoryPanel boardId={node.id} boardKey={node.key!} api={excalidraw} editor={drawing} onClose={() => setHistoryOpen(false)} />}
        {editor && dock.length > 0 && (
          <WindowDock
            session={session}
            groups={dock}
            onOpen={(nodeId, kind, id) => {
              const x = excalidrawRef.current;
              if (!x) return;
              const win = kind === "web" ? openWebWindowOf(x, id) : kind === "code" ? openCodeWindowOf(x, id) : kind === "notebook" ? openNotebookWindowOf(x, id) : openWindowOf(x, id);
              if (win) {
                // Already open: bring it into view and to the front.
                x.scrollToContent(win, { animate: true });
                bringToFront(x, win.id);
                activate(x, win.id);
              } else if (kind === "web") openWeb(x, nodeId, id);
              else if (kind === "code") openCode(x, nodeId, id);
              else if (kind === "notebook") openNotebook(x, nodeId, id);
              else openShell(x, nodeId, id);
            }}
            onHide={(kind, id) => {
              const x = excalidrawRef.current;
              const win = x && (kind === "web" ? openWebWindowOf(x, id) : kind === "code" ? openCodeWindowOf(x, id) : kind === "notebook" ? openNotebookWindowOf(x, id) : openWindowOf(x, id));
              if (x && win) hideShell(x, win.id);
            }}
            onToggleAll={(nodeId) => excalidrawRef.current && toggleAll(excalidrawRef.current, nodeId)}
            onAdd={addOnNode}
            onAddShell={(nodeId, anchor) => void newShellOnNode(nodeId, anchor)}
            onNewCode={newCodeFile}
            onOpenCode={(nodeId) => setCodePicker(nodeId)}
            onNewNotebook={newNotebook}
            onOpenNotebook={(nodeId) => setNotebookPicker(nodeId)}
            onKill={(nodeId, kind, id) => {
              const x = excalidrawRef.current;
              if (kind === "code") {
                if (x) removeCode(x, nodeId, id);
                void discardDocs(session, [{ doc: id, notebook: false }]);
              } else if (kind === "notebook") {
                if (x) removeNotebook(x, nodeId, id);
                void discardDocs(session, [{ doc: id, notebook: true }]);
              } else if (kind === "terminal") {
                session.closeTerminal(id);
                if (x) removeShell(x, nodeId, id, shellMachineName(id));
              } else {
                session.closeWeb(id);
                if (x) removeWeb(x, nodeId, id);
              }
            }}
          />
        )}
        <PointTrash api={excalidraw} editable={drawing} />
        <CableOverlay
          marks={cableMarks}
          zoom={cableZoom}
          editable={drawing}
          onEdit={(m) => setCableEdit({ cableId: m.cableId, end: m.end })}
          onMoveLabel={(m, dx, dy) => excalidrawRef.current && m.info && setCableEnd(excalidrawRef.current, m.cableId, m.end, { ...m.info, dx, dy })}
          links={links}
          schema={schemaMarks}
          mids={cableMids}
        />
        {selTerm && editor && (
          <div className="term-float" style={{ left: selTerm.left, top: selTerm.top }}>
            {selTerm.kind === "node" ? (
              <>
                {(() => {
                  const items = [...selTerm.shells, ...selTerm.webs, ...selTerm.codes, ...selTerm.notebooks];
                  if (!items.length) return null;
                  const anyOpen = items.some((it) => it.open);
                  return (
                    <>
                      {anyOpen ? (
                        <button onClick={() => toggleAll(excalidrawRef.current!, selTerm.id)} title="Masquer toutes ses fenêtres (les shells continuent) — Alt+R">
                          <Minimize2 size={14} /> Masquer
                        </button>
                      ) : (
                        <button className="primary" onClick={() => openNode(selTerm.id)} title="Ouvrir (ou double-clic sur l'icône)">
                          <Maximize2 size={14} /> Ouvrir
                        </button>
                      )}
                      <span className="sep" />
                    </>
                  );
                })()}
                {selTerm.shells.map((sh, i) => {
                  const t = session.terminals.get(sh.id);
                  return (
                    <button
                      key={sh.id}
                      className="chip"
                      aria-pressed={sh.open}
                      title={`${sh.open ? "Masquer" : "Ouvrir"} le shell ${i + 1} (${t?.label ?? "?"})`}
                      onClick={() => toggleShell(excalidrawRef.current!, selTerm.id, sh.id)}
                    >
                      <span className={`dot ${t?.status === "running" ? "on" : t?.status === "starting" ? "warn" : ""}`} />
                      <span className="lbl">
                        {i + 1}. {t?.label ?? "shell"}
                      </span>
                    </button>
                  );
                })}
                {selTerm.webs.map((w) => {
                  const info = session.webs.get(w.id);
                  return (
                    <button
                      key={w.id}
                      className="chip"
                      aria-pressed={w.open}
                      title={`${w.open ? "Masquer" : "Ouvrir"} ${info?.target?.url ?? "le site"}`}
                      onClick={() => toggleWeb(excalidrawRef.current!, selTerm.id, w.id)}
                    >
                      <Globe size={13} />
                      <span className="lbl">{info?.target?.url.replace(/^https?:\/\//, "") ?? "site"}</span>
                    </button>
                  );
                })}
                {selTerm.codes.map((c, i) => (
                  <button
                    key={c.id}
                    className="chip"
                    aria-pressed={c.open}
                    title={`${c.open ? "Masquer" : "Ouvrir"} ${c.label ?? `le fichier de code ${i + 1}`}`}
                    onClick={() => toggleCode(excalidrawRef.current!, selTerm.id, c.id)}
                  >
                    <FileCode2 size={13} />
                    <span className="lbl">{c.label ?? `Code ${i + 1}`}</span>
                  </button>
                ))}
                {selTerm.notebooks.map((c, i) => (
                  <button
                    key={c.id}
                    className="chip"
                    aria-pressed={c.open}
                    title={`${c.open ? "Masquer" : "Ouvrir"} ${c.label ?? `le notebook ${i + 1}`}`}
                    onClick={() => toggleNotebook(excalidrawRef.current!, selTerm.id, c.id)}
                  >
                    <NotebookText size={13} />
                    <span className="lbl">{c.label ?? `Notebook ${i + 1}`}</span>
                  </button>
                ))}
                <button title="Nouveau shell sur cette icône" onClick={() => void newShellOnNode(selTerm.id, anchorBelow(selTerm.id) ?? { x: 0, y: 0 })}>
                  <TerminalSquare size={14} />
                </button>
                {!selTerm.remote && (
                  <>
                    <button title="Nouveau fichier de code" onClick={() => newCodeFile(selTerm.id)}>
                      <FilePlus2 size={14} />
                    </button>
                    <button
                      title={selLocalShell ? "Ouvrir un fichier de la machine…" : "Ouvrir un fichier de la machine (il faut un shell local en cours)"}
                      disabled={!selLocalShell}
                      onClick={() => setCodePicker(selTerm.id)}
                    >
                      <FolderOpen size={14} />
                    </button>
                    <button title="Nouveau notebook" onClick={() => newNotebook(selTerm.id)}>
                      <NotebookPen size={14} />
                    </button>
                    <button
                      title={selLocalShell ? "Ouvrir un notebook de la machine…" : "Ouvrir un notebook de la machine (il faut un shell local en cours)"}
                      disabled={!selLocalShell}
                      onClick={() => setNotebookPicker(selTerm.id)}
                    >
                      <NotebookText size={14} />
                    </button>
                  </>
                )}
                {/* A device has no agent: only an SSH one can be bounced through, and no site. */}
                {(!selTerm.remote || selTerm.bounce) && (
                  <button
                    title={selTerm.remote ? "Rebondir depuis cet équipement (SSH) vers un autre" : "Ajouter : Telnet / SSH vers un équipement, site web ou bureau à distance de la machine"}
                    onClick={() => addOnNode(selTerm.id)}
                  >
                    <Plus size={14} />
                  </button>
                )}
                <span className="sep" />
                <button title="Icône et libellé" onClick={() => setCustomizing(selTerm.id)}>
                  <Palette size={14} />
                </button>
                <button title="Générer la config de l'équipement (Cisco IOS, Linux, netplan) d'après ses câbles" onClick={() => setConfigNode(selTerm.id)}>
                  <FileCode size={14} />
                </button>
              </>
            ) : selTerm.kind === "window" ? (
              <button onClick={() => reduce(selTerm.id)} title="Masquer la fenêtre (le shell continue) — Alt+R ou double-clic sur la barre">
                <Minimize2 size={14} /> Masquer
              </button>
            ) : (
              <>
                <button onClick={() => updateTerminal(selTerm.id, null, true)} title={`${selTerm.collapsed ? "Ouvrir le terminal" : "Réduire en tuile"} (Alt+R)`}>
                  {selTerm.collapsed ? <Maximize2 size={14} /> : <Minimize2 size={14} />}
                  {selTerm.collapsed ? "Ouvrir" : "Réduire"}
                </button>
                <button onClick={() => setCustomizing(selTerm.id)} title="Icône et libellé de la tuile">
                  <Palette size={14} />
                </button>
              </>
            )}
          </div>
        )}
        {cfgSel && (
          <div className="term-float" style={{ left: cfgSel.left, top: cfgSel.top }}>
            <button title="Générer la config de cet élément d'après ses câbles (Cisco IOS, Linux, netplan)" onClick={() => setConfigNode(cfgSel.key)}>
              <FileCode size={14} /> Config
            </button>
          </div>
        )}
        {conn === "connecting" && <div className="board-overlay">Connexion et déchiffrement…</div>}
        {closed && (
          <div className="board-overlay">
            <div style={{ textAlign: "center" }}>
              <p className="display" style={{ fontSize: 28 }}>
                {closed}
              </p>
              <button className="btn btn-primary" onClick={() => navigate("/")}>
                Retour
              </button>
            </div>
          </div>
        )}
      </div>

      {customizing &&
        (() => {
          const x = excalidrawRef.current;
          const el = x?.getSceneElements().find((e) => e.id === customizing);
          const nd = nodeDataOf(el);
          if (nd) {
            const label = (nd.shells[0] && session.terminals.get(nd.shells[0].terminalId)?.label) || nd.machineName || "Machine";
            return (
              <TileCustomizer
                node
                machineLabel={label}
                title={nd.title ?? null}
                icon={nd.icon ?? null}
                onSave={(look) => x && setNodeLook(x, customizing, look)}
                onClose={() => setCustomizing(null)}
              />
            );
          }
          const data = (el?.customData ?? {}) as TileData;
          const label = (data.terminalId && session.terminals.get(data.terminalId)?.label) || "Terminal";
          return (
            <TileCustomizer
              machineLabel={label}
              title={data.title ?? null}
              icon={data.icon ?? null}
              onSave={(patch, collapse) => updateTerminal(customizing, patch, collapse && !data.collapsed)}
              onClose={() => setCustomizing(null)}
            />
          );
        })()}
      {picker && (
        <MachinePicker
          anchor={picker.anchor}
          onClose={() => setPicker(null)}
          onPick={(m) => newShell(m, picker.nodeId)}
          onRemote={() => {
            setAccess({ nodeId: picker.nodeId, kind: "remote" });
            setPicker(null);
          }}
        />
      )}
      {configNode && excalidrawRef.current && <ConfigModal session={session} api={excalidrawRef.current} nodeKey={configNode} nameOf={exportNameOf(excalidrawRef.current)} onClose={() => setConfigNode(null)} />}
      {nodeMenu && (
        <NodeMenu
          session={session}
          nodeId={nodeMenu.nodeId}
          anchor={nodeMenu.anchor}
          api={excalidrawRef.current}
          onClose={() => setNodeMenu(null)}
          onNewShell={() => {
            void newShellOnNode(nodeMenu.nodeId, nodeMenu.anchor);
            setNodeMenu(null);
          }}
          onCustomize={() => {
            setCustomizing(nodeMenu.nodeId);
            setNodeMenu(null);
          }}
          onNewAccess={() => {
            addOnNode(nodeMenu.nodeId);
            setNodeMenu(null);
          }}
          onNewCode={() => {
            newCodeFile(nodeMenu.nodeId);
            setNodeMenu(null);
          }}
          onOpenCode={() => {
            setCodePicker(nodeMenu.nodeId);
            setNodeMenu(null);
          }}
          onNewNotebook={() => {
            newNotebook(nodeMenu.nodeId);
            setNodeMenu(null);
          }}
          onOpenNotebook={() => {
            setNotebookPicker(nodeMenu.nodeId);
            setNodeMenu(null);
          }}
        />
      )}
      {notebookPicker && excalidrawRef.current && (
        <CodeFilePicker
          session={session}
          node={nodeDataOf(findEl(excalidrawRef.current, notebookPicker))}
          title="Ouvrir un notebook de la machine"
          intro="Le notebook est lu par le shell local de la machine, puis partagé chiffré de bout en bout avec le tableau. Il s'exécute sur un noyau Python que tu démarres ensuite."
          keep={(e) => e.dir || /\.ipynb$/i.test(e.name)}
          onClose={() => setNotebookPicker(null)}
          onPick={(path) => {
            const nodeId = notebookPicker;
            setNotebookPicker(null);
            void openMachineNotebook(nodeId, path);
          }}
        />
      )}
      {codePicker && excalidrawRef.current && (
        <CodeFilePicker
          session={session}
          node={nodeDataOf(findEl(excalidrawRef.current, codePicker))}
          onClose={() => setCodePicker(null)}
          onPick={(path) => {
            const nodeId = codePicker;
            setCodePicker(null);
            void openMachineCode(nodeId, path);
          }}
        />
      )}
      {access &&
        (() => {
          const device = access.nodeId && excalidrawRef.current ? nodeDataOf(findEl(excalidrawRef.current, access.nodeId))?.remote : undefined;
          const remote = (bare?: boolean) => (
            <RemoteForm
              bare={bare}
              defaultTarget={access.device?.target}
              defaultHost={access.bounce ? "" : device?.target.host}
              defaultVia={access.bounce && [...(access.bounce.target.via ?? []), hopFrom(access.bounce.target)]}
              defaultMachineId={
                (access.bounce ?? access.device)?.machineId || (access.nodeId && nodeMachineId(access.nodeId)) || readStorage(LAST_MACHINE)
              }
              onClose={() => setAccess(null)}
              onCreate={(machine, target) => {
                setAccess(null);
                void newShell(machine, access.nodeId, target);
              }}
            />
          );
          // No node yet (machine picker): the session creates its node, a site needs one.
          if (!access.nodeId || access.device || access.bounce) return remote();
          const nodeId = access.nodeId;
          return (
            <AccessDialog kind={access.kind} onKind={(kind) => setAccess({ nodeId, kind })} onClose={() => setAccess(null)}>
              {remote(true)}
              <WebForm
                bare
                defaultHost={device?.target.host}
                defaultMachineId={nodeMachineId(nodeId) ?? readStorage(LAST_MACHINE)}
                onClose={() => setAccess(null)}
                onCreate={async (machine, target) => {
                  const x = excalidrawRef.current;
                  setAccess(null);
                  try {
                    const web = await session.createWeb(machine, target);
                    linkMachine({ id: session.boardId, key: session.key }, machine).catch(() => {});
                    if (x) addWeb(x, nodeId, web.id, machine.id, machine.name);
                  } catch (e) {
                    toast.error(e);
                  }
                }}
              />
              <DesktopForm
                defaultHost={device?.target.host}
                defaultMachineId={nodeMachineId(nodeId) ?? readStorage(LAST_MACHINE)}
                onCreate={(machine, proto, target) => {
                  setAccess(null);
                  openDesktop(machine, proto, target);
                }}
              />
            </AccessDialog>
          );
        })()}
      {desktop &&
        (desktop.proto === "rdp" ? (
          <RdpWindow key={desktop.key} session={session} machine={desktop.machine} target={desktop.target} onClose={() => setDesktop(null)} />
        ) : (
          <VncWindow key={desktop.key} session={session} machine={desktop.machine} target={desktop.target} onClose={() => setDesktop(null)} />
        ))}
      {cableEdit &&
        (() => {
          const x = excalidrawRef.current;
          const el = x ? findEl(x, cableEdit.cableId) : undefined;
          const c = cableOf(el);
          if (!x || !el || !c) return null;
          const anchor = c[cableEdit.end];
          const item = anchor.id ? findEl(x, anchor.id) : undefined;
          const nd = nodeDataOf(item);
          const itemName = nd
            ? nd.title?.split("\n")[0] || (nd.shells[0] && session.terminals.get(nd.shells[0].terminalId)?.label) || "machine"
            : item?.type === "text"
              ? `« ${(item as any).text.slice(0, 30)} »`
              : anchor.group
                ? "élément de bibliothèque"
                : item?.type === "ellipse"
                  ? "ellipse"
                  : item?.type === "diamond"
                    ? "losange"
                    : "rectangle";
          return (
            <CableEndForm
              info={c.ends?.[cableEdit.end]}
              itemName={itemName}
              capture={(() => {
                // A capture runs through a running local shell of the item, for editors.
                const sh = session.canEdit && nd ? nd.shells.find((r) => { const t = session.terminals.get(r.terminalId); return t?.status === "running" && !isRemoteLabel(t.label); }) : undefined;
                return sh ? { client: new FileClient(session, sh.terminalId), manager: captures, key: `${cableEdit.cableId}:${cableEdit.end}` } : null;
              })()}
              onClose={() => setCableEdit(null)}
              onSave={(info) => {
                // Keep where the label was moved to (an empty info clears everything).
                const cur = c.ends?.[cableEdit.end];
                setCableEnd(x, cableEdit.cableId, cableEdit.end, Object.keys(info).length ? { ...info, dx: cur?.dx, dy: cur?.dy } : {});
                setCableEdit(null);
              }}
            />
          );
        })()}
      {exportMenu && (
        <Menu anchor={exportMenu} onClose={() => setExportMenu(null)} align="right">
          <div className="menu-label">Exporter le schéma</div>
          {(["png", "svg"] as const).map((kind) => (
            <button
              key={kind}
              className="menu-item"
              onClick={() => {
                setExportMenu(null);
                const x = excalidrawRef.current;
                if (!x) return;
                exportDiagram(x, kind, node.name, exportNameOf(x)).catch(toast.error);
              }}
            >
              <Download size={16} /> {kind === "png" ? "Image PNG" : "Image SVG (vectorielle)"}
            </button>
          ))}
          {(
            [
              ["containerlab", "Topologie Containerlab (.clab.yml)"],
              ["mermaid", "Mermaid (.mmd)"],
              ["json", "JSON (.json)"],
            ] as [TopologyFormat, string][]
          ).map(([format, label]) => (
            <button
              key={format}
              className="menu-item"
              onClick={() => {
                setExportMenu(null);
                const x = excalidrawRef.current;
                if (!x) return;
                try {
                  const warnings = exportTopology(x, format, node.name, exportNameOf(x));
                  // Non-blocking notice: the first few warnings, the rest counted.
                  if (warnings.length) toast(`Export avec ${warnings.length} avertissement${warnings.length > 1 ? "s" : ""} : ${warnings.slice(0, 3).join(" ")}${warnings.length > 3 ? ` (+${warnings.length - 3} autres)` : ""}`);
                } catch (e) {
                  toast.error(e);
                }
              }}
            >
              <Download size={16} /> {label}
            </button>
          ))}
        </Menu>
      )}
      {sharing && <ShareModal node={node} onClose={() => setSharing(false)} />}
    </div>
  );
}

function BoardTitle({ name, editable, onRename }: { name: string; editable: boolean; onRename: (n: string) => void }) {
  const [editing, setEditing] = useState(false);
  const [draft, setDraft] = useState(name);
  if (!editing)
    return (
      <button
        className="board-title"
        title={editable ? "Renommer" : name}
        style={editable ? undefined : { cursor: "default" }}
        onClick={() => {
          if (!editable) return;
          setDraft(name);
          setEditing(true);
        }}
      >
        {name}
      </button>
    );
  const commit = () => {
    setEditing(false);
    if (draft.trim() && draft.trim() !== name) onRename(draft.trim());
  };
  return (
    <input
      className="board-title"
      autoFocus
      value={draft}
      onChange={(e) => setDraft(e.target.value)}
      onFocus={(e) => e.target.select()}
      onBlur={commit}
      onKeyDown={(e) => {
        e.stopPropagation();
        if (e.key === "Enter") commit();
        if (e.key === "Escape") setEditing(false);
      }}
    />
  );
}

function ConnBadge({ state }: { state: ConnState }) {
  if (state === "online")
    return (
      <span className="save-state" title="Synchronisé en temps réel, chiffré de bout en bout">
        <Cloud size={14} /> En direct
      </span>
    );
  if (state === "reconnecting")
    return (
      <span className="save-state" style={{ color: "var(--warn)" }} title="Les modifications seront envoyées à la reconnexion">
        <CloudOff size={14} /> Reconnexion…
      </span>
    );
  if (state === "connecting")
    return (
      <span className="save-state">
        <Loader2 size={14} className="spin" /> Connexion…
      </span>
    );
  return null;
}

function MachinePicker({ anchor, onClose, onPick, onRemote }: { anchor: MenuAnchor; onClose: () => void; onPick: (m: Machine) => void; onRemote: () => void }) {
  const keys = useKeys();
  const user = useUser();
  const [machines, setMachines] = useState<Machine[] | null>(null);
  const [folders] = useMachineFolders(user, keys);
  useEffect(() => {
    listMachines(keys).then(setMachines).catch(toast.error);
  }, [keys]);
  const last = readStorage(LAST_MACHINE);
  // In the user's folders (Machines page), when there are some.
  const groups = machines && folders?.folders.length ? groupMachines(machines, folders, "", false) : machines ? [{ folder: null, machines }] : [];
  return (
    <Menu anchor={anchor} onClose={onClose} align="right">
      <div className="menu-label">Ouvrir un terminal sur…</div>
      {machines === null && (
        <div className="menu-item" style={{ cursor: "default" }}>
          <Loader2 size={16} className="spin" /> Chargement…
        </div>
      )}
      {machines?.length === 0 && (
        <div style={{ padding: "6px 10px 10px", fontSize: 13, color: "var(--text-2)", maxWidth: 260 }}>
          Aucune machine. Ajoute un agent sur une de tes machines pour ouvrir des terminaux, ou demande à quelqu'un de te partager la sienne.
        </div>
      )}
      {groups.map((g) => [
        groups.length > 1 && (
          <div key={`f:${g.folder?.id ?? ""}`} className="menu-label">
            {g.folder?.name ?? "Sans dossier"}
          </div>
        ),
        ...g.machines.map((m) => (
        <button key={m.id} className="menu-item" disabled={!m.online} onClick={() => onPick(m)} title={m.online ? undefined : "Hors ligne"}>
          <span className={`dot ${m.online ? "on" : ""}`} />
          <span style={{ flex: 1 }}>
            {m.name}
            {m.hostname && <span style={{ color: "var(--muted)", fontSize: 12 }}> · {m.hostname}</span>}
            {m.ownerName && <span style={{ color: "var(--muted)", fontSize: 12 }}> · de {m.ownerName}</span>}
          </span>
          {m.id === last && <Check size={14} style={{ color: "var(--muted)" }} />}
        </button>
        )),
      ])}
      <div className="menu-sep" />
      {!!machines?.length && (
        <button className="menu-item" onClick={onRemote}>
          <Cable size={16} /> Telnet / SSH vers un équipement…
        </button>
      )}
      <Link to="/machines" className="menu-item">
        {machines?.length ? <Server size={16} /> : <Plus size={16} />} Gérer les machines
      </Link>
    </Menu>
  );
}

/** The shells of a node: open / hide each one, all at once, or add one. */
function NodeMenu(p: {
  session: BoardSession;
  nodeId: string;
  anchor: MenuAnchor;
  api: ExcalidrawImperativeAPI | null;
  onClose: () => void;
  onNewShell: () => void;
  onCustomize: () => void;
  onNewAccess: () => void;
  onNewCode: () => void;
  onOpenCode: () => void;
  onNewNotebook: () => void;
  onOpenNotebook: () => void;
}) {
  const api = p.api;
  const data = api ? nodeDataOf(findEl(api, p.nodeId)) : undefined;
  if (!api || !data) return null;
  const anyOpen = data.shells.some((s) => openWindowOf(api, s.terminalId)) || (data.webs ?? []).some((w) => openWebWindowOf(api, w.webId)) || (data.codes ?? []).some((c) => openCodeWindowOf(api, c.docId)) || (data.notebooks ?? []).some((c) => openNotebookWindowOf(api, c.docId));
  const hasLocalShell = localShellIds(p.session, data).length > 0;
  return (
    <Menu anchor={p.anchor} onClose={p.onClose}>
      <div className="menu-label">{data.title?.split("\n")[0] || data.machineName || "Shells"}</div>
      {data.shells.map((sh, i) => {
        const t = p.session.terminals.get(sh.terminalId);
        const open = !!openWindowOf(api, sh.terminalId);
        return (
          <button
            key={sh.terminalId}
            className={`menu-item ${open ? "selected" : ""}`}
            onClick={() => {
              p.onClose();
              toggleShell(api, p.nodeId, sh.terminalId);
            }}
          >
            <span className={`dot ${t?.status === "running" ? "on" : t?.status === "starting" ? "warn" : ""}`} />
            <span style={{ flex: 1 }}>
              Shell {i + 1} · {t?.label ?? "?"}
            </span>
            <span style={{ color: "var(--muted)", fontSize: 12 }}>{open ? "ouvert" : "masqué"}</span>
          </button>
        );
      })}
      {(data.webs ?? []).map((w) => {
        const info = p.session.webs.get(w.webId);
        const open = !!openWebWindowOf(api, w.webId);
        return (
          <button
            key={w.webId}
            className={`menu-item ${open ? "selected" : ""}`}
            onClick={() => {
              p.onClose();
              toggleWeb(api, p.nodeId, w.webId);
            }}
          >
            <Globe size={16} />
            <span style={{ flex: 1 }}>{info?.target?.url ?? "Site web"}</span>
            <span style={{ color: "var(--muted)", fontSize: 12 }}>{open ? "ouvert" : "masqué"}</span>
          </button>
        );
      })}
      {(data.codes ?? []).map((c, i) => {
        const open = !!openCodeWindowOf(api, c.docId);
        return (
          <button
            key={c.docId}
            className={`menu-item ${open ? "selected" : ""}`}
            onClick={() => {
              p.onClose();
              toggleCode(api, p.nodeId, c.docId);
            }}
          >
            <FileCode2 size={16} />
            <span style={{ flex: 1 }}>{c.label ?? `Fichier de code ${i + 1}`}</span>
            <span style={{ color: "var(--muted)", fontSize: 12 }}>{open ? "ouvert" : "masqué"}</span>
          </button>
        );
      })}
      {(data.notebooks ?? []).map((c, i) => {
        const open = !!openNotebookWindowOf(api, c.docId);
        return (
          <button
            key={c.docId}
            className={`menu-item ${open ? "selected" : ""}`}
            onClick={() => {
              p.onClose();
              toggleNotebook(api, p.nodeId, c.docId);
            }}
          >
            <NotebookText size={16} />
            <span style={{ flex: 1 }}>{c.label ?? `Notebook ${i + 1}`}</span>
            <span style={{ color: "var(--muted)", fontSize: 12 }}>{open ? "ouvert" : "masqué"}</span>
          </button>
        );
      })}
      {data.shells.length + (data.webs ?? []).length + (data.codes ?? []).length + (data.notebooks ?? []).length > 0 && (
        <>
          <div className="menu-sep" />
          <button
            className="menu-item"
            onClick={() => {
              p.onClose();
              toggleAll(api, p.nodeId);
            }}
          >
            {anyOpen ? <Minimize2 size={16} /> : <Maximize2 size={16} />} {anyOpen ? "Tout masquer" : "Tout ouvrir"}
          </button>
        </>
      )}
      <button className="menu-item" onClick={p.onNewShell}>
        <Plus size={16} /> Nouveau shell
      </button>
      {!data.remote && (
        <>
          <button className="menu-item" onClick={p.onNewCode}>
            <FilePlus2 size={16} /> Nouveau fichier de code
          </button>
          <button
            className="menu-item"
            disabled={!hasLocalShell}
            title={hasLocalShell ? undefined : "Il faut un shell local en cours sur cette machine"}
            onClick={p.onOpenCode}
          >
            <FolderOpen size={16} /> Ouvrir un fichier de la machine…
          </button>
          <button className="menu-item" onClick={p.onNewNotebook}>
            <NotebookPen size={16} /> Nouveau notebook
          </button>
          <button
            className="menu-item"
            disabled={!hasLocalShell}
            title={hasLocalShell ? undefined : "Il faut un shell local en cours sur cette machine"}
            onClick={p.onOpenNotebook}
          >
            <NotebookText size={16} /> Ouvrir un notebook de la machine…
          </button>
        </>
      )}
      {!data.remote ? (
        <button className="menu-item" onClick={p.onNewAccess}>
          <Cable size={16} /> Telnet / SSH, site web ou bureau à distance…
        </button>
      ) : (
        data.remote.target.kind === "ssh" && (
          <button className="menu-item" onClick={p.onNewAccess}>
            <Cable size={16} /> Rebondir vers un autre équipement…
          </button>
        )
      )}
      <button className="menu-item" onClick={p.onCustomize}>
        <Palette size={16} /> Icône et libellé…
      </button>
    </Menu>
  );
}

/**
 * "Add" dialog of a node: Telnet / SSH or web view. Both forms stay mounted side by side and the
 * tabs slide between them (what was typed is kept), the height following the visible one.
 */
/** A key typed in a remote desktop window (RDP / VNC) goes to the remote machine, not to the board. */
const inRemoteDesktop = (e: Event) => e.target instanceof Element && !!e.target.closest(".vnc-win");

type AccessKind = "remote" | "web" | "vnc";
const ACCESS_KINDS: AccessKind[] = ["remote", "web", "vnc"];

function AccessDialog({
  kind,
  onKind,
  onClose,
  children,
}: {
  kind: AccessKind;
  onKind: (k: AccessKind) => void;
  onClose: () => void;
  children: [React.ReactNode, React.ReactNode, React.ReactNode];
}) {
  const panels = [useRef<HTMLDivElement>(null), useRef<HTMLDivElement>(null), useRef<HTMLDivElement>(null)];
  const active = ACCESS_KINDS.indexOf(kind);
  const n = ACCESS_KINDS.length;
  const [height, setHeight] = useState<number | undefined>(undefined);
  useEffect(() => {
    const el = panels[active].current;
    if (!el) return;
    const ro = new ResizeObserver(() => setHeight(el.offsetHeight));
    ro.observe(el);
    // The hidden panels must not be reachable with Tab.
    panels.forEach((p, i) => p.current?.toggleAttribute("inert", i !== active));
    return () => ro.disconnect();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [active]);
  return (
    <Modal onClose={onClose} width={560}>
      <div className="access-tabs" role="tablist">
        <button type="button" role="tab" aria-selected={kind === "remote"} onClick={() => onKind("remote")}>
          <Cable size={15} /> SSH / Telnet
        </button>
        <button type="button" role="tab" aria-selected={kind === "web"} onClick={() => onKind("web")}>
          <Globe size={15} /> Site web
        </button>
        <button type="button" role="tab" aria-selected={kind === "vnc"} onClick={() => onKind("vnc")}>
          <MonitorUp size={15} /> Bureau à distance
        </button>
      </div>
      <div className="access-slider" style={{ height }}>
        <div className="access-track" style={{ width: `${n * 100}%`, transform: `translateX(${(active * -100) / n}%)` }}>
          {children.map((c, i) => (
            <div key={i} ref={panels[i]} className="access-panel" style={{ flexBasis: `${100 / n}%` }} role="tabpanel" aria-hidden={i !== active}>
              {c}
            </div>
          ))}
        </div>
      </div>
    </Modal>
  );
}

/** Target of a new web view: a service reachable from the chosen machine (itself or its LAN). */
function WebForm({
  defaultMachineId,
  onClose,
  onCreate,
  bare,
  defaultHost,
}: {
  defaultMachineId: string | null;
  bare?: boolean;
  /** The device of the icon, whose web interface is the likely target. */
  defaultHost?: string;
  onClose: () => void;
  onCreate: (m: Machine, target: { url: string; insecure: boolean; hostHeader?: string; legacyTls?: boolean }) => void;
}) {
  const choice = useMachineChoice(defaultMachineId);
  const [scheme, setScheme] = useState("http");
  const [host, setHost] = useState(defaultHost ?? "127.0.0.1");
  const [port, setPort] = useState("80");
  const [path, setPath] = useState("/");
  const [insecure, setInsecure] = useState(true);
  const [hostHeader, setHostHeader] = useState("");
  const [legacyTls, setLegacyTls] = useState(false);
  const machine = choice.machine;
  const cleanHost = stripBrackets(host.trim());
  const cleanHeader = hostHeader.trim();
  const headerOk = !cleanHeader || HOST_HEADER_RE.test(cleanHeader);
  const portNum = Number(port);
  const valid = !!machine && HOST_RE.test(cleanHost) && Number.isInteger(portNum) && portNum > 0 && portNum < 65536 && headerOk;
  const url = `${scheme}://${cleanHost.includes(":") ? `[${cleanHost}]` : cleanHost}:${port}${path.startsWith("/") ? path : `/${path}`}`;
  const https = scheme === "https";
  return (
    <FormFrame bare={bare} onClose={onClose}>
      <h2 className="display">Ouvrir un site de la machine</h2>
      <p>
        Le site est joint <b>depuis la machine</b> (son propre port, ou un autre appareil de son réseau). Tout le trafic est chiffré de bout en bout entre ton
        navigateur et l'agent : le serveur Excalibash ne voit rien.
      </p>
      <form
        style={{ display: "grid", gap: 12 }}
        onSubmit={(e) => {
          e.preventDefault();
          if (!valid) return;
          onCreate(machine!, {
            url,
            insecure: https && insecure,
            ...(cleanHeader ? { hostHeader: cleanHeader } : {}),
            ...(https && legacyTls ? { legacyTls: true } : {}),
          });
        }}
      >
        <MachineField label="Machine (une des tiennes)" choice={choice} />
        <div className="web-form">
          <label className="field">
            Protocole
            <select
              className="select"
              value={scheme}
              onChange={(e) => {
                setScheme(e.target.value);
                if (port === "80" && e.target.value === "https") setPort("443");
                if (port === "443" && e.target.value === "http") setPort("80");
              }}
            >
              <option value="http">http</option>
              <option value="https">https</option>
            </select>
          </label>
          <label className="field">
            Hôte (vu depuis la machine)
            <input className="input" value={host} onChange={(e) => setHost(e.target.value)} placeholder="127.0.0.1" />
          </label>
          <label className="field">
            Port
            <input className="input" value={port} inputMode="numeric" onChange={(e) => setPort(e.target.value.replace(/\D/g, ""))} />
          </label>
        </div>
        <label className="field">
          Chemin
          <input className="input" value={path} onChange={(e) => setPath(e.target.value)} />
        </label>
        {https && (
          <label style={{ display: "flex", gap: 8, alignItems: "center", fontSize: 13, fontWeight: 600 }}>
            <input type="checkbox" checked={insecure} onChange={(e) => setInsecure(e.target.checked)} /> Accepter un certificat auto-signé (Proxmox, routeurs…)
          </label>
        )}
        <details className="advanced">
          <summary>Configuration avancée</summary>
          <div className="advanced-body">
            <label className="field">
              En-tête Host
              <input className="input" value={hostHeader} onChange={(e) => setHostHeader(e.target.value)} placeholder={cleanHost || "intranet.local"} spellCheck={false} />
              <span className="field-help">
                {headerOk
                  ? `Pour un site servi par nom (hôte virtuel) : envoyé à la place de l'hôte${https ? ", et utilisé comme nom TLS (SNI)" : ""}. Vide : l'hôte ci-dessus.`
                  : "En-tête invalide : un nom, avec un port facultatif (intranet.local:8080)."}
              </span>
            </label>
            {https && (
              <label className="check">
                <input type="checkbox" checked={legacyTls} onChange={(e) => setLegacyTls(e.target.checked)} />
                <span>
                  TLS ancien (1.0/1.1)
                  <small>Interfaces web de vieux switchs ou onduleurs qui échouent avec « protocol version » ou « handshake failure ». Chiffrement faible.</small>
                </span>
              </label>
            )}
          </div>
        </details>
        <div className="codebox" style={{ paddingRight: 14 }}>
          {url}
          {cleanHeader && headerOk && <div style={{ color: "#94a3b8" }}>Host: {cleanHeader}</div>}
        </div>
        <div className="modal-actions">
          <button type="button" className="btn" onClick={onClose}>
            Annuler
          </button>
          <button className="btn btn-primary" disabled={!valid}>
            <Globe size={16} /> Ouvrir
          </button>
        </div>
      </form>
    </FormFrame>
  );
}

/** File picker over the machine of a node: browse its first running local shell's folders, click a file to open it. */
function CodeFilePicker(p: {
  session: BoardSession;
  node: ReturnType<typeof nodeDataOf>;
  title?: string;
  intro?: string;
  /** Which entries to list (folders must stay in). */
  keep?: (e: { name: string; dir: boolean }) => boolean;
  onClose: () => void;
  onPick: (path: string) => void;
}) {
  const shell = useMemo(() => pickLocalShell(p.session, p.node), [p.session, p.node]);
  return (
    <Modal onClose={p.onClose} width={460}>
      <h2 className="display">{p.title ?? "Ouvrir un fichier de la machine"}</h2>
      <p>{p.intro ?? "Le fichier est lu par le shell local de la machine, puis partagé chiffré de bout en bout avec le tableau."}</p>
      <div className="code-picker">
        {shell ? (
          <FilesPanel client={shell.client} busy={false} onDownload={p.onPick} onClose={p.onClose} keep={p.keep} />
        ) : (
          <p>Aucun shell local en cours sur cette machine.</p>
        )}
      </div>
    </Modal>
  );
}

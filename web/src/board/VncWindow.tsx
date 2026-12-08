import { useEffect, useRef, useState, useSyncExternalStore } from "react";
import { Keyboard, MonitorUp, X } from "lucide-react";
import type { BoardSession } from "./collab.ts";
import type { Machine } from "../vault.ts";
import { TermChannel } from "./vncChannel.ts";
import { toast } from "../components/ui.tsx";
import { HOST_RE, stripBrackets } from "../validators.ts";
import { MachineField, useMachineChoice } from "./RemoteForm.tsx";

export type VncTarget = { host: string; port: number };

type Phase = "connecting" | "password" | "connected" | "ended";

/**
 * A remote desktop (VNC) reached from one of the user's machines, in a floating window of THIS tab.
 * The agent relays the VNC server's bytes in a "vnc" terminal session, sealed end to end; noVNC
 * (loaded only here) speaks RFB in the browser. The session is ours alone and ends with the window.
 */
export function VncWindow({ session, machine, target, onClose }: { session: BoardSession; machine: Machine; target: VncTarget; onClose: () => void }) {
  const screen = useRef<HTMLDivElement>(null);
  const rfbRef = useRef<import("@novnc/novnc").default | null>(null);
  const channelRef = useRef<TermChannel | null>(null);
  const [term, setTerm] = useState<string | null>(null);
  const [phase, setPhase] = useState<Phase>("connecting");
  const [message, setMessage] = useState("");
  const [title, setTitle] = useState(`${target.host}:${target.port}`);
  const [password, setPassword] = useState("");
  const [needUser, setNeedUser] = useState(false);
  const [username, setUsername] = useState("");

  const end = (text: string) => {
    setPhase("ended");
    setMessage(text);
  };

  useEffect(() => {
    let cancelled = false;
    let id: string | null = null;
    const stop = () => {
      if (id) session.closeTerminal(id);
    };
    (async () => {
      try {
        const [info, mod] = await Promise.all([
          session.createTerminal(machine, 80, 24, { kind: "vnc", host: target.host, port: target.port }),
          import("@novnc/novnc"),
        ]);
        id = info.id;
        if (cancelled || !screen.current) return stop();
        setTerm(info.id);
        const channel = new TermChannel(
          { subscribe: (t, l) => session.subscribeTerminal(t, l), input: (t, d) => session.terminalInput(t, d) },
          info.id,
          stop,
        );
        channelRef.current = channel;
        const rfb = new mod.default(screen.current, channel, { shared: true });
        rfb.scaleViewport = true;
        rfb.background = "#0b1020";
        rfb.addEventListener("connect", () => setPhase("connected"));
        rfb.addEventListener("desktopname", (e: any) => e.detail?.name && setTitle(String(e.detail.name).slice(0, 80)));
        rfb.addEventListener("credentialsrequired", (e: any) => {
          setNeedUser(!!e.detail?.types?.includes("username"));
          setPhase("password");
        });
        rfb.addEventListener("securityfailure", (e: any) => end(`Authentification refusée${e.detail?.reason ? ` : ${e.detail.reason}` : ""}.`));
        rfb.addEventListener("disconnect", (e: any) =>
          setPhase((p) => {
            if (p !== "ended") setMessage(e.detail?.clean ? "Déconnecté." : "Connexion perdue avec le serveur VNC.");
            return "ended";
          }),
        );
        rfbRef.current = rfb;
      } catch (e) {
        if (!cancelled) end(e instanceof Error ? e.message : "Impossible d'ouvrir la session");
        toast.error(e);
      }
    })();
    window.addEventListener("pagehide", stop);
    return () => {
      cancelled = true;
      window.removeEventListener("pagehide", stop);
      rfbRef.current?.disconnect();
      rfbRef.current = null;
      channelRef.current?.close();
      channelRef.current = null;
      stop();
    };
    // One session per window: the target never changes.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // The agent's side ends: VNC server closed or unreachable, machine offline.
  const status = useSyncExternalStore(
    (cb) => session.on("terminals", cb),
    () => (term ? (session.terminals.get(term)?.status ?? "exited") : "starting"),
  );
  useEffect(() => {
    if (status !== "exited" && status !== "offline") return;
    const ch = channelRef.current;
    if (!ch) return;
    const text =
      status === "offline"
        ? `${machine.name} est hors ligne.`
        : phase === "connected"
          ? "Le serveur VNC a fermé la connexion."
          : `Impossible de joindre ${target.host}:${target.port} depuis ${machine.name} (serveur VNC lancé ? pare-feu ?).`;
    end(text);
    ch.remoteClosed(text);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [status]);

  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    rfbRef.current?.sendCredentials({ password, ...(needUser ? { username } : {}) });
    setPassword("");
    setPhase("connecting");
  };

  return (
    <div className="vnc-win term" role="dialog" aria-label={`Bureau à distance ${title}`}>
      <div className="term-head">
        <MonitorUp size={14} />
        <span className="name">
          {title} · via {machine.name}
        </span>
        <span className="status">{phase === "connected" ? "VNC" : phase === "ended" ? "terminé" : "connexion…"}</span>
        <button title="Envoyer Ctrl+Alt+Suppr" disabled={phase !== "connected"} onClick={() => rfbRef.current?.sendCtrlAltDel()}>
          <Keyboard size={14} />
        </button>
        <button title="Fermer (déconnecte le bureau à distance)" onClick={onClose}>
          <X size={14} />
        </button>
      </div>
      <div className="vnc-body">
        <div ref={screen} className="vnc-screen" />
        {phase !== "connected" && (
          <div className="vnc-veil">
            {phase === "connecting" && <p>Connexion à {target.host}:{target.port} depuis {machine.name}…</p>}
            {phase === "password" && (
              <form onSubmit={submit} className="vnc-auth">
                <p>Le serveur VNC demande {needUser ? "un identifiant et un mot de passe" : "son mot de passe"}. Il est chiffré jusqu'à l'agent.</p>
                {needUser && <input className="input" autoComplete="username" placeholder="Identifiant" value={username} onChange={(e) => setUsername(e.target.value)} />}
                <input className="input" type="password" autoComplete="current-password" placeholder="Mot de passe VNC" autoFocus value={password} onChange={(e) => setPassword(e.target.value)} />
                <button className="btn btn-primary" type="submit">
                  Se connecter
                </button>
              </form>
            )}
            {phase === "ended" && (
              <>
                <p>{message}</p>
                <button className="btn" onClick={onClose}>
                  Fermer
                </button>
              </>
            )}
          </div>
        )}
      </div>
    </div>
  );
}

export type DesktopProto = "rdp" | "vnc";
const DESKTOP_PORT: Record<DesktopProto, string> = { rdp: "3389", vnc: "5900" };

/** The "Bureau à distance" panel of the add dialog: an RDP or VNC server reachable from one of the user's machines. */
export function DesktopForm({
  defaultMachineId,
  defaultHost,
  onCreate,
}: {
  defaultMachineId: string | null;
  defaultHost?: string;
  onCreate: (m: Machine, proto: DesktopProto, target: VncTarget) => void;
}) {
  const choice = useMachineChoice(defaultMachineId);
  const [proto, setProto] = useState<DesktopProto>("rdp");
  const [host, setHost] = useState(defaultHost || "127.0.0.1");
  const [port, setPort] = useState(DESKTOP_PORT.rdp);
  const cleanHost = stripBrackets(host.trim());
  const portNum = Number(port);
  const machine = choice.machine;
  const valid = !!machine && HOST_RE.test(cleanHost) && Number.isInteger(portNum) && portNum > 0 && portNum < 65536;
  const pick = (p: DesktopProto) => {
    // The port follows the protocol unless it was changed by hand.
    if (port === DESKTOP_PORT[proto]) setPort(DESKTOP_PORT[p]);
    setProto(p);
  };
  return (
    <>
      <h2 className="display">Bureau à distance</h2>
      <p>
        Le serveur est joint <b>depuis la machine</b> (elle-même ou un poste de son réseau). L'image, le clavier et le mot de passe sont chiffrés de bout en
        bout entre ton navigateur et l'agent. La fenêtre n'est qu'à toi : elle s'ouvre dans cet onglet et se ferme avec lui.
      </p>
      <form
        style={{ display: "grid", gap: 12 }}
        onSubmit={(e) => {
          e.preventDefault();
          if (valid) onCreate(machine!, proto, { host: cleanHost, port: portNum });
        }}
      >
        <div role="radiogroup" aria-label="Protocole" style={{ display: "flex", gap: 8 }}>
          {(["rdp", "vnc"] as const).map((p) => (
            <button key={p} type="button" role="radio" aria-checked={proto === p} className={`btn btn-sm ${proto === p ? "btn-primary" : ""}`} onClick={() => pick(p)}>
              {p === "rdp" ? "RDP (Windows)" : "VNC"}
            </button>
          ))}
        </div>
        <MachineField label="Machine (une des tiennes)" choice={choice} />
        <div className="web-form" style={{ gridTemplateColumns: "1fr 110px" }}>
          <label className="field">
            Hôte (vu depuis la machine)
            <input className="input" value={host} onChange={(e) => setHost(e.target.value)} placeholder="127.0.0.1" />
          </label>
          <label className="field">
            Port
            <input className="input" value={port} inputMode="numeric" onChange={(e) => setPort(e.target.value.replace(/\D/g, ""))} />
          </label>
        </div>
        <p className="sub" style={{ margin: 0 }}>
          {proto === "rdp"
            ? "Windows Pro ou Server : Paramètres › Système › Bureau à distance (port 3389). Sous Linux : xrdp. Les identifiants sont demandés à la connexion."
            : "Sous Windows : TightVNC ou UltraVNC (port 5900). Sous Linux : x11vnc, TigerVNC ou le partage d'écran de GNOME. Écran 0 = port 5900, écran 1 = 5901…"}
        </p>
        <div className="modal-actions">
          <button className="btn btn-primary" type="submit" disabled={!valid}>
            Se connecter
          </button>
        </div>
      </form>
    </>
  );
}

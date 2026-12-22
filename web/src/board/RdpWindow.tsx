import { useEffect, useRef, useState, useSyncExternalStore } from "react";
import { Keyboard, MonitorUp, X } from "lucide-react";
import type { UserInteraction } from "@devolutions/iron-remote-desktop";
import type { BoardSession } from "./collab.ts";
import type { Machine } from "../vault.ts";
import { TermSocket, answerUsesNla, registerRdpSocket, rdpSocketUrl } from "./rdpSocket.ts";
import { toast } from "../components/ui.tsx";

export type RdpTarget = { host: string; port: number };

type Phase = "loading" | "credentials" | "unprotected" | "connecting" | "connected" | "ended";

type Credentials = { username: string; password: string; domain?: string };

const WASM_DATA_URL = "data:application/wasm;base64,";

/**
 * The package carries its WebAssembly as a data: URL that it fetch()es, which the page's CSP
 * (connect-src 'self') refuses: while it initializes, that one URL is decoded here instead.
 */
async function withInlineWasm<T>(run: () => Promise<T>): Promise<T> {
  const realFetch = globalThis.fetch;
  globalThis.fetch = (input: RequestInfo | URL, init?: RequestInit) => {
    if (typeof input === "string" && input.startsWith(WASM_DATA_URL)) {
      const bin = atob(input.slice(WASM_DATA_URL.length));
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      return Promise.resolve(new Response(bytes, { headers: { "Content-Type": "application/wasm" } }));
    }
    return realFetch(input, init);
  };
  try {
    return await run();
  } finally {
    globalThis.fetch = realFetch;
  }
}

// IronRDP (WebAssembly, several MB) is loaded the first time a window opens, then kept.
let backend: Promise<typeof import("@devolutions/iron-remote-desktop-rdp")> | null = null;
function loadBackend() {
  backend ??= (async () => {
    const [rdp] = await Promise.all([import("@devolutions/iron-remote-desktop-rdp"), import("@devolutions/iron-remote-desktop")]);
    await withInlineWasm(() => rdp.init("WARN"));
    return rdp;
  })().catch((e) => {
    backend = null;
    throw e;
  });
  return backend;
}

/** "DOMAINE\utilisateur" or "utilisateur@domaine" (kept whole: Windows takes UPNs as they are). */
export function splitAccount(user: string, domain: string): Credentials & { password: "" } {
  const u = user.trim();
  const d = domain.trim();
  const i = u.indexOf("\\");
  if (i > 0 && !d) return { username: u.slice(i + 1), domain: u.slice(0, i), password: "" };
  return { username: u, password: "", ...(d ? { domain: d } : {}) };
}

/** The error of a failed connection, in words (IronError of the RDP backend, or anything else). */
function explain(e: unknown, where: string): string {
  const err = e as { kind?: () => number; rdcleanpathDetails?: () => { errorCode?: number } | undefined; backtrace?: () => string };
  if (typeof err?.kind !== "function") return e instanceof Error ? e.message : String(e);
  switch (err.kind()) {
    case 1:
    case 2:
      return "Identifiant ou mot de passe refusé.";
    case 3:
      return "Accès refusé : ce compte a-t-il le droit de se connecter à distance (groupe « Utilisateurs du Bureau à distance ») ?";
    case 4:
    case 5: {
      const code = err.rdcleanpathDetails?.()?.errorCode;
      if (code === 103) return `Impossible de joindre ${where} (Bureau à distance activé ? pare-feu ?).`;
      if (code === 104) return `Nom inconnu : ${where}.`;
      if (code === 105) return `Échec de la négociation TLS avec ${where}.`;
      if (code === 2) return "Le serveur refuse les protocoles de sécurité proposés.";
      return `La passerelle de l'agent a refusé la connexion${code ? ` (code ${code})` : ""}.`;
    }
    case 6:
      return "Le serveur refuse les protocoles de sécurité proposés (RDP désactivé, ou sécurité réseau particulière ?).";
  }
  const first = err.backtrace?.().split("\n")[0]?.trim();
  return first ? `Erreur RDP : ${first}` : "Erreur RDP.";
}

/**
 * A Windows remote desktop (RDP) reached from one of the user's machines, in a floating window of
 * THIS tab. The agent is the RDCleanPath gateway: it opens the connection and does the TLS
 * handshake, and relays the rest in an "rdp" terminal session, sealed end to end. IronRDP (loaded
 * only here) speaks RDP in the browser, CredSSP (NLA) included: the password travels inside the
 * NLA exchange, not in clear past the agent. The session is ours alone and ends with the window.
 */
export function RdpWindow({ session, machine, target, onClose }: { session: BoardSession; machine: Machine; target: RdpTarget; onClose: () => void }) {
  const screen = useRef<HTMLDivElement>(null);
  const uiRef = useRef<UserInteraction | null>(null);
  const socketRef = useRef<TermSocket | null>(null);
  const askRef = useRef<{ resolve: (c: Credentials) => void; reject: (e: Error) => void } | null>(null);
  const phaseRef = useRef<Phase>("loading");
  /** The server doesn't use NLA: the user decides before the password leaves. */
  const consentRef = useRef<((yes: boolean) => void) | null>(null);
  /** Why the agent's side ended, once known: clearer than IronRDP's "WebSocket closed". */
  const closedRef = useRef<string | null>(null);
  const [term, setTerm] = useState<string | null>(null);
  const [phase, setPhaseState] = useState<Phase>("loading");
  const [message, setMessage] = useState("");
  const [user, setUser] = useState("");
  const [domain, setDomain] = useState("");
  const [password, setPassword] = useState("");
  const where = `${target.host}:${target.port}`;

  const setPhase = (p: Phase) => {
    phaseRef.current = p;
    setPhaseState(p);
  };
  const end = (text: string) => {
    if (phaseRef.current === "ended") return;
    setPhase("ended");
    setMessage(text);
  };

  useEffect(() => {
    let cancelled = false;
    let id: string | null = null;
    let unregister = () => {};
    let el: HTMLElement | null = null;
    const stop = () => {
      if (id) session.closeTerminal(id);
    };
    (async () => {
      try {
        const rdp = await loadBackend();
        if (cancelled || !screen.current) return;
        // The component reads its backend when it is attached: set before.
        el = document.createElement("iron-remote-desktop");
        Object.assign(el, { module: rdp.Backend, scale: "fit", flexcenter: "true", verbose: "false" });
        el.className = "rdp-screen";
        const ready = new Promise<UserInteraction>((resolve) =>
          el!.addEventListener("ready", (e) => resolve((e as CustomEvent).detail.irgUserInteraction), { once: true }),
        );
        screen.current.appendChild(el);
        const ui = await ready;
        if (cancelled) return;
        uiRef.current = ui;

        const info = await session.createTerminal(machine, 80, 24, { kind: "rdp", host: target.host, port: target.port });
        id = info.id;
        if (cancelled) return stop();
        setTerm(info.id);
        unregister = registerRdpSocket(info.id, (url) => {
          const s = new TermSocket(url, { subscribe: (t, l) => session.subscribeTerminal(t, l), input: (t, d) => session.terminalInput(t, d) }, info.id, stop, (first) => {
            if (answerUsesNla(first)) return true;
            setPhase("unprotected");
            return new Promise<boolean>((resolve) => (consentRef.current = resolve));
          });
          socketRef.current = s;
          return s;
        });

        const box = screen.current?.getBoundingClientRect();
        const size = {
          width: Math.max(800, Math.min(2560, Math.round((box?.width ?? 1280) * devicePixelRatio) & ~1)),
          height: Math.max(600, Math.min(1600, Math.round((box?.height ?? 800) * devicePixelRatio) & ~1)),
        };
        const config = ui
          .configBuilder()
          .withDestination(where)
          .withProxyAddress(rdpSocketUrl(info.id))
          .withAuthToken("excalibash") // the gateway is the agent, reached through the sealed session
          .withDesktopSize(size)
          .withExtension(rdp.clientName("Excalibash"))
          .withExtension(
            rdp.credentialsCallback(
              () =>
                new Promise<Credentials>((resolve, reject) => {
                  askRef.current = { resolve, reject };
                  setPhase("credentials");
                }),
            ),
          )
          .build();
        setPhase("connecting");
        const s = await ui.connect(config);
        if (cancelled) return;
        setPhase("connected");
        ui.setVisibility(true);
        ui.setScale(1); // fit the window
        const t = await s.run();
        if (!cancelled) end(`Session terminée${t?.reason?.() ? ` : ${t.reason()}` : ""}.`);
      } catch (e) {
        if (cancelled) return;
        const general = typeof (e as { kind?: () => number })?.kind === "function" && (e as { kind: () => number }).kind() === 0;
        end(general && closedRef.current ? closedRef.current : explain(e, where));
        if (typeof (e as { kind?: unknown })?.kind !== "function") toast.error(e);
      }
    })();
    window.addEventListener("pagehide", stop);
    return () => {
      cancelled = true;
      window.removeEventListener("pagehide", stop);
      askRef.current?.reject(new Error("fenêtre fermée"));
      askRef.current = null;
      consentRef.current?.(false);
      consentRef.current = null;
      try {
        uiRef.current?.shutdown();
      } catch {
        /* not connected */
      }
      uiRef.current = null;
      unregister();
      socketRef.current?.close();
      socketRef.current = null;
      el?.remove();
      stop();
    };
    // One session per window: the target never changes.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // The agent's side ends: server closed or unreachable, machine offline. IronRDP explains it
  // better when it can (the gateway's error answer, a refused logon): it gets a moment to do so,
  // first before the socket closes (the last bytes may still be on their way), then after.
  const status = useSyncExternalStore(
    (cb) => session.on("terminals", cb),
    () => (term ? (session.terminals.get(term)?.status ?? "exited") : "starting"),
  );
  useEffect(() => {
    if (status !== "exited" && status !== "offline") return;
    const text =
      status === "offline"
        ? `${machine.name} est hors ligne.`
        : phaseRef.current === "connected"
          ? "Le serveur a fermé la connexion."
          : socketRef.current?.answered
            ? "Le serveur a coupé la connexion pendant l'ouverture de session."
            : `Impossible de joindre ${where} depuis ${machine.name} (Bureau à distance activé ? pare-feu ?).`;
    let last: ReturnType<typeof setTimeout> | undefined;
    const first = setTimeout(() => {
      closedRef.current = text;
      socketRef.current?.remoteClosed(text);
      last = setTimeout(() => end(text), 1000);
    }, 1500);
    return () => {
      clearTimeout(first);
      clearTimeout(last);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [status]);

  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    const c = splitAccount(user, domain);
    askRef.current?.resolve({ ...c, password });
    askRef.current = null;
    setPassword("");
    setPhase("connecting");
  };

  return (
    <div className="vnc-win term" role="dialog" aria-label={`Bureau à distance ${where}`}>
      <div className="term-head">
        <MonitorUp size={14} />
        <span className="name">
          {where} · via {machine.name}
        </span>
        <span className="status">{phase === "connected" ? "RDP" : phase === "ended" ? "terminé" : "connexion…"}</span>
        <button title="Envoyer Ctrl+Alt+Suppr" disabled={phase !== "connected"} onClick={() => uiRef.current?.ctrlAltDel()}>
          <Keyboard size={14} />
        </button>
        <button title="Fermer (déconnecte le bureau à distance)" onClick={onClose}>
          <X size={14} />
        </button>
      </div>
      <div className="vnc-body">
        <div ref={screen} className="vnc-screen rdp-host" />
        {phase !== "connected" && (
          <div className="vnc-veil">
            {(phase === "loading" || phase === "connecting") && (
              <p>{phase === "loading" ? "Chargement du client RDP…" : `Connexion à ${where} depuis ${machine.name}…`}</p>
            )}
            {phase === "credentials" && (
              <form onSubmit={submit} className="vnc-auth">
                <p>
                  Compte Windows de {target.host}. Le mot de passe est chiffré de bout en bout jusqu'à l'agent, puis protégé par NLA (CredSSP) jusqu'au serveur. Si le serveur n'utilise pas NLA, on te
                  demande avant de l'envoyer.
                </p>
                <input
                  className="input"
                  autoComplete="username"
                  placeholder="Utilisateur (ou DOMAINE\utilisateur)"
                  autoFocus
                  value={user}
                  onChange={(e) => setUser(e.target.value)}
                />
                <input className="input" type="password" autoComplete="current-password" placeholder="Mot de passe" value={password} onChange={(e) => setPassword(e.target.value)} />
                <input className="input" placeholder="Domaine (facultatif)" value={domain} onChange={(e) => setDomain(e.target.value)} />
                <button className="btn btn-primary" type="submit" disabled={!user.trim()}>
                  Se connecter
                </button>
              </form>
            )}
            {phase === "unprotected" && (
              <div className="vnc-auth">
                <p>
                  <b>{where} n'utilise pas NLA.</b> Ton mot de passe va être envoyé tel quel à la machine qui répond, sans pouvoir vérifier que c'est la bonne : quelqu'un placé
                  sur le réseau entre {machine.name} et ce serveur pourrait le lire. C'est normal pour xrdp (Linux), pas pour un Windows récent.
                </p>
                <button
                  className="btn btn-danger"
                  onClick={() => {
                    setPhase("connecting");
                    consentRef.current?.(true);
                    consentRef.current = null;
                  }}
                >
                  Envoyer quand même
                </button>
                <button className="btn" onClick={onClose}>
                  Annuler
                </button>
              </div>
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

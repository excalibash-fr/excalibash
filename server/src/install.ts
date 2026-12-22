/** Runs nothing until the whole script has arrived (a cut "curl | sh" would run half of it). */
export const inMain = (body: string) => `#!/bin/sh
main() {
${body}}
main "$@"
`;

/**
 * Where the agent goes. Installed by root it runs as root: neither its folders nor any folder above
 * may belong to someone else, who could swap the program ("sudo" on macOS keeps the caller's HOME).
 */
export const installPaths = `root_only() {
  mkdir -p "$1"
  d="$(cd "$1" && pwd -P)"
  while :; do
    [ -n "$(find "$d" -prune -user 0 ! -perm -020 ! -perm -002)" ] || { echo "Installation refusée : $d peut être modifié par un autre compte que root." >&2; exit 1; }
    [ "$d" = / ] && break
    d="$(dirname "$d")"
  done
}
if [ "$(id -u)" = 0 ]; then
  HOME=~root; export HOME
  BIN_DIR=/opt/excalibash/bin
  CONFIG=/etc/excalibash/agent.json
  umask 022
  root_only "$BIN_DIR"
  root_only /etc/excalibash
else
  BIN_DIR="$HOME/.local/bin"
  CONFIG="$HOME/.config/excalibash/agent.json"
  mkdir -p "$BIN_DIR"
fi
BIN="$BIN_DIR/excalibash-agent"
`;

/** Downloads the agent into $TMP, next to $BIN, under a name nobody can guess and plant a link at. */
export const fetchAgent = (pin: string | null) => `echo "→ téléchargement de l'agent $OS/$ARCH"
TMP="$(mktemp "$(dirname "$BIN")/.excalibash-agent.XXXXXX")"
trap 'rm -f "$TMP"' EXIT
${
  pin
    ? `curl -k --pinnedpubkey "$PIN" -fsSL "$SERVER/downloads/excalibash-agent-$OS-$ARCH" -o "$TMP"`
    : `if command -v curl >/dev/null 2>&1; then curl -fsSL "$SERVER/downloads/excalibash-agent-$OS-$ARCH" -o "$TMP"
else wget -qO "$TMP" "$SERVER/downloads/excalibash-agent-$OS-$ARCH"; fi`
}
chmod 755 "$TMP"
`;

/**
 * Shell installer served at /install.sh:
 *   curl -fsSL https://host/install.sh | EXCALIBASH_TOKEN=eba_xxx EXCALIBASH_KEY=<clé machine> sh -s -- [--name NAME] [--service]
 * The secrets come through the environment: a process's arguments are readable by every user of
 * the machine (ps, /proc/<pid>/cmdline), its environment only by its own. --token / --key still
 * work (older commands), with that exposure.
 */
export function installScript(server: string, pin: string | null): string {
  return inMain(`set -eu
SERVER='${server.replace(/'/g, "")}'
${pinPreamble(pin)}TOKEN="\${EXCALIBASH_TOKEN:-}"
KEY="\${EXCALIBASH_KEY:-}"
NAME=""
SERVICE=0
while [ $# -gt 0 ]; do
  case "$1" in
    --token) TOKEN="$2"; shift 2 ;;
    --key) KEY="$2"; shift 2 ;;
    --name) NAME="$2"; shift 2 ;;
    --service) SERVICE=1; shift ;;
    *) echo "option inconnue : $1" >&2; exit 1 ;;
  esac
done
[ -n "$TOKEN" ] && [ -n "$KEY" ] || { echo "usage: EXCALIBASH_TOKEN=<token> EXCALIBASH_KEY=<clé> sh install.sh [--name NOM] [--service]" >&2; exit 1; }

case "$(uname -s)" in
  Linux) OS=linux ;;
  Darwin) OS=darwin ;;
  *) echo "OS non supporté : $(uname -s)" >&2; exit 1 ;;
esac
case "$(uname -m)" in
  x86_64|amd64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) echo "architecture non supportée : $(uname -m)" >&2; exit 1 ;;
esac

${installPaths}${fetchAgent(pin)}mv -f "$TMP" "$BIN"

set -- --server "$SERVER"${pin ? ' --pin "$PIN"' : ""}
[ -n "$NAME" ] && set -- "$@" --name "$NAME"

if [ "$SERVICE" = 1 ] && command -v systemctl >/dev/null 2>&1; then
  CONF="$(dirname "$CONFIG")"
  mkdir -p "$CONF" "$HOME/.config/systemd/user"
  umask 077
  rm -f "$CONF/agent.env"
  printf 'EXCALIBASH_TOKEN=%s\\nEXCALIBASH_KEY=%s\\n' "$TOKEN" "$KEY" > "$CONF/agent.env"
  chmod 600 "$CONF/agent.env"
  cat > "$HOME/.config/systemd/user/excalibash-agent.service" <<UNIT
[Unit]
Description=Excalibash agent
After=network-online.target

[Service]
EnvironmentFile=$CONF/agent.env
ExecStart=$BIN $*
Restart=always
RestartSec=3

[Install]
WantedBy=default.target
UNIT
  systemctl --user daemon-reload
  systemctl --user enable --now excalibash-agent.service
  echo "✓ service systemd utilisateur installé (journalctl --user -u excalibash-agent -f)"
  # Without "linger", user services only start once someone logs in.
  if loginctl enable-linger "$(id -un)" 2>/dev/null; then
    echo "  il démarre avec la machine, même sans connexion"
  else
    echo "  pour qu'il démarre sans connexion : sudo loginctl enable-linger $(id -un)"
  fi
else
  echo "✓ agent installé dans $BIN — connexion à $SERVER (Ctrl+C pour arrêter)"
  EXCALIBASH_TOKEN="$TOKEN" EXCALIBASH_KEY="$KEY" exec "$BIN" "$@"
fi
`);
}

/**
 * Self-signed instance: the script embeds the certificate's pin. curl checks it (-k only skips
 * the CA check, the pin is still enforced) and so does the agent; wget cannot pin.
 */
export function pinPreamble(pin: string | null): string {
  if (!pin) return "";
  return `PIN='${pin.replace(/[^A-Za-z0-9+/=]/g, "")}'
command -v curl >/dev/null 2>&1 || { echo "curl est nécessaire : ce serveur a un certificat auto-signé, que seul curl sait épingler" >&2; exit 1; }
`;
}

/**
 * Updates the agent in place: downloads the current binary, replaces it and restarts whatever runs
 * it. The machine identity is untouched: agent.json (pairing) and agent.env (token and key) stay
 * where they are, so the machine keeps its name, its keys and its shells' history in the boards.
 * An agent built with a signing key checks the new version itself (signature, never older); without
 * one, or if EXCALIBASH_UNSIGNED=1 says so, the server's file is taken as it is.
 * Nothing secret in it: the same for everyone.
 */
export function updateScript(server: string, pin: string | null): string {
  return inMain(`# Excalibash : met l'agent de cette machine à jour (garde son identité, ses clés et son service).
set -eu
SERVER='${server.replace(/'/g, "")}'
${pinPreamble(pin)}UNIT=excalibash-agent.service
BIN="$HOME/.local/bin/excalibash-agent"
CONFIG="$HOME/.config/excalibash/agent.json"
if [ -e /opt/excalibash/bin/excalibash-agent ] && { [ "$(id -u)" = 0 ] || [ ! -e "$BIN" ]; }; then
  BIN=/opt/excalibash/bin/excalibash-agent
  CONFIG=/etc/excalibash/agent.json
fi
[ -e "$BIN" ] || { echo "Aucun agent trouvé dans $BIN : lance cette commande avec le compte (ou sudo) qui a installé l'agent." >&2; exit 1; }
if [ -f "/etc/systemd/system/$UNIT" ] && [ "$(id -u)" != 0 ]; then
  echo "L'agent est un service système : relance cette commande avec « sudo sh »." >&2
  exit 1
fi
case "$(uname -s)" in Linux) OS=linux ;; Darwin) OS=darwin ;; *) echo "OS non supporté : $(uname -s)" >&2; exit 1 ;; esac
case "$(uname -m)" in x86_64|amd64) ARCH=amd64 ;; aarch64|arm64) ARCH=arm64 ;; *) echo "architecture non supportée : $(uname -m)" >&2; exit 1 ;; esac
SIGNED=4
if [ "\${EXCALIBASH_UNSIGNED:-}" != 1 ]; then
  SIGNED=0
  "$BIN" --self-update --server "$SERVER"${pin ? ' --pin "$PIN"' : ""} || SIGNED=$?
fi
case "$SIGNED" in
  0) ;;
  3) exit 0 ;; # already up to date
  2|4)
    # 4: no key built into this agent. 2: agent from before --self-update.
    echo "⚠ version non vérifiée : aucune signature contrôlée, le fichier du serveur est pris tel quel." >&2
    ${fetchAgent(pin)}
    "$TMP" --version >/dev/null 2>&1 || { echo "Le fichier téléchargé n'est pas un agent valide." >&2; exit 1; }
    echo "  version $("$TMP" --version) (avant : $("$BIN" --version 2>/dev/null || echo inconnue))"
    mv -f "$TMP" "$BIN" ;;
  *)
    echo "Mise à jour refusée par l'agent installé, qui n'a pas pu la vérifier. Rien n'a changé." >&2
    echo "Si tu sais que cette instance publie des agents non signés : même commande avec « EXCALIBASH_UNSIGNED=1 sh » à la fin." >&2
    exit 1 ;;
esac

if [ -f "/etc/systemd/system/$UNIT" ] && command -v systemctl >/dev/null 2>&1; then
  systemctl restart "$UNIT"
  echo "✓ agent mis à jour et service système relancé"
elif [ -f "$HOME/.config/systemd/user/$UNIT" ] && command -v systemctl >/dev/null 2>&1; then
  systemctl --user restart "$UNIT"
  echo "✓ agent mis à jour et service utilisateur relancé"
elif command -v crontab >/dev/null 2>&1 && crontab -l 2>/dev/null | grep -q 'excalibash-agent'; then
  command -v pkill >/dev/null 2>&1 && pkill -f "^$BIN( |\$)" 2>/dev/null || true
  sleep 1
  nohup "$BIN" --config "$CONFIG" >/dev/null 2>&1 &
  echo "✓ agent mis à jour et relancé"
else
  echo "✓ agent mis à jour dans $BIN. Il n'est lancé par aucun service connu : arrête-le et relance-le à la main pour utiliser la nouvelle version."
fi
`);
}

/**
 * Removes the agent from a machine, whichever way it was installed (system service as root, user
 * service, @reboot crontab entry, or started by hand): stops it, then deletes its binary and its
 * configuration (machine key, token, known SSH hosts). Nothing secret in it: the same for everyone.
 */
export function uninstallScript(): string {
  return inMain(`# Excalibash : retire l'agent de cette machine (service, binaire, configuration et clés).
set -u
UNIT=excalibash-agent.service

if [ -f "/etc/systemd/system/$UNIT" ]; then
  if [ "$(id -u)" = 0 ]; then
    systemctl disable --now "$UNIT" >/dev/null 2>&1 || true
    rm -f "/etc/systemd/system/$UNIT"
    systemctl daemon-reload >/dev/null 2>&1 || true
    echo "✓ service système retiré"
  else
    echo "⚠ un service système excalibash-agent existe : relance cette commande avec sudo pour le retirer aussi" >&2
  fi
fi
if [ -f "$HOME/.config/systemd/user/$UNIT" ]; then
  systemctl --user disable --now "$UNIT" >/dev/null 2>&1 || true
  rm -f "$HOME/.config/systemd/user/$UNIT"
  systemctl --user daemon-reload >/dev/null 2>&1 || true
  echo "✓ service utilisateur retiré"
fi
if command -v crontab >/dev/null 2>&1 && crontab -l 2>/dev/null | grep -q 'excalibash-agent'; then
  crontab -l 2>/dev/null | grep -v 'excalibash-agent' | crontab -
  echo "✓ démarrage automatique (crontab) retiré"
fi
for BIN in "$HOME/.local/bin/excalibash-agent" /opt/excalibash/bin/excalibash-agent; do
  # Only processes started as this program (the command line begins with its path).
  if command -v pkill >/dev/null 2>&1 && pkill -f "^$BIN( |\$)" 2>/dev/null; then
    echo "✓ agent arrêté"
  fi
  if [ -e "$BIN" ] && rm -f "$BIN" "$BIN.tmp"; then
    echo "✓ programme supprimé ($BIN)"
  fi
  D="$(dirname "$BIN")"
  rm -f "$D/.excalibash-agent.old" "$D/.excalibash-agent.new" 2>/dev/null
done
rmdir /opt/excalibash/bin /opt/excalibash 2>/dev/null
LEFT=0
for CONF in "\${XDG_CONFIG_HOME:-$HOME/.config}/excalibash" "$HOME/.config/excalibash" /etc/excalibash; do
  [ -d "$CONF" ] || continue
  if rm -rf -- "$CONF" 2>/dev/null; then
    echo "✓ configuration et clés supprimées ($CONF)"
  else
    LEFT=1
    echo "⚠ $CONF (clé de la machine) n'a pas pu être supprimé : relance cette commande avec sudo" >&2
  fi
done
[ "$LEFT" = 0 ] || exit 1
echo "Agent Excalibash retiré de cette machine."
`);
}

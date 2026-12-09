import { Modal } from "../components/ui.tsx";

const Keys = ({ k }: { k: string }) => (
  <span className="help-keys">
    {k.split(" / ").map((alt, i) => (
      <span key={i}>
        {i > 0 && " ou "}
        {alt.split("+").map((key, j) => (
          <span key={j}>
            {j > 0 && "+"}
            <kbd>{key}</kbd>
          </span>
        ))}
      </span>
    ))}
  </span>
);

const SHORTCUTS: [string, string][] = [
  ["Nouvelle machine + shell", "Alt+T"],
  ["Masquer les fenêtres de la machine sélectionnée (ou les rouvrir)", "Alt+R"],
  ["Diffuser la saisie à plusieurs shells", "Alt+B"],
  ["Copier la sélection du shell", "Ctrl+Maj+C / Ctrl+C"],
  ["Rechercher dans l'historique du shell", "Ctrl+Maj+F"],
  ["Fermer la recherche, quitter une fenêtre", "Échap"],
];

/** The board's help (the "?" button, the menu, the "?" key): Excalibash's own, not Excalidraw's. */
export function HelpDialog({
  onClose,
  onDrawingHelp,
}: {
  onClose: () => void;
  onDrawingHelp: () => void;
}) {
  return (
    <Modal onClose={onClose} width={620}>
      <div className="help-dialog">
        <h2 className="display">Aide</h2>
        <div className="help-body">
          <section>
            <h3>Les machines</h3>
            <ul>
              <li>
                <b>Terminal</b> (en haut, ou <Keys k="Alt+T" />) pose une
                machine sur le schéma et lui ouvre un shell.
              </li>
              <li>
                <b>Un clic</b> sur l'icône la sélectionne : une barre apparaît
                au-dessus, avec <b>Ouvrir</b> / <b>Masquer</b>, ses shells et de
                quoi en ajouter.
              </li>
              <li>
                <b>Un double-clic</b> sur l'icône ouvre son shell. Avec
                plusieurs shells ou fichiers, un menu te laisse choisir.
              </li>
              <li>
                Le point de l'icône : <span className="dot on" /> shell en
                cours, <span className="dot warn" /> en démarrage,{" "}
                <span className="dot" /> arrêté.
              </li>
            </ul>
          </section>

          <section>
            <h3>Les shells</h3>
            <ul>
              <li>
                <b>Masquer</b> une fenêtre ne l'arrête pas : le shell continue
                et revient tel quel. Pour l'arrêter, c'est{" "}
                <b>Fermer le shell</b>.
              </li>
              <li>
                <b>Double-clic sur la barre de titre</b> : masque la fenêtre. La
                barre sert aussi à la déplacer ; le cadenas la fixe en place.
              </li>
              <li>
                <b>Navigation</b> (en haut, à côté du titre) : verrouille toute
                la maquette pour toi, rien ne bouge ni ne s'efface par erreur.
                Les machines s'ouvrent toujours au double-clic et les shells
                restent utilisables. Un nouveau clic repasse en édition.
              </li>
              <li>
                <b>Copier-coller</b> : sélectionne le texte puis{" "}
                <Keys k="Ctrl+Maj+C" />. Sans sélection, <Keys k="Ctrl+C" />{" "}
                interrompt la commande comme d'habitude.
              </li>
              <li>
                <b>Diffuser</b> (<Keys k="Alt+B" />) : ce que tu tapes part dans
                tous les shells de la diffusion, pratique pour configurer
                plusieurs machines d'un coup.
              </li>
              <li>
                <b>Fichiers</b> : glisse un fichier sur un shell pour l'envoyer
                sur la machine, ou ouvre le panneau de fichiers pour en
                récupérer.
              </li>
              <li>
                <b>Historique</b> : recherche (<Keys k="Ctrl+Maj+F" />
                ), téléchargement en .txt, ou enregistrement de la session en
                .cast (asciinema).
              </li>
              <li>
                <b>Le panneau Fenêtres</b> (à droite) liste tout ce qui est
                ouvert ou masqué sur le tableau.
              </li>
            </ul>
          </section>

          <section>
            <h3>Sur une machine, tu peux aussi</h3>
            <ul>
              <li>
                <b>+</b> : un accès <b>Telnet / SSH</b> vers un équipement
                (routeur, switch…) ou un <b>site web</b> de la machine.
              </li>
              <li>
                Des <b>fichiers de code</b> et des <b>notebooks</b> Python,
                exécutés sur la machine.
              </li>
              <li>
                <b>Câble</b> (en haut) relie deux éléments ; la machine peut
                ensuite <b>générer sa config</b> d'après ses câbles.
              </li>
            <li>
              <b>Un schéma draw.io</b> (.drawio) s'importe par le menu ☰ « Importer un schéma draw.io… », ou depuis l'accueil comme un nouveau tableau.
            </li>
            <li>
              <b>Joindre un fichier</b> (trombone en haut, ou glisse-le sur la maquette) : un PDF, une image ou un texte s'ouvre au double-clic ; les autres fichiers se téléchargent. Chiffré comme le reste du tableau, 15 Mo max.
            </li>
            </ul>
          </section>

          <section>
            <h3>Raccourcis</h3>
            <table className="help-shortcuts">
              <tbody>
                {SHORTCUTS.map(([what, k]) => (
                  <tr key={what}>
                    <td>{what}</td>
                    <td>
                      <Keys k={k} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </section>
        </div>

        <div className="modal-actions">
          <button className="btn" onClick={onDrawingHelp}>
            Raccourcis de dessin
          </button>
          <button className="btn btn-primary" autoFocus onClick={onClose}>
            Compris
          </button>
        </div>
      </div>
    </Modal>
  );
}

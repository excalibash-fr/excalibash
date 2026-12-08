// Unit tests of the machine folders (pure, no framework):
//   node --experimental-strip-types web/src/machineFolders.test.ts
import { groupMachines, matches, moveTo, removeFolder, sanitize, type MachineFolders } from "./machineFolders.ts";

let failures = 0;
const ok = (cond: unknown, msg: string) => {
  console.log(`${cond ? "✔" : "✘"} ${msg}`);
  if (!cond) failures++;
};

const m = (id: string, name: string, extra: object = {}) => ({ id, name, ...extra });
const machines = [m("a", "pc10"), m("b", "pc2"), m("c", "routeur", { hostname: "r1.lab" }), m("d", "serveur", { ownerName: "Alice" }), m("e", "pc1")];
const data: MachineFolders = {
  folders: [
    { id: "f2", name: "Salle 2" },
    { id: "f1", name: "Salle 1" },
    { id: "f3", name: "Vide" },
  ],
  of: { a: "f1", b: "f1", c: "f2", gone: "f1" },
};

const g = groupMachines(machines, data);
ok(g.map((x) => x.folder?.name ?? "-").join(",") === "Salle 1,Salle 2,Vide,-", "dossiers par nom, puis les machines sans dossier");
ok(g[0].machines.map((x) => x.name).join(",") === "pc2,pc10", "machines d'un dossier en ordre naturel (pc2 avant pc10)");
ok(g[3].machines.map((x) => x.name).join(",") === "pc1,serveur", "machines sans dossier");
ok(g[2].machines.length === 0, "dossier vide gardé (pour y glisser des machines)");
ok(groupMachines(machines, data, "", false).every((x) => x.machines.length), "dossiers vides masqués si demandé");

const s = groupMachines(machines, data, "R1.LAB");
ok(s.length === 1 && s[0].folder?.id === "f2" && s[0].machines[0].id === "c", "recherche par nom d'hôte, sans casse ; dossiers vides masqués pendant la recherche");
ok(matches(machines[3], "alice") && !matches(machines[3], "bob"), "recherche par propriétaire");

const moved = moveTo(data, "e", "f3");
ok(moved.of.e === "f3" && data.of.e === undefined, "ranger une machine (sans modifier l'original)");
ok(!("a" in moveTo(data, "a", null).of), "sortir une machine de son dossier");
const removed = removeFolder(data, "f1");
ok(!removed.folders.some((f) => f.id === "f1") && !("a" in removed.of) && removed.of.c === "f2", "supprimer un dossier : ses machines reviennent sans dossier");

const clean = sanitize({ folders: [{ id: "x", name: "X" }, { id: 3 }, null], of: { a: "x", b: "nope", c: 5 } });
ok(clean.folders.length === 1 && clean.of.a === "x" && !("b" in clean.of) && !("c" in clean.of), "données abîmées : on garde ce qui est valide");
ok(sanitize(null).folders.length === 0, "pas de données : aucun dossier");

if (failures) {
  console.error(`${failures} échec(s)`);
  process.exit(1);
}

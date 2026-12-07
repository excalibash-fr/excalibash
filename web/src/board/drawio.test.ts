// Unit tests of the draw.io import (pure, no framework):
//   node --experimental-strip-types web/src/board/drawio.test.ts
import { deflateRawSync } from "node:zlib";
import { clipToShape, labelText, parseDrawio, parseStyle } from "./drawio.ts";

let failures = 0;
const ok = (cond: unknown, msg: string) => {
  console.log(`${cond ? "✔" : "✘"} ${msg}`);
  if (!cond) failures++;
};

const model = `<mxGraphModel dx="800" dy="600"><root>
  <mxCell id="0"/>
  <mxCell id="1" parent="0"/>
  <mxCell id="r1" value="Routeur &lt;b&gt;R1&lt;/b&gt;&lt;br&gt;10.0.0.1" style="rounded=1;whiteSpace=wrap;html=1;fillColor=#dae8fc;strokeColor=#6c8ebf;" vertex="1" parent="1">
    <mxGeometry x="40" y="60" width="120" height="60" as="geometry"/>
  </mxCell>
  <mxCell id="sw" value="SW1" style="ellipse;whiteSpace=wrap;html=1;" vertex="1" parent="1">
    <mxGeometry x="300" y="60" width="80" height="80" as="geometry"/>
  </mxCell>
  <mxCell id="e1" value="Gi0/1" style="edgeStyle=orthogonalEdgeStyle;dashed=1;endArrow=none;" edge="1" parent="1" source="r1" target="sw">
    <mxGeometry relative="1" as="geometry"><Array as="points"><mxPoint x="220" y="90"/></Array></mxGeometry>
  </mxCell>
  <mxCell id="t1" value="Salle TP" style="text;html=1;fontSize=20;" vertex="1" parent="1">
    <mxGeometry x="40" y="0" width="100" height="30" as="geometry"/>
  </mxCell>
  <mxCell id="lan" value="LAN" style="swimlane;" vertex="1" parent="1">
    <mxGeometry x="500" y="40" width="200" height="200" as="geometry"/>
  </mxCell>
  <mxCell id="pc" value="PC" style="rhombus;" vertex="1" parent="lan">
    <mxGeometry x="20" y="40" width="60" height="60" as="geometry"/>
  </mxCell>
  <UserObject label="Serveur" id="srv"><mxCell style="shape=mxgraph.cisco.servers.fileserver;" vertex="1" parent="1"><mxGeometry x="40" y="200" width="40" height="50" as="geometry"/></mxCell></UserObject>
  <mxCell id="g" style="group" vertex="1" connectable="0" parent="1"><mxGeometry x="0" y="400" width="200" height="100" as="geometry"/></mxCell>
  <mxCell id="ga" value="A" style="whiteSpace=wrap;" vertex="1" parent="g"><mxGeometry x="0" y="0" width="50" height="50" as="geometry"/></mxCell>
  <mxCell id="gb" value="B" style="whiteSpace=wrap;" vertex="1" parent="g"><mxGeometry x="100" y="0" width="50" height="50" as="geometry"/></mxCell>
  <mxCell id="loose" style="endArrow=classic;startArrow=oval;" edge="1" parent="1">
    <mxGeometry relative="1" as="geometry"><mxPoint x="10" y="10" as="sourcePoint"/><mxPoint x="60" y="40" as="targetPoint"/></mxGeometry>
  </mxCell>
</root></mxGraphModel>`;

const plain = `<mxfile host="app.diagrams.net"><diagram id="p1" name="Réseau">${model}</diagram></mxfile>`;
const compressed = `<mxfile><diagram id="a" name="Un">${Buffer.from(deflateRawSync(Buffer.from(encodeURIComponent(model)))).toString("base64")}</diagram><diagram id="b" name="Deux">${model}</diagram></mxfile>`;

ok(parseStyle("rounded=1;ellipse;fillColor=#fff").rounded === "1" && parseStyle("ellipse;").ellipse === "1", "styles draw.io : clé=valeur et nom de forme seul");
ok(labelText("Routeur <b>R1</b><br>10.0.0.1") === "Routeur R1\n10.0.0.1", "libellé HTML : balises retirées, <br> en retour à la ligne");
ok(labelText("a&amp;b&nbsp;c") === "a&b c", "libellé : entités décodées");
ok(labelText("if a<b>c", false) === "if a<b>c", "libellé sans HTML : gardé tel quel");
ok(labelText("&#99999999;x") === "&#99999999;x", "entité hors Unicode : laissée telle quelle, sans erreur");

const sq = { x: 0, y: 0, w: 100, h: 100 };
ok(JSON.stringify(clipToShape(sq, "rectangle", { x: 200, y: 50 }, 0)) === '{"x":100,"y":50}', "bord d'un rectangle");
ok(JSON.stringify(clipToShape(sq, "diamond", { x: 50, y: -100 }, 0)) === '{"x":50,"y":0}', "pointe d'un losange");
ok(JSON.stringify(clipToShape(sq, "rectangle", { x: 60, y: 60 })) === '{"x":50,"y":50}', "point dans la forme : le centre");

const [page] = await parseDrawio(plain);
const by = (id: string) => page.skeletons.find((s) => s.id === id);
ok(page.name === "Réseau", "nom de la page repris");
const r1 = by("r1");
ok(r1?.type === "rectangle" && r1.x === 40 && r1.y === 60 && r1.width === 120 && r1.height === 60, "rectangle à la même place et taille");
ok(r1?.roundness && r1.backgroundColor === "#dae8fc" && r1.strokeColor === "#6c8ebf", "arrondi et couleurs repris");
ok(r1?.label?.text === "Routeur R1\n10.0.0.1", "libellé du rectangle");
ok(by("sw")?.type === "ellipse", "ellipse");
ok(by("pc")?.type === "diamond" && by("pc").x === 520 && by("pc").y === 80, "losange dans un conteneur : position absolue");
ok(by("lan")?.label?.verticalAlign === "top", "conteneur (swimlane) : titre en haut");
const t1 = by("t1");
ok(t1?.type === "text" && t1.text === "Salle TP" && t1.fontSize === 25, "texte libre, taille de police convertie");
ok(by("srv")?.type === "rectangle" && by("srv").label?.text === "Serveur", "forme inconnue (icône) : rectangle avec son libellé (UserObject)");
const e1 = by("e1");
ok(e1?.type === "arrow" && e1.start?.id === "r1" && e1.end?.id === "sw", "connecteur lié à ses deux formes");
ok(e1?.endArrowhead === null && e1.strokeStyle === "dashed" && e1.label?.text === "Gi0/1", "connecteur : sans flèche, en tirets, avec son libellé");
// r1 is 40..160 x 60..120 (center 100,90): towards the waypoint (220,90), it leaves at x=160 (+4 gap).
ok(e1?.x === 164 && e1.y === 90, "connecteur : part du bord de la forme, pas de son centre");
ok(e1?.points.length === 3 && e1.points[1][0] === 220 - 164 && e1.points[1][1] === 0, "connecteur : point de passage gardé");
// sw is an ellipse centered at 340,100 (r=40): coming from the waypoint (220,90), the end is on its outline.
const end = { x: e1.x + e1.points[2][0], y: e1.y + e1.points[2][1] };
ok(Math.abs(Math.hypot(end.x - 340, end.y - 100) - 44) < 0.5, "connecteur : arrive sur le contour de l'ellipse");
ok(!by("g") && by("ga")?.groupIds[0] === "drawio-group-g" && by("gb")?.groupIds[0] === "drawio-group-g", "groupe draw.io : groupe Excalidraw");
ok(by("ga")?.y === 400 && by("gb")?.x === 100, "membres d'un groupe : position absolue");
const loose = by("loose");
ok(loose?.x === 10 && loose.points[1][0] === 50 && !loose.start && loose.startArrowhead === "dot" && loose.endArrowhead === "triangle", "connecteur libre : extrémités et pointes");

const pages = await parseDrawio(compressed);
ok(pages.length === 2 && pages[0].name === "Un" && pages[0].skeletons.length === page.skeletons.length && pages[1].skeletons.length === page.skeletons.length, "page compressée (base64 + deflate) et page en clair, dans le même fichier");
ok((await parseDrawio(model)).length === 1, "mxGraphModel seul (export .xml)");

let threw = false;
try {
  await parseDrawio('{"elements": []}');
} catch {
  threw = true;
}
ok(threw, "un fichier qui n'est pas du draw.io est refusé");

if (failures) {
  console.error(`${failures} échec(s)`);
  process.exit(1);
}

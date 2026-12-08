/**
 * draw.io (diagrams.net) import: a .drawio / .xml file becomes Excalidraw element skeletons, one
 * list per page, for convertToExcalidrawElements. Pure (no DOM): the XML is small and regular
 * enough for a tokenizer, and the compressed pages are inflated with DecompressionStream.
 *
 * Kept: boxes (rectangle, rounded, ellipse, rhombus, containers), free text, connectors bound to
 * their boxes (waypoints, arrowheads, dashes, labels), colors, font size, groups. Other shapes
 * (icons, stencils, images) become a rectangle with their label, at the same place and size.
 */

type Attrs = Record<string, string>;
type XmlNode = { tag: string; attrs: Attrs; children: XmlNode[] };

const ENTITIES: Record<string, string> = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: " " };
export function decodeEntities(s: string): string {
  return s.replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);/gi, (m, e: string) => {
    if (e[0] === "#") {
      const n = e[1] === "x" || e[1] === "X" ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
      return Number.isFinite(n) && n >= 0 && n <= 0x10ffff ? String.fromCodePoint(n) : m;
    }
    return ENTITIES[e.toLowerCase()] ?? m;
  });
}

/** A minimal XML parser: elements and attributes only (text, comments and CDATA are skipped). */
export function parseXml(xml: string): XmlNode {
  const root: XmlNode = { tag: "#root", attrs: {}, children: [] };
  const stack = [root];
  const re = /<!--[\s\S]*?-->|<!\[CDATA\[[\s\S]*?\]\]>|<[?!][^>]*>|<\/\s*([\w:.-]+)\s*>|<([\w:.-]+)((?:\s+[\w:.-]+\s*=\s*(?:"[^"]*"|'[^']*'))*)\s*(\/?)>/g;
  for (let m; (m = re.exec(xml)); ) {
    if (m[1]) {
      // Closing tag: pop up to the matching element (tolerates unclosed ones).
      const i = stack.map((n) => n.tag).lastIndexOf(m[1]);
      if (i > 0) stack.length = i;
    } else if (m[2]) {
      const attrs: Attrs = {};
      for (const a of m[3].matchAll(/([\w:.-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')/g)) attrs[a[1]] = decodeEntities(a[2] ?? a[3] ?? "");
      const node: XmlNode = { tag: m[2], attrs, children: [] };
      stack[stack.length - 1].children.push(node);
      if (!m[4]) stack.push(node);
    }
  }
  return root;
}

const find = (n: XmlNode, tag: string): XmlNode | undefined => {
  for (const c of n.children) {
    if (c.tag === tag) return c;
    const d = find(c, tag);
    if (d) return d;
  }
  return undefined;
};

/** A compressed page: base64, then raw deflate, then URI-encoded XML. */
async function inflatePage(data: string): Promise<string> {
  const bin = atob(data.replace(/\s+/g, ""));
  const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
  const stream = new Blob([bytes]).stream().pipeThrough(new DecompressionStream("deflate-raw"));
  const text = await new Response(stream).text();
  try {
    return decodeURIComponent(text);
  } catch {
    return text;
  }
}

export function parseStyle(style: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  for (const part of (style ?? "").split(";")) {
    if (!part) continue;
    const i = part.indexOf("=");
    if (i < 0) out[part] = "1";
    else out[part.slice(0, i)] = part.slice(i + 1);
  }
  return out;
}

/**
 * draw.io labels are often HTML (style "html=1"): keep the text and its line breaks. A plain label
 * is already text (its entities were decoded with the attribute): kept as is.
 */
export function labelText(value: string | undefined, html = true): string {
  if (!value) return "";
  if (!html || !/[<&]/.test(value)) return value.trim();
  const text = value
    .replace(/<br\s*\/?>/gi, "\n")
    .replace(/<\/(div|p|li|h\d|tr)>/gi, "\n")
    .replace(/<[^>]*>/g, "");
  return decodeEntities(text)
    .split("\n")
    .map((l) => l.replace(/[ \t ]+/g, " ").trim())
    .join("\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

const color = (c: string | undefined, fallback: string): string => {
  if (!c || c === "default" || c === "inherit") return fallback;
  if (c === "none") return "transparent";
  return /^#[0-9a-f]{3,8}$/i.test(c) || /^[a-z]+$/i.test(c) ? c : fallback;
};

type Cell = {
  id: string;
  parent?: string;
  value: string;
  style: Record<string, string>;
  vertex: boolean;
  edge: boolean;
  source?: string;
  target?: string;
  geo?: XmlNode;
};

type Box = { x: number; y: number; w: number; h: number };

export type DrawioPage = { name: string; skeletons: any[] };

/** Reads a draw.io file (one or more pages) into element skeletons. Throws on anything else. */
export async function parseDrawio(text: string): Promise<DrawioPage[]> {
  const doc = parseXml(text);
  const file = find(doc, "mxfile");
  const pages: { name: string; model: XmlNode }[] = [];
  if (file) {
    let n = 0;
    for (const d of file.children.filter((c) => c.tag === "diagram")) {
      n++;
      const name = d.attrs.name || `Page ${n}`;
      const inline = find(d, "mxGraphModel");
      if (inline) pages.push({ name, model: inline });
      else {
        // The compressed page is the element's text: the tokenizer skips text, so read it here.
        const raw = text.match(new RegExp(`<diagram\\b[^>]*\\bid="${escapeRe(d.attrs.id ?? "")}"[^>]*>([\\s\\S]*?)</diagram>`))?.[1] ?? nthDiagramText(text, n - 1);
        if (!raw?.trim()) continue;
        const model = find(parseXml(await inflatePage(raw.trim())), "mxGraphModel");
        if (model) pages.push({ name, model });
      }
    }
  } else {
    const model = find(doc, "mxGraphModel");
    if (model) pages.push({ name: "Page 1", model });
  }
  if (!pages.length) throw new Error("ce n'est pas un fichier draw.io");
  return pages.map((p) => ({ name: p.name, skeletons: pageSkeletons(p.model) }));
}

const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
function nthDiagramText(text: string, n: number): string | undefined {
  return [...text.matchAll(/<diagram\b[^>]*>([\s\S]*?)<\/diagram>/g)][n]?.[1];
}

function readCells(model: XmlNode): Cell[] {
  const root = model.children.find((c) => c.tag === "root") ?? model;
  const cells: Cell[] = [];
  for (const n of root.children) {
    // <UserObject> / <object> wrap a cell and carry its label (and its id).
    const wrapped = n.tag === "mxCell" ? n : n.children.find((c) => c.tag === "mxCell");
    if (!wrapped) continue;
    const a = wrapped.attrs;
    const id = n.tag === "mxCell" ? a.id : (n.attrs.id ?? a.id);
    if (!id) continue;
    cells.push({
      id,
      parent: a.parent,
      value: n.tag === "mxCell" ? (a.value ?? "") : (n.attrs.label ?? a.value ?? ""),
      style: parseStyle(a.style),
      vertex: a.vertex === "1",
      edge: a.edge === "1",
      source: a.source,
      target: a.target,
      geo: wrapped.children.find((c) => c.tag === "mxGeometry"),
    });
  }
  return cells;
}

const num = (v: string | undefined, d = 0) => {
  const n = parseFloat(v ?? "");
  return Number.isFinite(n) ? n : d;
};
const point = (n: XmlNode | undefined) => (n ? { x: num(n.attrs.x), y: num(n.attrs.y) } : undefined);

function pageSkeletons(model: XmlNode): any[] {
  const cells = readCells(model);
  const byId = new Map(cells.map((c) => [c.id, c]));
  // Layers are the root's children: their cells have no offset.
  const rootId = cells.find((c) => !c.parent)?.id;
  const isLayer = (c: Cell) => !c.vertex && !c.edge && (c.parent === rootId || !c.parent);
  // A draw.io group: style "group", or an empty unstyled cell holding others.
  const isGroup = (c: Cell) => c.vertex && (c.style.group === "1" || (!c.value && !Object.keys(c.style).length && cells.some((k) => k.parent === c.id)));

  // Absolute boxes: a vertex's geometry is relative to its parent vertex.
  const boxes = new Map<string, Box>();
  const boxOf = (id: string, depth = 0): Box | undefined => {
    if (boxes.has(id)) return boxes.get(id);
    const c = byId.get(id);
    if (!c || !c.vertex || !c.geo || depth > 50) return undefined;
    const g = c.geo.attrs;
    const parent = c.parent && byId.get(c.parent);
    const origin = parent && parent.vertex ? boxOf(parent.id, depth + 1) : undefined;
    const b = { x: num(g.x) + (origin?.x ?? 0), y: num(g.y) + (origin?.y ?? 0), w: num(g.width), h: num(g.height) };
    boxes.set(id, b);
    return b;
  };

  // Excalidraw groups for the cells inside a draw.io group (nested groups nest).
  const groupIdsOf = (c: Cell): string[] => {
    const out: string[] = [];
    for (let p = c.parent && byId.get(c.parent), i = 0; p && i < 50; p = p.parent ? byId.get(p.parent) : undefined, i++) if (isGroup(p)) out.push(`drawio-group-${p.id}`);
    return out;
  };

  const out: any[] = [];
  const edgeLabels = new Map<string, string>();
  for (const c of cells) {
    // A label attached to a connector is a child vertex of the edge.
    const parent = c.parent && byId.get(c.parent);
    if (c.vertex && parent && parent.edge) {
      const t = labelText(c.value, c.style.html === "1");
      if (t) edgeLabels.set(parent.id, edgeLabels.has(parent.id) ? `${edgeLabels.get(parent.id)}\n${t}` : t);
    }
  }

  for (const c of cells) {
    if (isLayer(c) || c.id === rootId) continue;
    const parent = c.parent && byId.get(c.parent);
    if (c.vertex && parent && parent.edge) continue;
    if (c.vertex) {
      if (isGroup(c)) continue;
      const b = boxOf(c.id);
      if (!b) continue;
      out.push(...vertexSkeletons(c, b, groupIdsOf(c)));
    } else if (c.edge) {
      // Waypoints and loose ends are relative to the edge's parent, when it is a container.
      const origin = parent && parent.vertex ? boxOf(parent.id) : undefined;
      const e = edgeSkeleton(
        c,
        boxOf,
        (id) => kindOf(byId.get(id)!),
        origin,
        edgeLabels.get(c.id),
        groupIdsOf(c),
        (id) => {
          const v = byId.get(id);
          return !!v && v.vertex && !isGroup(v) && !isTextOnly(v);
        },
      );
      if (e) out.push(e);
    }
  }
  return out;
}

const SHAPE_NAMES = ["ellipse", "rhombus", "text", "swimlane", "triangle", "hexagon", "cloud", "cylinder", "image", "label", "line"];
const isTextOnly = (c: Cell) => c.style.text === "1" || (c.style.edgeLabel === "1") || (color(c.style.strokeColor, "#1e1e1e") === "transparent" && color(c.style.fillColor, "transparent") === "transparent" && !c.style.shape && c.style.ellipse !== "1" && c.style.rhombus !== "1" && c.style.swimlane !== "1" && !!c.value && c.style.image !== "1");

const FONT = 2; // Helvetica, like draw.io
const fontSize = (s: Record<string, string>) => Math.round(num(s.fontSize, 12) * 1.25) || 16;

type Kind = "rectangle" | "ellipse" | "diamond";
const kindOf = (c: Cell): Kind => {
  const shape = c.style.shape ?? SHAPE_NAMES.find((n) => c.style[n] === "1");
  return shape === "ellipse" || shape === "doubleEllipse" ? "ellipse" : shape === "rhombus" ? "diamond" : "rectangle";
};

/** Where the line from a shape's center towards `to` leaves the shape (the center if `to` is inside). */
export function clipToShape(b: Box, kind: Kind, to: { x: number; y: number }, gap = 4): { x: number; y: number } {
  const c = { x: b.x + b.w / 2, y: b.y + b.h / 2 };
  const dx = to.x - c.x;
  const dy = to.y - c.y;
  const len = Math.hypot(dx, dy);
  const rx = b.w / 2 || 1;
  const ry = b.h / 2 || 1;
  if (!len) return c;
  const t =
    kind === "ellipse" ? 1 / Math.hypot(dx / rx, dy / ry) : kind === "diamond" ? 1 / (Math.abs(dx) / rx + Math.abs(dy) / ry) : Math.min(dx ? rx / Math.abs(dx) : Infinity, dy ? ry / Math.abs(dy) : Infinity);
  if (t >= 1) return c;
  const k = t + gap / len; // a small gap, as Excalidraw leaves between a bound arrow and its shape
  return { x: c.x + dx * Math.min(k, 1), y: c.y + dy * Math.min(k, 1) };
}

function vertexSkeletons(c: Cell, b: Box, groupIds: string[]): any[] {
  const s = c.style;
  const text = labelText(c.value, c.style.html === "1");
  const stroke = color(s.strokeColor, "#1e1e1e");
  const fontColor = color(s.fontColor, "#1e1e1e");
  const common = { id: c.id, groupIds, strokeColor: stroke, roughness: 0, strokeWidth: Math.max(1, num(s.strokeWidth, 1)), strokeStyle: s.dashed === "1" ? "dashed" : "solid", opacity: Math.round(num(s.opacity, 100)) };

  if (isTextOnly(c)) {
    if (!text) return [];
    const align = s.align === "left" || s.align === "right" ? s.align : "center";
    return [{ type: "text", id: c.id, groupIds, x: b.x, y: b.y + Math.max(0, (b.h - fontSize(s) * 1.25 * text.split("\n").length) / 2), text, fontSize: fontSize(s), fontFamily: FONT, strokeColor: fontColor, textAlign: align, ...(align === "center" ? { width: b.w } : {}) }];
  }

  const shape = s.shape ?? SHAPE_NAMES.find((n) => s[n] === "1");
  const type = kindOf(c);
  const fill = color(s.fillColor, "transparent");
  const container = shape === "swimlane" || s.container === "1";
  return [
    {
      ...common,
      type,
      x: b.x,
      y: b.y,
      width: Math.max(b.w, 1),
      height: Math.max(b.h, 1),
      backgroundColor: fill,
      fillStyle: "solid",
      ...(type === "rectangle" && (s.rounded === "1" || shape === "swimlane") ? { roundness: { type: 3 } } : {}),
      ...(text
        ? {
            label: {
              text,
              fontSize: fontSize(s),
              fontFamily: FONT,
              strokeColor: fontColor,
              verticalAlign: container || s.verticalAlign === "top" ? "top" : s.verticalAlign === "bottom" ? "bottom" : "middle",
              textAlign: s.align === "left" || s.align === "right" ? s.align : "center",
            },
          }
        : {}),
    },
  ];
}

function edgeSkeleton(c: Cell, boxOf: (id: string) => Box | undefined, kindOfId: (id: string) => Kind, origin: Box | undefined, extraLabel: string | undefined, groupIds: string[], bindable: (id: string) => boolean): any | null {
  const s = c.style;
  const g = c.geo;
  const src = c.source ? boxOf(c.source) : undefined;
  const dst = c.target ? boxOf(c.target) : undefined;
  const center = (b: Box) => ({ x: b.x + b.w / 2, y: b.y + b.h / 2 });
  const abs = (n: XmlNode | undefined) => {
    const p = point(n);
    return p && { x: p.x + (origin?.x ?? 0), y: p.y + (origin?.y ?? 0) };
  };
  const sc = (src && center(src)) ?? abs(g?.children.find((n) => n.tag === "mxPoint" && n.attrs.as === "sourcePoint"));
  const tc = (dst && center(dst)) ?? abs(g?.children.find((n) => n.tag === "mxPoint" && n.attrs.as === "targetPoint"));
  if (!sc || !tc) return null;
  const way = (g?.children.find((n) => n.tag === "Array" && n.attrs.as === "points")?.children ?? []).map(abs).filter(Boolean) as { x: number; y: number }[];
  // The ends sit on the shapes' outlines, not at their centers (over their labels).
  const sp = src ? clipToShape(src, kindOfId(c.source!), way[0] ?? tc) : sc;
  const tp = dst ? clipToShape(dst, kindOfId(c.target!), way.at(-1) ?? sc) : tc;
  const pts = [sp, ...way, tp].map((p) => [p.x - sp.x, p.y - sp.y]);
  const head = (v: string | undefined, def: string | null) => {
    if (v === undefined) return def;
    if (v === "none" || v === "") return null;
    if (v === "oval" || v === "circle" || v === "dot") return "dot";
    if (v === "diamond" || v === "diamondThin") return "bar";
    if (v === "block" || v === "classic" || v === "classicThin" || v === "blockThin") return "triangle";
    return "arrow";
  };
  const text = [labelText(c.value, c.style.html === "1"), extraLabel].filter(Boolean).join("\n");
  return {
    type: "arrow",
    id: c.id,
    groupIds,
    x: sp.x,
    y: sp.y,
    points: pts,
    strokeColor: color(s.strokeColor, "#1e1e1e"),
    strokeWidth: Math.max(1, num(s.strokeWidth, 1)),
    strokeStyle: s.dashed === "1" ? "dashed" : "solid",
    roughness: 0,
    startArrowhead: head(s.startArrow, null),
    endArrowhead: head(s.endArrow, "arrow"),
    ...(c.source && src && bindable(c.source) ? { start: { id: c.source } } : {}),
    ...(c.target && dst && bindable(c.target) ? { end: { id: c.target } } : {}),
    ...(text ? { label: { text, fontSize: fontSize(s), fontFamily: FONT, strokeColor: color(s.fontColor, "#1e1e1e") } } : {}),
  };
}

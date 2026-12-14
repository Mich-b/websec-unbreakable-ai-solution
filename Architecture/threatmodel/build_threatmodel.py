"""Generates the Archi threat model from model_data.py.

Outputs
  1. JSON batch files for the archi-mcp-server (exchange folder) - used to build the model live.
  2. A replayable jArchi script (numbered, in the Archi-scripts folder) that recreates the same model in Archi.

Usage: python build_threatmodel.py <exchange_dir> <ajs_output_file>
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from model_data import ELEMENTS, GROUPS, FLOWS, THREATS, CONTROLS, VIEWS, W, H  # noqa: E402
from requirements_data import HIGH_LEVEL, REQUIREMENTS, CENTRE  # noqa: E402

TW, TH = 185, 70          # threat/control box size
THREAT_FILL, CONTROL_FILL = "#ffd6d6", "#d9f2d9"
MAX_X = 2200
FLOW_KEYS = ["Flow", "Authentication", "Communication channel", "Destination port", "Protocol", "Encryption at data layer", "Data"]

eid = lambda k: f"ub-{k}"


def props(d):
    return [{"key": k, "value": v} for k, v in d.items()]


# ------------------------------------------------------------------ model content
elements, relationships = [], []
for k, (typ, name, _x, _y, doc, p) in ELEMENTS.items():
    elements.append({"id": eid(k), "type": typ, "name": name, "documentation": doc, "properties": props(p)})
for k, (name, stride, opdr, _els, intro) in THREATS.items():
    elements.append({"id": eid(k), "type": "BusinessEvent", "name": name,
                     "properties": props({"STRIDE": stride, "Geïdentificeerd in opdracht": str(intro), "Aangepakt in opdracht": opdr})})
for k, (name, opdr, _thr, _real, status) in CONTROLS.items():
    elements.append({"id": eid(k), "type": "Requirement", "name": name,
                     "properties": props({"Soort": "Maatregel", "Opdracht": opdr, "Status": status})})

for k, (src, dst, flow, proto, port, auth, chan, enc, data) in FLOWS.items():
    p = {"Flow": flow, "Authentication": auth, "Communication channel": chan, "Destination port": port,
         "Protocol": proto, "Encryption at data layer": enc, "Data": data}
    relationships.append({"id": f"ub-r-{k}", "type": "TriggeringRelationship", "source_id": eid(src), "target_id": eid(dst),
                          "properties": props({kk: p[kk] for kk in FLOW_KEYS}), "on_existing": "add"})
for tk, (_n, _s, _o, els, _i) in THREATS.items():
    for e in els:
        relationships.append({"id": f"ub-r-a-{e}-{tk}", "type": "AssociationRelationship", "source_id": eid(e),
                              "target_id": eid(tk), "directed": True})
for ck, (_n, _o, thr, real, _s) in CONTROLS.items():
    for t in thr:
        relationships.append({"id": f"ub-r-m-{ck}-{t}", "type": "AssociationRelationship", "source_id": eid(ck),
                              "target_id": eid(t), "directed": True, "name": "mitigeert"})
    for e in real:
        relationships.append({"id": f"ub-r-z-{e}-{ck}", "type": "RealizationRelationship", "source_id": eid(e),
                              "target_id": eid(ck)})

# ------------------------------------------------------------------ views
FLOW_LABEL = {
    "v1": "${property:Flow}. ${property:Protocol}",
    "v2": "${property:Flow}. ${property:Protocol}\n${property:Authentication}",
    "v3": "${property:Flow}. ${property:Protocol}\nInhoud: ${property:Encryption at data layer}",
    "v4": "${property:Flow}. ${property:Protocol}\n${property:Authentication}",
    "v5": "${property:Flow}. ${property:Protocol} | ${property:Authentication}",
}
DATASTORE_LABEL = "${name}\n\nInhoud: ${property:Data store}\nVersleuteld: ${property:Versleuteld}"
NARROW = {"user": 135, "codebook": 135, "spa": 160}
V3_BIG = {"spa": (150, 215), "codebook": (250, 95), "dbapp": (210, 215), "dbfga": (210, 150), "dbkc": (210, 135)}
# view 3 shows the contents of every data store, so those boxes are bigger and need their own place
V3_POS = {"user": (155, 75), "spa": (30, 165), "codebook": (30, 400), "dbfga": (1700, 70), "dbapp": (1700, 230), "dbkc": (1700, 460)}


def place_band(items, y0):
    """Places boxes in rows below the architecture, each as close as possible under its anchor x."""
    rows = []  # list of cursors (next free x) per row
    pos = {}
    for key, want in sorted(items, key=lambda t: (t[1], t[0])):
        want = min(max(20, want), MAX_X - TW)
        for i, cur in enumerate(rows):
            x = max(want, cur)
            if x + TW <= MAX_X and x - want <= 320:
                break
        else:
            rows.append(20)
            i, x = len(rows) - 1, want
        pos[key] = (x, y0 + i * (TH + 18))
        rows[i] = x + TW + 12
    return pos, y0 + max(1, len(rows)) * (TH + 18) - 18


views, figures, connections = [], {}, {}

# Columns of the threat/control bands: under the column of the element they belong to. Association lines are routed
# with bendpoints through the free lanes between the columns, so they never cross a box.
COLS = [30, 360, 650, 1000, 1350, 1700]
LANE = 5            # distance between parallel lines in a lane


def col_of(x):
    return max(c for c in COLS if c <= x + 5) if x + 5 >= COLS[0] else COLS[0]


def rel_bendpoints(points, src, dst):
    """Archi stores bendpoints relative to the centres of the source and target figure."""
    (sx, sy), (tx, ty) = src, dst
    return [{"startX": round(x - sx), "startY": round(y - sy), "endX": round(x - tx), "endY": round(y - ty)} for x, y in points]


for vk, (vname, arch, threats, note) in VIEWS.items():
    vid = f"ub-view-{vk}"
    views.append({"id": vid, "name": vname, "documentation": note})
    figs, cons = [], []
    for gk, gname, gx, gy, gw, gh, fill in GROUPS:
        inside = [k for k in arch if gx <= ELEMENTS[k][2] < gx + gw and gy <= ELEMENTS[k][3] < gy + gh]
        if not inside:
            continue  # do not draw an empty zone on a focused view
        figs.append({"kind": "group", "name": gname, "x": gx, "y": gy, "width": gw, "height": gh,
                     "figure_id": f"ub-fig-{vk}-{gk}", "fill_color": fill})
    figs.append({"kind": "note", "content": f"{vname}\n\n{note}\n\nLegende: rood = dreiging (STRIDE + laterale beweging), "
                 "groen = maatregel, zwarte pijl = flow (nummer = Flow-property).", "x": 1960, "y": 60, "width": 270, "height": 260,
                 "figure_id": f"ub-fig-{vk}-note"})
    box = {}   # key -> (x, y, w, h)
    for k in arch:
        typ, name, x, y, *_ = ELEMENTS[k]
        if vk == "v3" and k in V3_POS:
            x, y = V3_POS[k]
        w, h = (V3_BIG[k] if vk == "v3" and k in V3_BIG else (NARROW.get(k, W), H))
        f = {"element_id": eid(k), "x": x, "y": y, "width": w, "height": h, "figure_id": f"ub-fig-{vk}-{k}"}
        if vk == "v3" and k in V3_BIG:
            f["label_expression"] = DATASTORE_LABEL
            f["text_alignment"] = 1
        figs.append(f)
        box[k] = (x, y, w, h)
    centre = lambda k: (box[k][0] + box[k][2] / 2, box[k][1] + box[k][3] / 2)
    arch_bottom = max([y + h for (x, y, w, h) in box.values()] +
                      [g[3] + g[5] for g in GROUPS if any(g[2] <= ELEMENTS[k][2] < g[2] + g[4] and g[3] <= ELEMENTS[k][3] < g[3] + g[5] for k in arch)])

    routed = vk != "v5"   # the full overview keeps straight lines (too many to route)
    shown_thr = list(threats)
    anchor = {t: min((e for e in THREATS[t][3] if e in box), key=lambda e: box[e][0], default=None) for t in shown_thr}
    ctrls = [c for c, v in CONTROLS.items() if any(t in shown_thr for t in v[2])]

    if True:
        # the red lines: element -> threat; one bus line each between the architecture and the threats
        red = [(e, t) for t in shown_thr for e in THREATS[t][3] if e in box]
        green = [(c, t) for c in ctrls for t in CONTROLS[c][2] if t in shown_thr]
        bus1 = arch_bottom + 25
        t_top = bus1 + (LANE * len(red) if routed else 0) + 30
        tcol = {t: col_of(box[anchor[t]][0]) if anchor[t] else COLS[0] for t in shown_thr}
        tpos, per_col = {}, {}
        for t in sorted(shown_thr, key=lambda t: (tcol[t], t)):
            i = per_col.get(tcol[t], 0)
            per_col[tcol[t]] = i + 1
            tpos[t] = (tcol[t], t_top + i * (TH + 22))
        t_bottom = max(y for _, y in tpos.values()) + TH
        bus2 = t_bottom + 25
        c_top = bus2 + (LANE * len(green) if routed else 20) + 30
        ccol = {c: tcol[min((t for t in CONTROLS[c][2] if t in tpos), key=lambda t: tpos[t][1])] for c in ctrls}
        cpos, per_col = {}, {}
        for c in sorted(ctrls, key=lambda c: (ccol[c], c)):
            i = per_col.get(ccol[c], 0)
            per_col[ccol[c]] = i + 1
            cpos[c] = (ccol[c], c_top + i * (TH + 22))
    for t, (x, y) in tpos.items():
        figs.append({"element_id": eid(t), "x": x, "y": y, "width": TW, "height": TH,
                     "figure_id": f"ub-fig-{vk}-{t}", "fill_color": THREAT_FILL})
        box[t] = (x, y, TW, TH)
    for c, (x, y) in cpos.items():
        figs.append({"element_id": eid(c), "x": x, "y": y, "width": TW, "height": TH,
                     "figure_id": f"ub-fig-{vk}-{c}", "fill_color": CONTROL_FILL})
        box[c] = (x, y, TW, TH)

    # lanes: right of the widest box in each column (architecture) and right of the threat/control columns
    exit_lane = {}
    for k in arch:
        cx = col_of(box[k][0])
        exit_lane[cx] = max(exit_lane.get(cx, 0), max(bx + bw for bx, by, bw, bh in (box[j] for j in arch if col_of(box[j][0]) == cx)) + 10)
    used = {}  # lane key -> number of lines already in it

    def slot(key):
        used[key] = used.get(key, 0) + 1
        return (used[key] - 1) * LANE

    bus_i = {"red": 0, "green": 0}
    shown = set(arch) | set(tpos) | set(cpos)
    pairs = set()
    for r in relationships:
        s, t = r["source_id"][3:], r["target_id"][3:]
        if s in shown and t in shown:
            con = {"relationship_id": r["id"], "source_figure_id": f"ub-fig-{vk}-{s}", "target_figure_id": f"ub-fig-{vk}-{t}",
                   "connection_id": f"ub-con-{vk}-{r['id']}"}
            if r["type"] == "TriggeringRelationship":
                con["label_expression"] = FLOW_LABEL[vk]
                con["line_width"] = 2
                if r["id"] in ("ub-r-f13", "ub-r-f12"):
                    con["text_position"] = 0   # flows 13 and 12 cross another flow: keep their label near the source
                pair = frozenset((s, t))
                if pair in pairs:
                    con["text_position"] = 2   # parallel flow between the same elements: label at the target end
                    prev = next(c for c in cons if c.get("_pair") == pair)
                    prev["text_position"] = 0  # ... and the first one at the source end
                else:
                    pairs.add(pair)
                    con["_pair"] = pair
            elif r["type"] == "RealizationRelationship":
                if vk != "v5":
                    continue  # realization lines only in the full view (keeps assignment views readable)
                con["line_color"] = "#7aa37a"
            elif r["id"].startswith("ub-r-m-"):
                con["line_color"] = "#2e7d32"
                con["name_visible"] = False
                if routed:  # control -> its lane -> bus 2 -> green lane of the threat -> threat (from the right)
                    (cx, cy), (tx, ty) = centre(s), centre(t)
                    lx = box[s][0] + TW + 70 + slot(("gc", box[s][0]))
                    by = bus2 + LANE * bus_i["green"]; bus_i["green"] += 1
                    tl = box[t][0] + TW + 70 + slot(("gt", box[t][0]))
                    con["bendpoints"] = rel_bendpoints([(lx, cy), (lx, by), (tl, by), (tl, ty)], (cx, cy), (tx, ty))
            else:
                con["line_color"] = "#c62828"
                if routed and s in arch:  # element -> exit lane -> bus 1 -> red lane of the threat -> threat (from the right)
                    (cx, cy), (tx, ty) = centre(s), centre(t)
                    lx = exit_lane[col_of(box[s][0])] + slot(("e", col_of(box[s][0])))
                    by = bus1 + LANE * bus_i["red"]; bus_i["red"] += 1
                    tl = box[t][0] + TW + 8 + slot(("rt", box[t][0]))
                    con["bendpoints"] = rel_bendpoints([(lx, cy), (lx, by), (tl, by), (tl, ty)], (cx, cy), (tx, ty))
            cons.append(con)
    for c in cons:
        c.pop("_pair", None)
    figures[vid], connections[vid] = figs, cons


# ------------------------------------------------------------------ requirements (opdracht 1) + view v6
for k, (name, doc) in HIGH_LEVEL.items():
    elements.append({"id": eid(k), "type": "Requirement", "name": name, "documentation": doc,
                     "properties": props({"Soort": "Hoog-niveau vereiste"})})
for k, (hl, name, real, doc) in REQUIREMENTS.items():
    soort = {"hr_f": "Functionele vereiste", "hr_a": "ASVS 5.0", "hr_d": "DSOMM-activiteit"}[hl]
    elements.append({"id": eid(k), "type": "Requirement", "name": name, "documentation": doc,
                     "properties": props({"Soort": soort})})
    relationships.append({"id": f"ub-r-s-{k}", "type": "SpecializationRelationship", "source_id": eid(k), "target_id": eid(hl)})
    for e in real:
        relationships.append({"id": f"ub-r-q-{e}-{k}", "type": "RealizationRelationship", "source_id": eid(e), "target_id": eid(k)})

V6 = "ub-view-v6"
views.append({"id": V6, "name": "Opdracht 1 - Vereisten (functioneel, ASVS 5.0 L2, DSOMM)",
              "documentation": "Elke vereiste wordt gerealiseerd door een component van de architectuur."})
RW, RH, RSTEP = 200, 55, 68
HL_BOX = {"hr_f": (20, 40, 2), "hr_d": (20, 660, 2), "hr_a": (900, 40, 2)}   # x, y, columns
f6, c6 = [], []
for hk, (x, y, cols) in HL_BOX.items():
    kids = [k for k, v in REQUIREMENTS.items() if v[0] == hk]
    rows = -(-len(kids) // cols)
    f6.append({"element_id": eid(hk), "x": x, "y": y, "width": 30 + cols * (RW + 15) - 15, "height": 45 + rows * RSTEP,
               "figure_id": f"ub-fig-v6-{hk}", "fill_color": "#e8e0f5"})
    for i, k in enumerate(kids):
        f6.append({"element_id": eid(k), "x": 15 + (i % cols) * (RW + 15), "y": 35 + (i // cols) * RSTEP, "width": RW, "height": RH,
                   "figure_id": f"ub-fig-v6-{k}", "parent_figure_id": f"ub-fig-v6-{hk}", "fill_color": "#f3eefb"})
for i, k in enumerate(CENTRE):
    f6.append({"element_id": eid(k), "x": 600, "y": 40 + i * 82, "width": W, "height": H, "figure_id": f"ub-fig-v6-{k}"})
f6.append({"kind": "note", "x": 1400, "y": 40, "width": 300, "height": 170, "figure_id": "ub-fig-v6-note",
           "content": "Opdracht 1 - Vereisten\n\nPaars = vereiste (Requirement). Een detailvereiste in een kader is een "
                      "specialisatie van die hoog-niveau vereiste (relatie bestaat in het model). Pijl met open driehoek = "
                      "realisatie: de component vult de vereiste in."})
for r in relationships:
    if r["type"] == "RealizationRelationship" and r["id"].startswith("ub-r-q-"):
        s_, t_ = r["source_id"][3:], r["target_id"][3:]
        c6.append({"relationship_id": r["id"], "source_figure_id": f"ub-fig-v6-{s_}", "target_figure_id": f"ub-fig-v6-{t_}",
                   "connection_id": f"ub-con-v6-{r['id']}", "line_color": "#6a4c93"})
figures[V6], connections[V6] = f6, c6


def main():
    exch = Path(sys.argv[1])
    ajs = Path(sys.argv[2])
    exch.mkdir(parents=True, exist_ok=True)
    (exch / "ub-elements.json").write_text(json.dumps(elements, ensure_ascii=False, indent=1), encoding="utf-8")
    (exch / "ub-relationships.json").write_text(json.dumps(relationships, ensure_ascii=False, indent=1), encoding="utf-8")
    (exch / "ub-views.json").write_text(json.dumps(views, ensure_ascii=False, indent=1), encoding="utf-8")
    for vid in figures:
        (exch / f"{vid}-figures.json").write_text(json.dumps(figures[vid], ensure_ascii=False, indent=1), encoding="utf-8")
        (exch / f"{vid}-connections.json").write_text(json.dumps(connections[vid], ensure_ascii=False, indent=1), encoding="utf-8")
    ajs.write_text(render_ajs(), encoding="utf-8")
    print(f"{len(elements)} elements, {len(relationships)} relationships, {len(views)} views")
    for vid in figures:
        print(vid, len(figures[vid]), "figures", len(connections[vid]), "connections")


JARCHI_TYPES = {"Node": "node", "ApplicationComponent": "application-component", "CommunicationNetwork": "communication-network",
                "BusinessEvent": "business-event", "Requirement": "requirement",
                "TriggeringRelationship": "triggering-relationship", "AssociationRelationship": "association-relationship",
                "RealizationRelationship": "realization-relationship", "SpecializationRelationship": "specialization-relationship"}


def render_ajs():
    data = {"elements": elements, "relationships": relationships, "views": views, "figures": figures, "connections": connections,
            "types": JARCHI_TYPES}
    return """/*
 * 01_unbreakable_threat_model.ajs  -  Unbreakable (Cyber Security Advanced, opdracht 1-4)
 *
 * Recreates the Unbreakable threat model (elements, flows with their 7 standard properties, STRIDE threats,
 * controls, requirements and 6 views) in the CURRENTLY SELECTED model. Generated by
 * websec-unbreakable-ai-solution/Architecture/threatmodel/build_threatmodel.py - do not edit by hand.
 *
 * Idempotent: elements are matched on (type, name), relationships on (type, source, target, name/Flow);
 * views with the same name are deleted and recreated.
 * Run: select the model in the model tree, then run this script (jArchi 1.6+).
 */
console.clear();
console.log("Unbreakable threat model - start");
var D = __DATA__;
var byId = {};

function findElement(type, name) {
  var hit = null;
  $(type).each(function (e) { if (e.name === name) hit = e; });
  return hit;
}
function setProps(c, ps) { (ps || []).forEach(function (p) { c.prop(p.key, p.value); }); }

D.elements.forEach(function (e) {
  var t = D.types[e.type];
  var el = findElement(t, e.name) || model.createElement(t, e.name);
  if (e.documentation) el.documentation = e.documentation;
  setProps(el, e.properties);
  byId[e.id] = el;
});

function findRel(t, s, d, r) {
  var hit = null;
  $(s).outRels(t).each(function (x) {
    if (x.target.id !== d.id) return;
    if (t === "triggering-relationship") {
      var flow = (r.properties || []).filter(function (p) { return p.key === "Flow"; })[0];
      if (flow && x.prop("Flow") !== flow.value) return;
    }
    hit = x;
  });
  return hit;
}
D.relationships.forEach(function (r) {
  var t = D.types[r.type], s = byId[r.source_id], d = byId[r.target_id];
  var rel = findRel(t, s, d, r) || model.createRelationship(t, r.name || "", s, d);
  if (r.directed) rel.associationDirected = true;
  setProps(rel, r.properties);
  byId[r.id] = rel;
});

D.views.forEach(function (v) {
  $("archimate-diagram-model").each(function (old) { if (old.name === v.name) old.delete(); });
  var view = model.createArchimateView(v.name);
  view.documentation = v.documentation || "";
  var figs = {};
  D.figures[v.id].forEach(function (f) {
    var o;
    if (f.kind === "group") { o = view.createObject("diagram-model-group", f.x, f.y, f.width, f.height); o.name = f.name; }
    else if (f.kind === "note") { o = view.createObject("diagram-model-note", f.x, f.y, f.width, f.height); o.text = f.content; }
    else { o = (f.parent_figure_id ? figs[f.parent_figure_id] : view).add(byId[f.element_id], f.x, f.y, f.width, f.height); }
    if (f.fill_color) o.fillColor = f.fill_color;
    if (f.label_expression) o.labelExpression = f.label_expression;
    if (f.text_alignment) o.textAlignment = f.text_alignment;
    figs[f.figure_id] = o;
  });
  D.connections[v.id].forEach(function (c) {
    var con = view.add(byId[c.relationship_id], figs[c.source_figure_id], figs[c.target_figure_id]);
    if (c.label_expression) con.labelExpression = c.label_expression;
    if (c.line_color) con.lineColor = c.line_color;
    if (c.line_width) con.lineWidth = c.line_width;
    if (c.name_visible === false) con.nameVisible = false;
    if (c.text_position !== undefined) con.textPosition = c.text_position;
    (c.bendpoints || []).forEach(function (b, i) { con.addRelativeBendpoint(b, i); });
  });
  console.log("View created: " + v.name);
});
console.log("Done: " + D.elements.length + " elements, " + D.relationships.length + " relationships, " + D.views.length + " views.");
""".replace("__DATA__", json.dumps(data, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()

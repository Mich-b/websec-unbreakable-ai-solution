"""Writes docs/bijlage-threatmodel.md from model_data.py (same source as the Archi model)."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
from model_data import ELEMENTS, FLOWS, THREATS, CONTROLS  # noqa: E402

name = lambda k: ELEMENTS[k][1]
disp = lambda t: THREATS[t][0].split(' ')[0]
out = ["# Bijlage: threat model (gegenereerd uit het Archi-model)", "",
       "Bron: `Architecture/threatmodel/model_data.py`, ook gebruikt om het Archi-model te bouwen. "
       "De figuren staan in `docs/img/`.", "", "## Flows (met de 7 standaard-properties)", "",
       "| Flow | Van → naar | Protocol | Poort | Authenticatie | Kanaal | Versleuteling op datalaag | Data |", "|---|---|---|---|---|---|---|---|"]
for k, (s, d, flow, proto, port, auth, chan, enc, data) in sorted(FLOWS.items(), key=lambda kv: int(kv[1][2])):
    out.append(f"| {flow} | {name(s)} → {name(d)} | {proto} | {port} | {auth} | {chan} | {enc} | {data} |")
out += ["", "## Dreigingen (STRIDE) en maatregelen", "",
        "| Dreiging | STRIDE | Element | Maatregel(en) | Aangepakt in opdracht | Status |", "|---|---|---|---|---|---|"]
for t, (tn, stride, opdr, els, _intro) in sorted(THREATS.items(), key=lambda kv: int(disp(kv[0])[1:])):
    ms = [c for c, v in CONTROLS.items() if t in v[2]]
    out.append(f"| {tn} | {stride} | {', '.join(name(e) for e in els)} | "
               + "<br>".join(CONTROLS[c][0] for c in ms) + f" | {opdr} | " + "<br>".join(CONTROLS[c][4] for c in ms) + " |")
Path(sys.argv[1]).write_text("\n".join(out) + "\n", encoding="utf-8", newline="\n")
print(len(FLOWS), "flows,", len(THREATS), "threats")

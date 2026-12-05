"""Draw docs/img/protocol-map.svg from the protocol entries in the library, and write the
protocol table used in docs/protocols.md (docs/protocol-table.md).

Run after adding or changing protocol YAML files:
    python scripts/gen_protocol_map.py
Then render the PNG (any SVG renderer; on Windows, Edge headless works):
    msedge --headless --screenshot=docs/img/protocol-map.png --window-size=W,H docs/img/protocol-map.svg
The script prints the size to use.
"""

from __future__ import annotations

import sys
from html import escape
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from wirepilot.library import Library  # noqa: E402

COLUMNS = [
    ("serial", "Serial and USB-serial converters", {"rs232", "rs485", "rs422", "ttl", "usb", "rs-232", "rs-485", "hart", "lin", "mbus", "sdi12", "gpib", "dmx512"}),
    ("can", "CAN / CAN FD", {"can"}),
    ("ethernet", "Ethernet: TCP / UDP", {"ethernet", "tcp", "udp"}),
    ("raw", "Raw Ethernet (layer 2)", {"ethernet-raw"}),
    ("pi", "Pi buses: I2C / SPI / 1-Wire / I2S", {"i2c", "spi", "one-wire", "i2s"}),
    ("special", "Needs dedicated interface hardware", {"mbp", "as-i", "io-link", "dh-plus", "knx-tp", "lon", "flexray", "sent", "psi5"}),
]

STATUS = {
    "implemented": ("#2f855a", "#e6f4ea", "Implemented"),
    "partial": ("#b7791f", "#fdf3dc", "Partial"),
    "planned": ("#2b6cb0", "#e8f1fd", "Planned"),
    "info": ("#718096", "#f1f3f5", "Information / gateway only"),
}


def classify(status: str) -> str:
    s = (status or "").lower().strip()
    if s.startswith("information"):
        return "info"
    if s.startswith("planned"):
        return "planned"
    if s.startswith("implemented") and not any(w in s for w in ("partial", "read only", "read-only")):
        return "implemented"
    return "partial"


def main() -> None:
    lib = Library.load()
    cols: dict[str, list[tuple[str, str, str]]] = {c[0]: [] for c in COLUMNS}
    rows = []
    for pid, p in sorted(lib.protocols.items(), key=lambda kv: (kv[1].get("name") or kv[0]).lower()):
        phys = {str(x).lower() for x in p.get("physical", [])}
        st = classify(str(p.get("status", "")))
        placed = []
        for key, _title, keys in COLUMNS:
            if phys & keys:
                if key == "ethernet" and "ethernet-raw" in phys and not (phys - {"ethernet-raw"}):
                    continue
                cols[key].append((pid, p.get("name") or pid, st))
                placed.append(key)
        if not placed:
            cols["special"].append((pid, p.get("name") or pid, st))
        rows.append((p.get("name") or pid, ", ".join(sorted(phys)), STATUS[st][2], str(p.get("status", "")).replace("\n", " "), ", ".join(p.get("tools", []) or [])))

    colw, pad, pillh, gap, top = 300, 24, 30, 8, 120
    width = pad + len(COLUMNS) * (colw + pad)
    tallest = max(len(v) for v in cols.values())
    height = top + tallest * (pillh + gap) + 90
    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" font-family="Segoe UI, Helvetica, Arial, sans-serif">',
        f'<rect width="{width}" height="{height}" fill="#ffffff"/>',
        f'<text x="{pad}" y="40" font-size="22" font-weight="700" fill="#1a202c">Protocol support by physical layer</text>',
    ]
    lx = pad
    for key in ("implemented", "partial", "planned", "info"):
        stroke, fill, label = STATUS[key]
        out.append(f'<rect x="{lx}" y="58" width="18" height="18" rx="4" fill="{fill}" stroke="{stroke}" stroke-width="1.5"/>')
        out.append(f'<text x="{lx + 26}" y="72" font-size="14" fill="#2d3748">{label}</text>')
        lx += 40 + len(label) * 8
    for i, (key, title, _keys) in enumerate(COLUMNS):
        x = pad + i * (colw + pad)
        out.append(f'<rect x="{x}" y="{top - 36}" width="{colw}" height="{height - top - 30}" rx="10" fill="#f8fafc" stroke="#cbd5e0" stroke-width="1"/>')
        out.append(f'<text x="{x + 12}" y="{top - 12}" font-size="14" font-weight="700" fill="#2d3748">{escape(title)}</text>')
        for j, (_pid, name, st) in enumerate(cols[key]):
            y = top + j * (pillh + gap)
            stroke, fill, _ = STATUS[st]
            label = name if len(name) <= 40 else name[:38] + "…"
            out.append(f'<rect x="{x + 10}" y="{y}" width="{colw - 20}" height="{pillh}" rx="6" fill="{fill}" stroke="{stroke}" stroke-width="1.4"/>')
            out.append(f'<text x="{x + 20}" y="{y + 20}" font-size="13" fill="#1a202c">{escape(label)}</text>')
    out.append("</svg>")
    (ROOT / "docs" / "img" / "protocol-map.svg").write_text("\n".join(out), encoding="utf-8", newline="\n")

    md = ["| Protocol | Physical layer | State | Detail | Tools |", "|---|---|---|---|---|"]
    for name, phys, state, detail, tools in rows:
        md.append(f"| {name} | {phys} | {state} | {detail.replace('|', '/')} | {tools} |")
    (ROOT / "docs" / "protocol-table.md").write_text("\n".join(md) + "\n", encoding="utf-8", newline="\n")
    counts = {k: sum(1 for r in rows if r[2] == STATUS[k][2]) for k in STATUS}
    print(f"size {width}x{height}; protocols {len(rows)}; {counts}")


if __name__ == "__main__":
    main()

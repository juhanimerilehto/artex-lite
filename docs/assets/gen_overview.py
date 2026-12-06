# Generates docs/assets/overview-{light,dark}.svg for the README.
# Regenerate with: python3 docs/assets/gen_overview.py
THEMES = {
    "light": dict(bg="#f6f8fa", card="#ffffff", ink="#1f2328", muted="#59636e", line="#8c959f",
                  border="#d1d9e0", accent="#0969da", accent_fill="#ddf4ff", red="#cf222e", red_fill="#ffebe9"),
    "dark":  dict(bg="#151b23", card="#0d1117", ink="#e6edf3", muted="#9198a1", line="#6e7681",
                  border="#3d444d", accent="#4493f8", accent_fill="#0d2847", red="#f85149", red_fill="#3c1618"),
}
FONT = "system-ui, -apple-system, 'Segoe UI', Helvetica, Arial, sans-serif"

def svg(t):
    o = []
    a = o.append
    W, H = 1000, 576
    a(f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}" role="img" '
      f'aria-label="ARTEX Lite: every connection passes the scope gate, every finding is proven by recorded traffic">')
    a(f'<defs><marker id="arr" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">'
      f'<path d="M0 0L10 5L0 10z" fill="{t["line"]}"/></marker>'
      f'<marker id="arrR" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">'
      f'<path d="M0 0L10 5L0 10z" fill="{t["red"]}"/></marker></defs>')
    a(f'<rect x="0" y="0" width="{W}" height="{H}" rx="16" fill="{t["bg"]}"/>')
    a(f'<g font-family="{FONT}">')
    # title
    a(f'<text x="36" y="52" font-size="30" font-weight="700" fill="{t["ink"]}">ARTEX Lite</text>')
    a(f'<text x="216" y="52" font-size="17" fill="{t["muted"]}">Agentic security testing in one binary.</text>')
    a(f'<text x="36" y="80" font-size="16" fill="{t["muted"]}">Every connection passes the scope gate. Every finding quotes the traffic that proves it.</text>')

    def box(x, y, w, h, name, lines, kind="plain"):
        fill, stroke, sw = t["card"], t["border"], 1.5
        if kind == "accent":
            fill, stroke, sw = t["accent_fill"], t["accent"], 2.5
        if kind == "red":
            fill, stroke, sw = t["red_fill"], t["red"], 1.5
        a(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="10" fill="{fill}" stroke="{stroke}" stroke-width="{sw}"/>')
        cx = x + w / 2
        a(f'<text x="{cx}" y="{y + 27}" text-anchor="middle" font-size="17" font-weight="650" fill="{t["ink"]}">{name}</text>')
        for i, l in enumerate(lines):
            a(f'<text x="{cx}" y="{y + 49 + 18 * i}" text-anchor="middle" font-size="14" fill="{t["muted"] if kind == "plain" else t["ink"]}">{l}</text>')

    def line(d, red=False, dash=False):
        c = t["red"] if red else t["line"]
        a(f'<path d="{d}" fill="none" stroke="{c}" stroke-width="1.8"{" stroke-dasharray=\"6 5\"" if dash else ""} marker-end="url(#{"arrR" if red else "arr"})"/>')

    def label(x, y, s, anchor="middle", red=False):
        a(f'<text x="{x}" y="{y}" text-anchor="{anchor}" font-size="13.5" fill="{t["red"] if red else t["muted"]}">{s}</text>')

    # operator
    box(352, 104, 296, 58, "Operator", ["approves the plan and risky actions"])
    # main row
    bw, bh, gap, y0 = 132, 86, 30, 198
    xs = [36 + i * (bw + gap) for i in range(6)]
    names = [("Planner", ["plans narrow", "tasks"]), ("Worker", ["one task,", "token-capped"]),
             ("Guard", ["approvals,", "audit chain"]), ("Tools", ["HTTP, browser,", "CLI tools"]),
             ("Scope gate", ["deny by default,", "pinned DNS"]), ("Target", ["authorized", "systems only"])]
    for i, (n, ls) in enumerate(names):
        box(xs[i], y0, bw, bh, n, ls, "accent" if n == "Scope gate" else "plain")
    cy = y0 + bh / 2
    for i in range(5):
        line(f"M{xs[i] + bw + 2} {cy}H{xs[i + 1] - 2}")
    label((xs[0] + bw + xs[1]) / 2, y0 - 10, "intents")
    label((xs[1] + bw + xs[2]) / 2, y0 - 10, "tool calls")
    label((xs[4] + bw + xs[5]) / 2, y0 - 10, "allowed")
    line(f"M500 162V{y0 - 2}")
    # store row
    sy = 334
    box(xs[1], sy, xs[3] + bw - xs[1], 78, "One SQLite workspace file",
        ["exchanges and bodies, exploration graph, findings,", "hash-chained audit, token use per call"])
    for i, s in ((1, "findings"), (2, "audit"), (3, "exchanges")):
        x = xs[i] + bw / 2
        line(f"M{x} {y0 + bh + 2}V{sy - 2}")
        label(x + 8, (y0 + bh + sy) / 2 + 5, s, "start")
    box(xs[0], sy, bw, 78, "Report, UI", ["built only from", "stored evidence"])
    line(f"M{xs[1] - 2} {sy + 39}H{xs[0] + bw + 2}")
    # refusal
    gx = xs[4] + bw / 2
    box(xs[4] - 6, sy, bw + 12 + gap + bw, 78, "Everything else: refused", ["out-of-scope hosts, metadata IPs,", "rebinding, shells, stray writes"], "red")
    line(f"M{gx} {y0 + bh + 2}V{sy - 2}", red=True, dash=True)
    label(gx + 8, (y0 + bh + sy) / 2 + 5, "denied", "start", red=True)
    # stat tiles
    ty, tw, th, tg = 444, 220, 108, 16
    tiles = [("1 binary", ["16.7 MB and one SQLite file;", "no Docker or Node"]),
             ("7.3k lines", ["of Go, down from about", "120k in ARTEX"]),
             ("20 issues", ["verified in OWASP Juice", "Shop across 9 live runs"]),
             ("87–89%", ["of tokens go to tasks that", "finish (latest runs)"])]
    for i, (big, ls) in enumerate(tiles):
        x = 36 + i * (tw + tg)
        a(f'<rect x="{x}" y="{ty}" width="{tw}" height="{th}" rx="10" fill="{t["card"]}" stroke="{t["border"]}" stroke-width="1.5"/>')
        a(f'<text x="{x + 18}" y="{ty + 42}" font-size="27" font-weight="700" fill="{t["accent"]}">{big}</text>')
        for j, l in enumerate(ls):
            a(f'<text x="{x + 18}" y="{ty + 68 + 19 * j}" font-size="14" fill="{t["muted"]}">{l}</text>')
    a('</g></svg>')
    return "\n".join(o)

import os

for name, t in THEMES.items():
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), f"overview-{name}.svg"), "w") as f:
        f.write(svg(t))

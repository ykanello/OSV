"""Shared chart pieces (inline SVG, no JavaScript): the Grafana severity palette and the severity bar chart."""
from html import escape as e

# Grafana palette: red / orange / yellow / blue, neutral gray for unknown.
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")
SEV_COLOR = {"CRITICAL": "#F2495C", "HIGH": "#FF9830", "MEDIUM": "#FADE2A", "LOW": "#5794F2", "UNKNOWN": "#9FA7B3"}
SEV_TINT = {"CRITICAL": "242,73,92", "HIGH": "255,152,48", "MEDIUM": "250,222,42", "LOW": "87,148,242", "UNKNOWN": "159,167,179"}


def sev_chart(by, href=None):
    """Open alerts per severity as horizontal bars. `href(severity)` makes each row a link (the web UI); None for a static file."""
    if not any(by.get(k, 0) for k in SEVERITIES):
        return "<p><i>No open alerts.</i></p>"
    top, row, thick, x0, span = max(by.get(k, 0) for k in SEVERITIES), 32, 20, 96, 440
    out = [f'<svg class=chart viewBox="0 0 640 {row * len(SEVERITIES) + 4}" role=img aria-label="Open alerts by severity">']
    for i, k in enumerate(SEVERITIES):
        n, y = by.get(k, 0), 4 + i * row
        w = round(n / top * span)
        a0, a1 = (f'<a href="{e(href(k))}">', "</a>") if href else ("<g>", "</g>")
        out.append(f'{a0}<title>{k}: {n} open alerts</title>'
                   f'<rect x=0 y={y} width=640 height={row} fill=transparent />'
                   f'<text x=0 y={y + 15}>{k.capitalize()}</text>')
        if w:
            r = min(4, w)
            out.append(f'<path fill="{SEV_COLOR[k]}" d="M{x0},{y + 2}h{w - r}a{r},{r} 0 0 1 {r},{r}v{thick - 2 * r}a{r},{r} 0 0 1 -{r},{r}h-{w - r}z" />')
        out.append(f'<text class=v x={x0 + w + 8} y={y + 15}>{n}</text>{a1}')
    out.append(f'<line class=ax x1={x0} y1=2 x2={x0} y2={row * len(SEVERITIES) + 2} /></svg>')
    return "".join(out)

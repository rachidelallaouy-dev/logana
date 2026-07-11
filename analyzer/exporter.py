from .report import write_json
from typing import Dict, Any
import os
from datetime import datetime
try:
    from reportlab.lib.pagesizes import letter
    from reportlab.pdfgen import canvas
except Exception:
    reportlab = None
    letter = None
    canvas = None
import matplotlib.pyplot as plt


def ensure_dir(path: str):
    os.makedirs(os.path.dirname(path), exist_ok=True)


def export_json(report: Dict[str, Any], outpath: str):
    ensure_dir(outpath)
    write_json(report, outpath)


def export_html(report: Dict[str, Any], outpath: str):
    ensure_dir(outpath)
    # Minimal HTML exporter
    lines = []
    lines.append('<html><head><meta charset="utf-8"><title>LogAnalyzer Report</title></head><body>')
    lines.append('<h1>LogAnalyzer Report</h1>')
    s = report.get('summary', {})
    lines.append('<h2>Résumé</h2>')
    lines.append('<ul>')
    for k, v in s.items():
        lines.append(f'<li>{k}: {v}</li>')
    lines.append('</ul>')
    lines.append('<h2>Événements</h2>')
    lines.append('<pre>')
    import json
    lines.append(json.dumps(report.get('events', {}), ensure_ascii=False, indent=2))
    lines.append('</pre>')
    lines.append('</body></html>')
    with open(outpath, 'w', encoding='utf-8') as f:
        f.write('\n'.join(lines))


def export_pdf(report: Dict[str, Any], outpath: str):
    ensure_dir(outpath)
    if canvas is None:
        # fallback to JSON if reportlab not installed
        write_json(report, outpath.replace('.pdf', '.json'))
        return
    c = canvas.Canvas(outpath, pagesize=letter)
    width, height = letter
    c.setFont('Helvetica-Bold', 16)
    c.drawString(40, height - 40, 'LogAnalyzer Report')
    c.setFont('Helvetica', 10)
    s = report.get('summary', {})
    y = height - 80
    for k, v in s.items():
        c.drawString(40, y, f"{k}: {v}")
        y -= 14
    c.showPage()
    c.save()


def export_graphs(report: Dict[str, Any], outdir: str):
    os.makedirs(os.path.dirname(outdir), exist_ok=True)
    # simple bar chart: top IP by events
    from collections import Counter
    ips = []
    events = report.get('events', {})
    for k, evs in events.items():
        for e in evs:
            ip = e.get('ip') or e.get('ip_address') or e.get('ipaddr')
            if not ip:
                ip = None
                # attempt to extract from message
                msg = e.get('msg', '')
                import re
                m = re.search(r'from ([\d\.]+)', msg)
                if m:
                    ip = m.group(1)
            if ip:
                ips.append(ip)
    if not ips:
        return
    c = Counter(ips)
    top = c.most_common(10)
    labels = [t[0] for t in top]
    vals = [t[1] for t in top]
    plt.figure(figsize=(8,4))
    plt.bar(labels, vals)
    plt.xticks(rotation=45, ha='right')
    plt.tight_layout()
    pngpath = outdir.replace('.json', '_top_ips.png')
    plt.savefig(pngpath)
    plt.close()

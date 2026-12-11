"""Text, Markdown, JSON, HTML and shared-alert (defence-alert/1) reports."""
import html
import json

from . import alerts

ORDER = {"high": 0, "medium": 1, "low": 2}


def ordered(fs):
    return sorted(fs, key=lambda f: (ORDER[f.severity], f.kind, f.path))


def counts(fs):
    return {k: sum(f.severity == k for f in fs) for k in ORDER}


def head(stats):
    if not stats:
        return ""
    return (f"{stats['files_after']:,} files; since the baseline {stats['added']:,} added, {stats['changed']:,} changed, "
            f"{stats['removed']:,} removed, {stats['permissions']:,} with new permissions")


def text(fs, stats):
    c = counts(fs)
    out = [f"File-Sentry: {c['high']} high, {c['medium']} medium, {c['low']} low", head(stats), ""]
    for f in ordered(fs):
        out.append(f"[{f.severity.upper():6}] {f.title}" + (f"  ({f.technique} {f.technique_name})" if f.technique else ""))
        out.append(f"         {f.evidence}")
        for e in f.examples[:5]:
            out.append(f"           - {e}")
        out.append(f"         Next: {f.next_step}")
    if not fs:
        out.append("No changes that matter.")
    return "\n".join(out) + "\n"


def markdown(fs, stats):
    c = counts(fs)
    out = ["# File-Sentry report", "", head(stats) + ".", "", f"**{c['high']} high**, {c['medium']} medium, {c['low']} low.", "",
           "| Severity | What | ATT&CK | Evidence |", "|---|---|---|---|"]
    for f in ordered(fs):
        out.append(f"| {f.severity} | {f.title} | {f.technique} | {f.evidence.replace('|', '/')} |")
    return "\n".join(out) + "\n"


def as_json(fs, stats):
    return json.dumps({"tool": "file-sentry", "stats": stats, "summary": counts(fs),
                       "findings": [f.__dict__ for f in ordered(fs)]}, indent=1)


def as_alerts(fs, host=""):
    return alerts.dumps([alerts.make("file-sentry", "endpoint", f.severity, f.title, technique=f.technique, host=host,
                                     entity="/" + f.path.lstrip("/"), evidence=f.evidence, next_step=f.next_step)
                         for f in ordered(fs)])


def as_html(fs, stats):
    c = counts(fs)
    rows = "".join(f"<tr class='{f.severity}'><td>{f.severity}</td><td>{html.escape(f.title)}</td><td>{f.technique}</td>"
                   f"<td>{html.escape(f.evidence)}</td><td>{html.escape(f.next_step)}</td></tr>" for f in ordered(fs))
    return f"""<!doctype html><meta charset="utf-8"><title>File-Sentry report</title>
<style>body{{background:#0b1220;color:#dbe7ff;font:14px ui-monospace,Menlo,monospace;padding:24px}}h1{{color:#ffd166}}
table{{border-collapse:collapse;width:100%}}td,th{{border-bottom:1px solid #22304d;padding:6px;text-align:left;vertical-align:top}}
th{{color:#7fb3ff}}.high td:first-child{{color:#ff6b6b}}.medium td:first-child{{color:#ffd166}}.low td:first-child{{color:#8899bb}}</style>
<h1>$ file-sentry check</h1><p>{html.escape(head(stats))}. {c['high']} high, {c['medium']} medium, {c['low']} low.</p>
<table><tr><th>Severity</th><th>What</th><th>ATT&amp;CK</th><th>Evidence</th><th>Next</th></tr>{rows}</table>"""


FORMATS = {"text": text, "md": markdown, "json": as_json, "html": as_html}

from html import escape


STYLE = """
*{box-sizing:border-box}
body{margin:0;background:#f3f5f4;color:#142c31;font:15px/1.5 system-ui,sans-serif}
main{width:min(1060px,94%);margin:38px auto}
header,details,aside,footer{border:1px solid #d5dfdd;border-radius:10px;background:white;padding:18px 22px}
header{background:#102e36;color:white;border:0;padding:26px}
h1{font-size:clamp(23px,4vw,36px);letter-spacing:-.03em;margin:8px 0}
h2{font-size:19px;margin:26px 0 12px}
h3{font-size:15px;margin-top:22px}
p{margin:6px 0;overflow-wrap:anywhere}
label,small{font-size:12px;letter-spacing:.08em;text-transform:uppercase;font-weight:650}
small{color:#92e1d3}
.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin:15px 0}
.stats div{border:1px solid #d5dfdd;background:white;border-radius:9px;padding:12px 18px}
strong{font-size:28px;display:block}
details{margin:9px 0}
summary{cursor:pointer;display:grid;align-items:center;gap:12px;grid-template-columns:120px minmax(0,1fr) auto;position:relative;padding-right:32px}
summary::after{content:"+";position:absolute;right:2px;color:#32635f;font:bold 20px monospace}
details[open] summary::after{content:"−"}
summary em{display:block;color:#805000;font:12px/1.5 monospace;padding-top:3px}
summary:focus-visible{outline:2px solid #227b75;outline-offset:6px}
b,code,td,dd{overflow-wrap:anywhere}
code{font:13px/1.55 ui-monospace,monospace}
summary span{font-size:12px;font-weight:650}
summary b{font-size:15px}
mark{font-size:11px;letter-spacing:.05em;font-weight:750;border-radius:5px;padding:5px 9px;display:inline-block;text-align:center}
.MATCH,.CLEARED{background:#dcf6ec;color:#0b5b48}
.REVIEW{background:#fff1cf;color:#844c00}
.INCOMPLETE{background:#fce6e3;color:#902f28}
dl{display:grid;grid-template-columns:160px 1fr;gap:6px 12px}
dt{color:#526a70}dd{margin:0}
.scroll{overflow-x:auto}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{text-align:left;padding:7px 10px;border-bottom:1px solid #e6eceb;vertical-align:top}
th{background:#f1f5f4}td:last-child{min-width:170px;max-width:320px}
aside{background:#fff3ec;margin:12px 0}footer{margin-top:24px}
@media(max-width:680px){.stats{grid-template-columns:repeat(2,minmax(0,1fr))}summary,dl{grid-template-columns:minmax(0,1fr)}mark{justify-self:start}main{margin:14px auto}.stats div{padding:10px}label{font-size:11px}}
@media print{body{background:white}main{width:100%}details{break-inside:avoid}header{color:#142c31;background:white}small{color:#142c31}}
"""


def text(value):
    return escape(str(value)) if value is not None else "—"


def timeline(source, changes, retained):
    rows = []
    for when, event, folder, status, counts in reversed(changes):
        rows.append(f'<details open><summary><mark class="{status}">{status}</mark>'
                    f'<b>{text(when)}</b><span>{text(event)}</span></summary>'
                    f'<p>Review {counts["REVIEW"]} · Incomplete {counts["INCOMPLETE"]} · '
                    f'Match {counts["MATCH"]} · Cleared {counts["CLEARED"]}</p>'
                    f'<a href="{text(folder)}/report.html">Open report</a></details>')
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>BootWarden · Session history</title><style>{STYLE}</style></head>
<body><main><header><small>BootWarden / Offline observations</small>
<h1>Session history</h1><p>{text(source)}</p></header>
<h2>Latest {len(rows)} of {retained} retained reports</h2>
<p>Refresh to see changes. Unchanged observations appear only in events.jsonl.</p>
{"".join(rows)}</main></body></html>
"""


def fields(pairs):
    return "<dl>" + "".join(
        f"<dt>{text(key)}</dt><dd><code>{text(value)}</code></dd>" for key, value in pairs
    ) + "</dl>"


def table(headings, rows):
    head = "".join(f"<th>{text(col)}</th>" for col in headings)
    body = "".join("<tr>" + "".join(f"<td><code>{text(v)}</code></td>" for v in row)
                   + "</tr>" for row in rows)
    return (f'<div class="scroll"><table><thead><tr>{head}</tr></thead>'
            f'<tbody>{body}</tbody></table></div>')


def detail(row, record):
    state = row["status"]
    image = record.get("image")
    notices = [] if row["priority"] == "NONE" else [f'Priority · {row["priority"]}']
    notices.extend(row["warnings"])
    if row["verification"] in ("NO_PKCS7", "NOT_VERIFIED"):
        notices.append(row["verification"])
    if row["sections"]:
        notices.append(f'Section differences · {len(row["sections"])}')
    if row["delta"] in ("CHANGED", "DISAPPEARED", "APPEARED"):
        notices.append(f'Since prior scan · {row["delta"]}')
    hint = f'<em>{text(" / ".join(notices))}</em>' if notices else ""
    lines = [f'<details><summary><mark class="{state}">{state}</mark>'
             f'<b>{text(row["path"])}{hint}</b><span>Baseline · {text(row["verdict"])}</span></summary>']
    if row["error"]:
        lines.append(f'<aside>{text(row["error"])}</aside>')
    for reason in row["priority_reasons"]:
        lines.append(f'<p>{text(reason)}</p>')
    pairs = [("Certificate check", row["verification"]), ("Expected SHA-256", row["expected_sha256"]),
             ("Observed SHA-256", row["observed_sha256"])]
    if row["delta"]:
        pairs.extend([("Since prior scan", row["delta"]), ("Prior SHA-256", row["previous_sha256"])])
    if image:
        pairs.extend([("Image", f'{image["format"]} · {image["machine"]} · {image["subsystem"]}'),
                      ("Base address", image["image_base"]),
                      ("Entry RVA", hex(image["entry_rva"])), ("Entry section", image["entry_section"]),
                      ("PKCS#7 records", image["certificates"]["pkcs7_entries"])])
    lines.append(fields(pairs))
    if row["sbat"]:
        lines.append("<h3>SBAT components</h3>")
        lines.append(table(["Component", "Generation", "Minimum", "Vendor", "Package", "Version"],
                           [(s["name"], s["generation"], s["minimum"], s["vendor"], s["package"], s["version"])
                            for s in row["sbat"]]))
    if row["sections"]:
        lines.append("<h3>Section differences by slot</h3>")
        rows = []
        for change in row["sections"]:
            for side in ("before", "after"):
                sec = change[side]
                if sec:
                    rows.append((change["slot"], side, sec["name"], sec["permissions"],
                                 hex(sec["rva"]), sec["virtual_size"], sec["offset"], sec["raw_size"], sec["sha256"]))
        lines.append(table(["Slot", "Scan", "Name", "Flags", "RVA", "Mapped", "Offset", "Raw", "SHA-256"], rows))
    if image:
        lines.append("<h3>Current sections</h3>")
        lines.append(table(["Name", "Flags", "RVA", "Offset", "Raw bytes", "SHA-256"],
                           [(s["name"], s["permissions"], hex(s["rva"]), s["offset"],
                             s["raw_size"], s["sha256"]) for s in image["sections"]]))
    return "".join(lines) + "</details>"


def render(report, summary):
    state = summary["status"]
    records = {r["path"].lower(): r for r in report["inspection"]["files"]}
    cards = "".join(f'<div><label>{key}</label><strong>{count}</strong></div>'
                    for key, count in summary["counts"].items())
    details = "".join(detail(row, records.get(row["path"].lower(), {})) for row in summary["rows"])
    errors = "".join(f"<aside>{text(e)}</aside>" for e in report["errors"])
    evidence = fields([(label, value) for label, value in [
                       ("Manifest SHA-256", report["manifest_sha256"]),
                       ("Catalog SHA-256", report.get("approvals_sha256")),
                       ("Catalog generation", report.get("catalog_generation")),
                       ("Required minimum", report.get("min_catalog_generation")),
                       ("SBAT minimums", report["inspection"].get("sbat_minimums") or None),
                       ("Certificate SHA-256", report["inspection"]["certificate_sha256"]),
                       ("Scan SHA-256", summary["scan_sha256"]),
                       ("Prior source", summary["previous_source"]),
                       ("Prior coverage", summary["previous_coverage"]),
                       ("Prior collection", summary["previous_collected_at"]),
                       ("Prior scan SHA-256", summary["previous_sha256"])] if value is not None])
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>BootWarden · EFI audit</title><style>{STYLE}</style></head>
<body><main><header><small>BootWarden / Offline analysis</small>
<h1>EFI integrity report</h1><mark class="{state}">{state}</mark>
<p>{text(summary["source"])} · {text(summary["collected_at"])}</p>
<p>Baseline · {text(summary["baseline"])} &nbsp; / &nbsp; Coverage · {text(report["coverage"])}</p>
</header><div class="stats">{cards}</div>{errors}
<h2>File findings</h2><p>Select a path for hashes, sections and certificate results.</p>
{details}<footer><b>Evidence</b>{evidence}
<p>Results apply only to the supplied snapshot. A matching file may be shared by both copies.
A PE warning calls for review. A certificate record alone does not establish trust.</p></footer>
</main></body></html>
"""

#!/usr/bin/env python3
"""The evidence pack as one self-contained HTML file, to read, send or print to PDF.

  render(ctx, customer) -> str

ctx is what build_pack already worked out: project, generated, commit, topics, entries, facts,
levels, scan, deps, questionnaire, components. With customer=True the page leaves out everything
still undecided (open questions) and says so at the top; nothing else differs.
No scripts, no outside files: the page works from a mail attachment.
"""
import html
import os

import dep_audit
import regulation_map

CSS = """
:root{--bg:#f7f6f3;--card:#fff;--ink:#1f1f1c;--soft:#66655f;--line:#e3e1da;
--ok:#3b6d11;--okbg:#eaf3de;--st:#185fa5;--stbg:#e6f1fb;--op:#854f0b;--opbg:#faeeda;--gold:#b8860b}
@media (prefers-color-scheme:dark){:root{--bg:#161615;--card:#1f1f1e;--ink:#ecebe6;--soft:#a3a29b;--line:#33322f;
--ok:#97c459;--okbg:#1d2a10;--st:#85b7eb;--stbg:#0f2438;--op:#ef9f27;--opbg:#33230a;--gold:#e8b236}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);
font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
main{max-width:880px;margin:0 auto;padding:32px 20px 64px}
h1{font-size:26px;margin:0}h2{font-size:18px;margin:36px 0 12px}h3{font-size:15px;margin:20px 0 8px}
p{margin:6px 0}.soft{color:var(--soft)}.small{font-size:13px}
.star{color:var(--gold)}.note{background:var(--opbg);color:var(--op);border-radius:8px;padding:8px 12px;margin:14px 0;font-size:13px}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px 16px;margin:10px 0}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px;margin:14px 0}
.tile{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:12px;text-align:center}
.tile b{display:block;font-size:28px;font-weight:600;line-height:1.2}
.bar{display:flex;height:8px;border-radius:4px;overflow:hidden;background:var(--line)}
.bar i{display:block;height:100%}.v{background:var(--ok)}.s{background:var(--st)}.o{background:var(--op)}
.chips span{display:inline-block;border:1px solid var(--line);border-radius:999px;padding:1px 10px;margin:0 6px 6px 0;font-size:13px;background:var(--card)}
.tag{display:inline-block;border-radius:999px;padding:0 9px;font-size:12px;font-weight:600;white-space:nowrap}
.tag.v{background:var(--okbg);color:var(--ok)}.tag.s{background:var(--stbg);color:var(--st)}
.tag.o{background:var(--opbg);color:var(--op)}.tag.n{background:var(--line);color:var(--soft)}
.topic{display:grid;grid-template-columns:minmax(0,230px) 1fr 28px;gap:12px;align-items:center;margin:7px 0;font-size:14px}
.dec{border-top:1px solid var(--line);padding:10px 0}.dec:first-child{border-top:0}
.dec .head{display:flex;justify-content:space-between;gap:20px;align-items:baseline}
.dec .head>span{white-space:nowrap}.tag+.ref,.tag+.soft{margin-left:10px}
.ref{font-variant-numeric:tabular-nums;letter-spacing:.02em;white-space:nowrap}.ref .dot{margin:0 7px;opacity:.6}
.num,.stat b,td.n{font-variant-numeric:tabular-nums}
table{width:100%;border-collapse:collapse;font-size:13px}th,td{text-align:left;padding:6px 8px;border-top:1px solid var(--line);vertical-align:top}
th{color:var(--soft);font-weight:600;border-top:0}code{font-size:12px}
@media print{body{background:#fff}main{max-width:none;padding:0}.card,.tile{break-inside:avoid}h2{break-after:avoid}}
"""

TAG = {"verified": ("v", "verified"), "self-attested": ("s", "stated"), "open": ("o", "open"),
       "not-applicable": ("n", "not applicable")}
STATE_TAG = {"verified": "v", "stated": "s", "open": "o", "none": "n", "outside": "n"}


def esc(text):
    return html.escape(str(text or ""))


def status_of(e):
    """Verified without a run the ledger made itself is someone's word: shown as stated."""
    return "self-attested" if e["status"] == "verified" and not e.get("run") else e["status"]


def tag(status):
    cls, label = TAG.get(status, ("n", status))
    return '<span class="tag %s">%s</span>' % (cls, label)


def bar(entries):
    total = sum(1 for e in entries if status_of(e) in ("verified", "self-attested", "open"))
    if not total:
        return '<div class="bar"></div>'
    parts = ""
    for status, cls in (("verified", "v"), ("self-attested", "s"), ("open", "o")):
        n = sum(1 for e in entries if status_of(e) == status)
        if n:
            parts += '<i class="%s" style="width:%.1f%%"></i>' % (cls, n * 100.0 / total)
    return '<div class="bar">%s</div>' % parts


def render(ctx, customer=False):
    entries = [e for e in ctx["entries"] if not (customer and e["status"] == "open")]
    real = [e for e in entries if e["status"] != "not-applicable"]
    count = lambda status: sum(1 for e in real if status_of(e) == status)  # noqa: E731
    titles = {t["id"]: t["title"] for t in ctx["topics"]}
    facts, levels, scan, deps = ctx["facts"], ctx["levels"], ctx["scan"], ctx["deps"]
    name = os.path.basename(ctx["project"].rstrip("/"))
    h = []
    add = h.append

    add('<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        '<title>Security evidence pack: %s</title><style>%s</style></head><body><main>' % (esc(name), CSS))
    add('<p class="soft small"><span class="star">★</span> Sheriff · security evidence pack</p><h1>%s</h1>' % esc(name))
    add('<p class="soft">Generated %s%s from the project\'s decision ledger.</p>'
        % (esc(ctx["generated"]), " at commit <code>%s</code>" % esc(ctx["commit"]) if ctx["commit"] else ""))
    add('<p class="soft small">A self-assessment produced from decisions recorded during development. '
        '"Verified" means a test or command was run by the tool and passed; "stated" is the developer\'s '
        'statement. It is not an audit report or a certification.</p>')
    if customer:
        add('<p class="note">Customer copy: items still under internal review are not included.</p>')
    else:
        add('<p class="note">Internal copy: it contains open questions. Send the customer copy '
            '(evidence-pack-customer.html) outside the team.</p>')

    add('<div class="tiles">')
    add('<div class="tile"><b style="color:var(--ok)">%d</b>verified</div>' % count("verified"))
    add('<div class="tile"><b style="color:var(--st)">%d</b>stated</div>' % count("self-attested"))
    if not customer:
        add('<div class="tile"><b style="color:var(--op)">%d</b>open</div>' % count("open"))
    add('<div class="tile"><b>%s</b>secrets scan</div>'
        % ("clean" if not scan["findings"] else "%d found" % len(scan["findings"])))
    add('<div class="tile"><b>%s</b>dependency advisories</div>'
        % ("not run" if not deps["ran"] else str(len(deps["advisories"]))))
    add('</div>' + bar(real))

    add('<h2>System profile</h2><div class="chips">')
    for label, value in (("domain", facts["domain"]), ("data", ", ".join(facts["data"]) or "none found"),
                         ("stage", facts["stage"]), ("exposure", facts["exposure"]),
                         ("features", ", ".join(facts["features"]) or "none found")):
        add('<span><span class="soft">%s</span> %s</span>' % (label, esc(value)))
    add('</div><p class="soft small">Detected automatically from the project folder; not reviewed by a person unless noted.</p>')

    add('<h2>Topics</h2><div class="card">')
    for t in ctx["topics"]:
        mine = [e for e in real if e["topic"] == t["id"]]
        level = (levels.get(t["id"]) or {}).get("level", "")
        add('<div class="topic"><span>%s%s</span>%s<span class="soft">%d</span></div>'
            % (esc(t["title"]), ' <span class="tag o">strict</span>' if level == "strict" else "", bar(mine), len(mine)))
    add('<p class="small soft" style="margin-top:10px"><span class="tag v">verified</span> '
        '<span class="tag s">stated</span>%s</p></div>' % ("" if customer else ' <span class="tag o">open</span>'))

    if not customer:
        open_items = [e for e in real if e["status"] == "open"]
        add('<h2>Open questions · %d</h2>' % len(open_items))
        if open_items:
            add('<div class="card">')
            for e in open_items:
                add('<div class="dec"><div class="head"><b>%s</b><span class="soft small ref">%s<span class="dot">·</span>%s</span></div>'
                    '<p>%s</p></div>' % (esc(e["subject"]), esc(titles.get(e["topic"], e["topic"])), esc(e["id"]),
                                         esc(e["decision"])))
            add('</div>')
        else:
            add('<p class="soft">None recorded.</p>')

    add('<h2>Decisions</h2>')
    for t in ctx["topics"]:
        mine = [e for e in entries if e["topic"] == t["id"] and e["status"] != "open"]
        if not mine:
            continue
        add('<h3>%s</h3><div class="card">' % esc(t["title"]))
        for e in mine:
            add('<div class="dec"><div class="head"><b>%s</b><span>%s<span class="soft small ref">%s<span class="dot">·</span>%s</span></span></div>'
                '<p>%s</p>' % (esc(e["subject"]), tag(status_of(e)), esc(e["id"]), esc(e["date"][:10]), esc(e["decision"])))
            if e.get("run"):
                add('<p class="soft small">Check: %s. Ran <code>%s</code> on %s: passed.</p>'
                    % (esc((e.get("check") or "").rstrip(".")), esc(e["run"]["command"]), esc(e["run"]["date"][:10])))
            if e.get("files"):
                add('<p class="soft small">%s</p>' % ", ".join("<code>%s</code>" % esc(f) for f in e["files"]))
            add('</div>')
        add('</div>')

    pd = [e for e in real if e["topic"] == "personal-data" and e["status"] != "open"]
    if pd:
        add('<h2>Personal data</h2><div class="card"><table><tr><th>Subject</th><th>Data</th><th>Storage</th>'
            '<th>Shared with</th><th>Retention</th></tr>')
        for e in pd:
            d = e.get("details") or {}
            add('<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>'
                % tuple(esc(x) or "—" for x in (e["subject"], d.get("data"), d.get("storage"), d.get("shared_with"),
                                                d.get("retention"))))
        add('</table></div>')

    add('<h2>Automated checks</h2><div class="card">')
    add('<div class="dec"><div class="head"><b>Hardcoded secrets scan</b>%s</div><p class="soft small">%d files scanned '
        'for key formats and hardcoded credentials. Pattern matching can miss a secret.</p></div>'
        % (tag("verified") if not scan["findings"] else '<span class="tag o">%d findings</span>' % len(scan["findings"]),
           scan["files"]))
    add('<div class="dec"><div class="head"><b>Dependencies against known advisories</b><span class="tag %s">%s</span></div>'
        % ("n" if not deps["ran"] else "v" if not deps["advisories"] else "o", esc(dep_audit.summary(deps))))
    if deps["advisories"]:
        add('<table><tr><th>Severity</th><th>Package</th><th>Advisory</th><th>Fixed in</th></tr>')
        for a in deps["advisories"]:
            add('<tr><td>%s</td><td><code>%s</code></td><td>%s</td><td>%s</td></tr>'
                % (esc(a["severity"]), esc(a["package"]), esc(a["id"]), esc(a["fixed_in"]) or "—"))
        add('</table>')
    add('</div><p class="soft small">Not checked by this tool: flaws in the application\'s own code, the running '
        'application, and cloud or hosting configuration. %d third-party components are declared.</p></div>'
        % ctx["components"])

    add('<h2>Regulation map</h2><p class="soft small">%s</p>' % esc(regulation_map.load()["note"]))
    for reg in regulation_map.rows(ctx["entries"], include_open=not customer):
        add('<h3>%s</h3><p class="soft small">Applies %s.</p><div class="card"><table>'
            '<tr><th>Clause</th><th>What it asks</th><th>State</th><th>Decisions</th></tr>' % (esc(reg["name"]), esc(reg["applies"])))
        for c in reg["clauses"]:
            add('<tr><td style="white-space:nowrap">%s</td><td>%s</td><td><span class="tag %s">%s</span></td><td class="soft">%s</td></tr>'
                % (esc(c["ref"]), esc(c["text"]), STATE_TAG[c["state"]], esc(regulation_map.STATE_LABEL[c["state"]]),
                   esc(", ".join(e["id"] for e in c["entries"])) or "—"))
        add('</table></div><p class="soft small">Clause list: %s.</p>' % esc(reg["source"]))

    add('<h2>Customer questionnaire: draft answers</h2>')
    for i, item in enumerate(ctx["questionnaire"], 1):
        if "*" in item["topics"]:
            continue
        mine = [e for e in real if e["topic"] in item["topics"]]
        decided = [e for e in mine if e["status"] != "open"]
        undecided = [e for e in mine if e["status"] == "open"]
        add('<div class="card"><b>%d. %s</b>' % (i, esc(item["q"])))
        if decided:
            for e in decided:
                add('<p>%s %s<span class="soft small ref">%s</span></p>' % (esc(e["decision"]), tag(status_of(e)), esc(e["id"])))
        else:
            add('<p class="soft">No answer recorded yet.</p>')
        if undecided:
            add('<p class="note">Not decided yet, not part of the answer: %s</p>'
                % esc("; ".join("%s (%s)" % (e["subject"], e["id"]) for e in undecided)))
        add('</div>')

    add('<h2>The same answers, worded per regulation</h2><p class="soft small">Each question is one clause, asked the '
        'way a customer or auditor would ask it. Whether a regulation applies at all is a legal question.</p>')
    for reg in regulation_map.rows(ctx["entries"], include_open=not customer):
        add('<h3>%s</h3>' % esc(reg["name"]))
        for c in reg["clauses"]:
            decided = [e for e in c["entries"] if e["status"] != "open"]
            undecided = [e for e in c["entries"] if e["status"] == "open"]
            add('<div class="card"><b>%s: %s</b>' % (esc(c["ref"]), esc(c["q"])))
            if c["state"] == "outside":
                add('<p class="soft">To be answered by hand: this tool has no topic for this clause.</p>')
            elif decided:
                for e in decided:
                    add('<p>%s %s<span class="soft small ref">%s</span></p>' % (esc(e["decision"]), tag(status_of(e)), esc(e["id"])))
            else:
                add('<p class="soft">No answer recorded yet.</p>')
            if undecided:
                add('<p class="note">Not decided yet, not part of the answer: %s</p>'
                    % esc("; ".join("%s (%s)" % (e["subject"], e["id"]) for e in undecided)))
            add('</div>')

    add('</main></body></html>')
    return "\n".join(h)

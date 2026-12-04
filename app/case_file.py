"""Part C: one-click case file (JSON + PDF) built from engine output only."""
from __future__ import annotations

import hashlib
from collections import Counter, defaultdict
from datetime import date, datetime, timezone

DISCLAIMER = ("All indicators are synthetic and fictional. Findings are investigative leads based on cited infrastructure "
              "evidence, not a legal determination. No person is identified or profiled.")


class CaseNotFound(ValueError):
    pass


def _scope(engine, seed=None, campaign_id=None):
    """Return (title, nodes with confidence, links, cluster or None)."""
    if campaign_id:
        cluster = next((c for c in engine.clusters() if c["id"] == campaign_id), None)
        if not cluster:
            raise CaseNotFound(f"No discovered campaign with id {campaign_id!r}")
        ids = set(cluster["indicators"])
        links = [engine.link(e) for e in engine.edges if e["source"] in ids and e["target"] in ids and engine.traversable(e)]
        conf = defaultdict(float)
        for lk in links:
            for end in (lk["source"], lk["target"]):
                conf[end] = max(conf[end], lk["confidence"])
        nodes = [{**engine.nodes[i], "confidence": round(conf[i], 3)} for i in sorted(ids)]
        return f"{cluster['id']} - {cluster['suspected_theme']}", nodes, links, cluster
    piv = engine.pivot(seed)
    if not piv["found"]:
        raise CaseNotFound(f"Seed {seed!r} not found in the synthetic world")
    nodes = [{**n, "confidence": n["path_confidence"]} for n in piv["nodes"]]
    cluster = engine.cluster_of(piv["seed"])
    title = f"Pivot from {piv['seed_value']}" + (f" ({cluster['suspected_theme']})" if cluster else "")
    return title, nodes, piv["edges"], cluster


def _registrar_routes(engine, domain_ids):
    routes = defaultdict(list)
    for d in domain_ids:
        for e in engine.adj[d]:
            if e["relation"] == "registered_with":
                reg = engine.nodes[e["target"] if e["source"] == d else e["source"]]
                routes[reg["value"]].append(engine.nodes[d]["value"])
    return {k: sorted(v) for k, v in sorted(routes.items())}


def _timeline(nodes):
    events = []
    by_week = defaultdict(list)
    for n in nodes:
        if n["type"] == "domain" and n.get("first_seen"):
            by_week[date.fromisoformat(n["first_seen"]).isocalendar()[:2]].append(n)
    for _, ns in sorted(by_week.items()):
        events.append({"date": min(n["first_seen"] for n in ns),
                       "event": f"{len(ns)} new campaign domain(s) first observed, e.g. {sorted(n['value'] for n in ns)[0]}"})
    labels = {"upi_id": "UPI collection handle", "telegram_channel": "Promotion channel", "cert_fingerprint": "TLS certificate"}
    for n in nodes:
        if n["type"] in labels and n.get("first_seen"):
            events.append({"date": n["first_seen"], "event": f"{labels[n['type']]} first seen: {n['value'][:24]}"})
    last = max((n.get("last_seen") or n.get("first_seen") or "" for n in nodes), default="")
    if last:
        events.append({"date": last, "event": "Most recent observation of this infrastructure in the dataset"})
    return sorted(events, key=lambda e: e["date"])


def build_case(engine, seed: str | None = None, campaign_id: str | None = None) -> dict:
    title, nodes, links, cluster = _scope(engine, seed, campaign_id)
    by_type = defaultdict(list)
    for n in nodes:
        by_type[n["type"]].append(n)
    ev_by_node = defaultdict(list)
    for lk in links:
        for end in (lk["source"], lk["target"]):
            ev_by_node[end].append(lk)

    def values(t):
        return [n["value"] for n in sorted(by_type.get(t, []), key=lambda n: (-n["confidence"], n["value"]))]
    domains, upis, phones, tgs = values("domain"), values("upi_id"), values("phone"), values("telegram_channel")
    ips, certs = values("ip"), values("cert_fingerprint")
    psp = defaultdict(list)
    for u in upis:
        psp[u.split("@", 1)[1]].append(u)
    registrars = _registrar_routes(engine, [n["id"] for n in by_type.get("domain", [])])
    case_id = "CASE-" + hashlib.sha256("|".join(sorted(n["id"] for n in nodes)).encode()).hexdigest()[:10].upper()
    counts = Counter(n["type"] for n in nodes)
    window = (cluster or {}).get("active_window") or {}
    theme = cluster["suspected_theme"] if cluster else "Unattributed infrastructure"
    strong = sum(1 for lk in links if lk["strength"] == "strong")

    if len(nodes) <= 1:
        summary = ("The seed has no strong or medium links in the dataset. No campaign attribution is made; "
                   "weak clues alone do not justify takedown or freeze requests.")
    else:
        summary = (
            f"This case file groups {len(nodes)} synthetic indicators that appear to be operated together "
            f"({theme}). They are connected by {len(links)} cited links, {strong} of them strong operator-specific signals "
            f"(shared UPI handles, TLS certificates, analytics IDs or exclusive kit builds). The infrastructure includes "
            f"{counts.get('domain', 0)} domains, {counts.get('upi_id', 0)} UPI collection handles, {counts.get('ip', 0)} IP addresses, "
            f"{counts.get('phone', 0)} phone numbers and {counts.get('telegram_channel', 0)} Telegram channels"
            + (f", active between {window['first_seen']} and {window['last_seen']}" if window.get("first_seen") else "")
            + ". Weak clues (shared hosting, registrar, CDN, commodity kits, historical DNS) were excluded from attribution. "
            "Recommended next step: preserve records and review the listed indicators with each provider below.")

    evidence_table = [{
        "id": n["id"], "type": n["type"], "value": n["value"], "confidence": n["confidence"], "first_seen": n.get("first_seen"),
        "evidence": [{"link": lk["id"], "signal": lk["signal"], "confidence": lk["confidence"], "citation": lk["evidence"]["citation"],
                      "source_ref": lk["evidence"]["source_ref"], "observed": lk["evidence"]["observed"]}
                     for lk in sorted(ev_by_node[n["id"]], key=lambda lk: -lk["confidence"])[:6]],
    } for n in sorted(nodes, key=lambda n: (-n["confidence"], n["type"], n["value"]))]

    checklist = [
        {"recipient": "Domain Registrar", "priority": 1, "indicators": domains, "routing": registrars,
         "actions": ["Preserve WHOIS, payment and login records for the listed domains",
                     "Review the domains for suspension under the registrar's abuse policy",
                     "Check for further registrations from the same account"]},
        {"recipient": "NPCI / PSP Bank", "priority": 1, "indicators": upis, "routing": dict(sorted(psp.items())),
         "actions": ["Review the listed UPI handles and consider a temporary debit freeze under established procedure",
                     "Preserve transaction trails for the active window",
                     "Flag beneficiary accounts linked to the handles for enhanced monitoring"]},
        {"recipient": "CERT-In", "priority": 2, "indicators": domains[:25] + ips + certs,
         "routing": {"CERT-In incident reporting (use the official channel)": ["full indicator set attached as JSON"]},
         "actions": ["Report the phishing infrastructure with the attached JSON indicator set",
                     "Request advisories to block listed domains/IPs", "Share TLS fingerprints for certificate monitoring"]},
        {"recipient": "Telecom / Telegram", "priority": 2, "indicators": phones + tgs,
         "routing": {"Telecom operator": phones, "Telegram abuse": tgs},
         "actions": ["Review the listed numbers for bulk-messaging abuse and preserve records under due process",
                     "Report the listed channels for scam promotion and request content preservation"]},
    ]
    checklist = [c for c in checklist if c["indicators"]] if len(nodes) > 1 else []

    def notice(recipient, ask, items, extra=""):
        listed = "\n".join(f"  - {v}" for v in items[:40]) + (f"\n  - ... and {len(items) - 40} more (see JSON annex)" if len(items) > 40 else "")
        return (f"To: {recipient}\nSubject: [{case_id}] Request to {ask} - suspected {theme}\n\n"
                f"We are reporting infrastructure that appears to be used in a coordinated scam campaign ({theme}). "
                f"The indicators below are linked by cited evidence (see the evidence table in case {case_id}).\n\n"
                f"Indicators ({len(items)}):\n{listed}\n\n{extra}"
                f"We request that you {ask} under your applicable policies and legal process, and preserve related records. "
                f"This is an investigative lead with stated confidence, not a legal finding.\n\n"
                f"Reference: {case_id}\n[Reporting organisation and contact details]\n")
    notices = {}
    if len(nodes) > 1:
        if domains:
            notices["Domain Registrar"] = notice("Registrar abuse desk", "review and suspend the listed domains", domains,
                                                 "Registrar routing: " + "; ".join(f"{k}: {len(v)} domain(s)" for k, v in registrars.items()) + "\n\n")
        if upis:
            notices["NPCI / PSP Bank"] = notice("PSP bank risk and abuse team / NPCI", "review and temporarily freeze the listed UPI handles", upis)
        notices["CERT-In"] = notice("CERT-In incident response", "review and disseminate the listed indicators", domains[:25] + ips + certs)
        if phones or tgs:
            notices["Telecom / Telegram"] = notice("Telecom operator / Telegram abuse team", "review and restrict the listed numbers and channels", phones + tgs)

    return {"case_id": case_id, "title": title, "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "scope": {"seed": seed, "campaign_id": campaign_id or (cluster or {}).get("id")},
            "suspected_theme": theme, "executive_summary": summary, "counts": dict(counts),
            "evidence_table": evidence_table, "timeline": _timeline(nodes),
            "escalation_checklist": checklist, "notices": notices, "disclaimer": DISCLAIMER}


# ---------------------------------------------------------------------- PDF
def _a(text) -> str:
    """fpdf2 core fonts are latin-1 only."""
    return str(text if text is not None else "").encode("latin-1", "replace").decode("latin-1")


def render_pdf(case: dict) -> bytes:
    try:
        from fpdf import FPDF
        from fpdf.enums import XPos, YPos
    except ImportError as exc:  # pragma: no cover
        raise RuntimeError("PDF export requires fpdf2 (pip install -r requirements.txt)") from exc

    pdf = FPDF(format="A4")
    pdf.set_auto_page_break(True, margin=15)
    pdf.set_title(_a(f"{case['case_id']} evidence pack"))
    pdf.add_page()
    width = pdf.epw

    def heading(text, size=13):
        pdf.ln(2); pdf.set_font("Helvetica", "B", size); pdf.set_text_color(22, 61, 82)
        pdf.multi_cell(width, 7, _a(text), new_x=XPos.LMARGIN, new_y=YPos.NEXT); pdf.set_text_color(0)

    def para(text, size=9, style=""):
        pdf.set_font("Helvetica", style, size)
        pdf.multi_cell(width, 4.8, _a(text), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    heading(f"Scam Graph Evidence Pack - {case['case_id']}", 16)
    para(f"{case['title']}  |  generated {case['created_at']}", 8, "I")
    heading("1. Executive summary"); para(case["executive_summary"])

    heading("2. Indicator and confidence evidence")
    pdf.set_font("Helvetica", size=7)
    with pdf.table(col_widths=(14, 22, 64, 12, 72), line_height=4, text_align="LEFT", first_row_as_headings=True) as table:
        table.row(["ID", "Type", "Value", "Conf.", "Top evidence (signal, confidence, link)"])
        for row in case["evidence_table"][:150]:
            ev = "; ".join(f"{e['signal']} {e['confidence']} {e['link']}" for e in row["evidence"][:2]) or "seed / no strong link"
            value = row["value"] if len(row["value"]) <= 44 else row["value"][:41] + "..."
            table.row([_a(row["id"]), _a(row["type"]), _a(value), f"{row['confidence']:.2f}", _a(ev)])
    if len(case["evidence_table"]) > 150:
        para(f"... {len(case['evidence_table']) - 150} further indicators in the JSON export.", 8, "I")

    heading("3. Activity timeline")
    for ev in case["timeline"][:40]:
        para(f"{ev['date']}  {ev['event']}", 8)

    heading("4. Escalation checklist")
    if not case["escalation_checklist"]:
        para("No escalation recommended: evidence is too weak for provider action.", 9)
    for item in case["escalation_checklist"]:
        para(f"[ ] {item['recipient']} (priority {item['priority']}) - {len(item['indicators'])} indicator(s)", 9, "B")
        for act in item["actions"]:
            para(f"     - {act}", 8)

    heading("5. Draft takedown / freeze notices")
    for who, text in case["notices"].items():
        para(who, 9, "B")
        pdf.set_font("Courier", size=7)
        pdf.multi_cell(width, 3.6, _a(text), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.ln(2)
    para(case["disclaimer"], 7, "I")
    return bytes(pdf.output())

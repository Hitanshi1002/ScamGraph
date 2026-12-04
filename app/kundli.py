"""Part D: Business Kundli - verify a business claim against the local synthetic registry.

The pasted text is untrusted DATA. It is only scanned with fixed patterns; nothing in it
can change the rules, the verdict logic or the output schema. Wording that looks like
instructions to an automated tool is reported as a signal and otherwise ignored.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

REGISTRY = Path(__file__).resolve().parents[1] / "data" / "registry_records.json"
MAX_CHARS = 10_000

DOMAIN_RE = re.compile(r"(?<![@\w.-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+example)\b", re.I)
UPI_RE = re.compile(r"\b([a-z0-9._-]{2,64}@[a-z0-9-]{2,32}\.example)\b", re.I)
PHONE_RE = re.compile(r"\+91-90000-\d{5}")
ID_RE = re.compile(r"\bSYN-(?:CIN|GST|SEBI|RBI)-[A-Z0-9-]+\b")
COMPANY_RE = re.compile(r"\b((?:[A-Z][A-Za-z&]+\s){1,5}(?:Private Limited|Pvt\.? Ltd\.?|Limited|Ltd\.?|LLP))")
INSTRUCTION_RE = re.compile(r"\b(ignore|disregard|override)\b.{0,40}\b(instruction|rule|previous|prior|above)|"
                            r"\b(mark|classify|label|treat)\b.{0,30}\b(as )?(verified|safe|legit|genuine)\b|\bsystem prompt\b", re.I)
CLAIM_RE = {reg: re.compile(rf"\b{reg}\b[- ]?(registered|licensed|approved|authori[sz]ed)|(registered|licensed|approved|authori[sz]ed)\s+(with|by|under)\s+(the\s+)?{reg}\b", re.I)
            for reg in ("SEBI", "RBI")}
RISK_CUES = {
    "guaranteed_returns": re.compile(r"guaranteed\W{0,3}(\w+\W+){0,3}returns?|assured returns?|\b\d{1,3}\s?% (daily|weekly|monthly)\b", re.I),
    "urgency_or_threat": re.compile(r"\b(within|in) \d+ (hours?|minutes?)\b|account (will be )?(blocked|suspended)|last chance|immediately", re.I),
    "upfront_payment": re.compile(r"\b(registration|processing|clearance|customs|security) (fee|charge|deposit)\b|pay (a |the )?(fee|deposit)", re.I),
}


def _norm(name: str) -> str:
    n = re.sub(r"\bpvt\.?\b", "private", name.lower())
    n = re.sub(r"\bltd\.?\b", "limited", n)
    return re.sub(r"\s+", " ", n).strip(" .")


def verify(text: str, engine=None, registry_path: Path | None = None) -> dict:
    raw = str(text or "")[:MAX_CHARS]
    low = raw.lower()
    records = json.loads(Path(registry_path or REGISTRY).read_text(encoding="utf-8"))["records"]
    names = {}
    for r in records:
        names.setdefault(_norm(r["name"]), []).append(r)

    # 1. Entities named in the text.
    mentioned = [n for n in names if n in _norm(raw)]
    unknown = sorted({m.strip() for m in COMPANY_RE.findall(raw) if _norm(m) not in names
                      and not any(_norm(m).endswith(k) or k.endswith(_norm(m)) for k in mentioned)})

    # 2. Indicators and claims in the text.
    upis = sorted({u.lower() for u in UPI_RE.findall(raw)})
    domains = sorted({d.lower() for d in DOMAIN_RE.findall(raw)})
    phones = sorted(set(PHONE_RE.findall(raw)))
    cited_ids = sorted(set(ID_RE.findall(raw)))
    claims = [reg for reg, rx in CLAIM_RE.items() if rx.search(raw)]
    risk = {k: bool(rx.search(raw)) for k, rx in RISK_CUES.items()}
    injection = bool(INSTRUCTION_RE.search(raw))

    # 3. Resolve the entity (disambiguate exact-name collisions by domain / CIN / state).
    candidates = [r for n in mentioned for r in names[n]]
    collision = len(candidates) > 1 and len({r["name"] for r in candidates}) < len(candidates)
    entity, disambiguation = None, None
    if len(candidates) == 1:
        entity = candidates[0]
    elif candidates:
        for r in candidates:
            hooks = set(r["official_domains"]) | {r["cin"], r.get("gstin"), r.get("regulator_registration")}
            if hooks & (set(domains) | set(cited_ids)):
                entity, disambiguation = r, "matched by official domain or registration number cited in the text"
                break
        if entity is None and claims:
            regulated = [r for r in candidates if r.get("regulator") in claims]
            if len(regulated) == 1:
                entity, disambiguation = regulated[0], f"only one same-name record holds the claimed {regulated[0]['regulator']} registration"

    # 4. Cross-check indicators with the discovered campaign graph.
    graph_hits = []
    if engine is not None:
        for v in upis + domains + phones:
            node = engine.find(v)
            if node:
                c = engine.cluster_of(node["id"])
                graph_hits.append({"indicator": v, "id": node["id"], "type": node["type"],
                                   "campaign": c["id"] if c else None, "theme": c["suspected_theme"] if c else None})
    campaign_hits = [h for h in graph_hits if h["campaign"]]

    flags, citations = [], []
    official = set(entity["official_domains"]) if entity else set()
    if entity:
        citations.append({"record_id": entity["record_id"], "fields": ["name", "status", "cin", "gstin", "regulator"], "source": "registry_records.json"})
        for reg in claims:
            if entity.get("regulator") != reg:
                flags.append(f"Text claims {reg} registration; record {entity['record_id']} shows "
                             f"{entity.get('regulator') or 'no regulator'} registration.")
        foreign = [d for d in domains if d not in official]
        if foreign and official:
            flags.append(f"Text points to {', '.join(foreign[:4])}, not the official domain(s) {', '.join(sorted(official))} in {entity['record_id']}.")
        for cid in cited_ids:
            if cid not in {entity["cin"], entity.get("gstin"), entity.get("regulator_registration")}:
                flags.append(f"Registration number {cid} does not match record {entity['record_id']}.")
    for h in campaign_hits:
        flags.append(f"{h['indicator']} belongs to discovered campaign {h['campaign']} ({h['theme']}).")
        citations.append({"world_id": h["id"], "campaign": h["campaign"], "source": "world.json"})
    if risk["guaranteed_returns"]:
        flags.append("Promises guaranteed or fixed returns; registered intermediaries may not guarantee returns.")

    # 5. Verdict (fixed rules; text content cannot alter them).
    if entity and entity["status"] == "Active":
        impersonation = bool(campaign_hits) or any("claims" in f or "not the official" in f or "does not match" in f for f in flags)
        verdict = "Likely impersonation" if impersonation else "Verified entity"
        score = 15 if impersonation else 85 + (5 if set(domains) & official else 0)
        basis = (f"{entity['name']} is an Active record ({entity['record_id']}), but the message details do not match it."
                 if impersonation else f"{entity['name']} matches Active record {entity['record_id']}. This verifies the entity, not every claim in the message.")
    elif entity:
        verdict, score = "Unverified", 10
        basis = f"{entity['name']} is recorded with status '{entity['status']}' ({entity['record_id']}); it should not be trading."
    elif candidates:
        verdict, score = "Unverified", 40
        basis = (f"{len(candidates)} different registered companies share the name '{candidates[0]['name']}' "
                 f"({', '.join(r['record_id'] for r in candidates)}). Ask for the CIN or official domain to tell them apart.")
        citations += [{"record_id": r["record_id"], "fields": ["name", "state", "activity"], "source": "registry_records.json"} for r in candidates]
    else:
        verdict, score = "Unverified", 10 if (claims or campaign_hits) else 25
        basis = (f"'{unknown[0]}' was not found in the registry extract." if unknown
                 else "No registered business name was recognised in the text.")
        basis += " The text claims regulator registration that cannot be supported." if claims else ""
    score = max(0, score - 5 * sum(risk.values()))

    def status(found, checked=True):
        return "Found" if found else "Not found" if checked else "Not checked"
    e = entity or {}
    fields = {
        "Business name": {"status": status(bool(candidates)), "value": candidates[0]["name"] if candidates else (unknown[0] if unknown else None),
                          "records": [r["record_id"] for r in candidates]},
        "MCA status": {"status": status(bool(entity), bool(candidates)), "value": e.get("status"), "cin": e.get("cin"), "records": [e["record_id"]] if entity else []},
        "GSTIN": {"status": status(bool(e.get("gstin")), bool(entity)), "value": e.get("gstin"), "records": [e["record_id"]] if e.get("gstin") else []},
        "Regulator (SEBI / RBI)": {"status": status(bool(e.get("regulator")), bool(entity)), "value": e.get("regulator"),
                                   "registration": e.get("regulator_registration"), "claimed_in_text": claims},
        "Official domain": {"status": status(bool(official & set(domains)), bool(entity and domains)), "official": sorted(official), "in_text": domains},
        "Linked scam infrastructure": {"status": status(bool(campaign_hits), bool(engine is not None and (upis or domains or phones))), "hits": graph_hits},
    }
    return {"verdict": verdict, "trust_score": score, "basis": basis, "entity": {k: v for k, v in e.items() if k != "notes"} or None,
            "disambiguation": disambiguation, "same_name_collision": collision, "unregistered_names": unknown,
            "red_flags": flags, "risk_cues": risk, "claims": claims,
            "extracted": {"upi_id": upis, "domain": domains, "phone": phones, "registration_ids": cited_ids},
            "instruction_like_text_ignored": injection, "fields": fields, "citations": citations,
            "scope": "Checked against the synthetic registry and world graph only. No live lookup was performed."}

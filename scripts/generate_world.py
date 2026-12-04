"""Create a deterministic, entirely synthetic scam-investigation world.

Outputs (all fictional):
  data/world.json             raw observations only: indicators and observed links.
                              No campaign labels, no confidences, neutral IDs.
  data/registry_records.json  fictional business registry extract.
  data/answer_key.json        ground truth, read only by app/evaluator.py.

Identifiers use reserved ranges only: RFC 2606 `.example` domains, RFC 5737
TEST-NET IPs, `.example` UPI handles and +91-90000-XXXXX test numbers.
"""
from __future__ import annotations

import hashlib
import json
import random
from datetime import date, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"
SEED = 20250101

CAMPAIGNS = [
    {"id": "camp_echallan", "name": "Fake E-Challan Payment Portal",
     "words": ["echallan-pay", "traffic-fine", "challan-settle", "vahan-fine-due"],
     "upi": "echallan.settle", "psp": ["okaxis", "okicici"], "tg": "echallan_helpdesk",
     "kit": "commodity", "start": date(2025, 1, 6)},
    {"id": "camp_kyc_pan", "name": "Fake Bank KYC / PAN Update",
     "words": ["sahyog-kyc-update", "pan-link-verify", "netbank-kyc", "sahyog-rekyc"],
     "upi": "kyc.verify", "psp": ["okhdfc", "oksbi"], "tg": "bank_kyc_support",
     "kit": "exclusive", "start": date(2025, 1, 20)},
    {"id": "camp_courier_customs", "name": "Fake India Post / Courier Customs Hold",
     "words": ["parcel-hold", "customs-duty-pay", "post-redelivery", "courier-clearance"],
     "upi": "customs.fee", "psp": ["okaxis", "okybl"], "tg": "parcel_tracking_desk",
     "kit": "commodity", "start": date(2025, 2, 3)},
    {"id": "camp_telegram_task", "name": "Prepaid Telegram Task / Part-Time Job Scam",
     "words": ["daily-task-earn", "parttime-job-pay", "like-and-earn", "task-reward-hub"],
     "upi": "taskpay.desk", "psp": ["okicici", "okybl"], "tg": "parttime_task_group",
     "kit": "exclusive", "start": date(2025, 2, 17)},
]

DOMAINS_PER_CAMPAIGN = 52
COUNTS = {"upi_id": 6, "cert_fingerprint": 4, "analytics_id": 3, "ip": 8, "phone": 4, "telegram_channel": 2}
# Scam domains deliberately left with weak links only: no method that respects
# weak-signal suppression can attribute them, so recall stays honest (< 1.0).
SLEEPERS = {"camp_telegram_task": 2, "camp_courier_customs": 1}
SHARED_HOST_IP = "198.51.100.10"
CDN_EDGE_IP = "203.0.113.250"
GENERIC_KIT = "kit_hash_generic_v1"


def generate() -> dict:
    rng = random.Random(SEED)
    DATA.mkdir(exist_ok=True)
    nodes: list[dict] = []
    edges: list[dict] = []
    labels: dict[str, str] = {}  # temporary key -> campaign id / benign_decoy
    used_values: set[str] = set()

    def node(kind: str, value: str, label: str, **attrs) -> dict:
        if value in used_values:
            raise ValueError(f"duplicate indicator value: {value}")
        used_values.add(value)
        record = {"key": f"k{len(nodes)}", "type": kind, "value": value, **attrs}
        nodes.append(record)
        labels[record["key"]] = label
        return record

    def link(a: dict, b: dict, relation: str, observed: date, source: str) -> None:
        edges.append({"source": a["key"], "target": b["key"], "relation": relation,
                      "observed": observed.isoformat(), "source_ref": source})

    ip_pool = [f"{net}.{h}" for net in ("192.0.2", "198.51.100", "203.0.113") for h in range(11, 250)]
    rng.shuffle(ip_pool)
    phone_pool = rng.sample(range(10000, 99999), 400)

    def hexid(*parts: object, n: int = 64) -> str:
        return hashlib.sha256("|".join(map(str, parts)).encode()).hexdigest()[:n]

    # Shared decoy infrastructure, created first so campaigns can touch it.
    shared_ip = node("ip", SHARED_HOST_IP, "benign_decoy", hosting="shared",
                     ptr="shared-web-07.budgethost.example", first_seen="2021-03-01")
    cdn_ip = node("ip", CDN_EDGE_IP, "benign_decoy", hosting="cdn",
                  ptr="edge-mum-2.fastedge-cdn.example", first_seen="2020-08-15")
    registrars = [node("registrar", name, "benign_decoy", iana_id=f"SYN-{9000 + i}")
                  for i, name in enumerate(["Lotus Domains Registrar (synthetic)", "Monsoon Names Registrar (synthetic)"])]
    generic_kit = node("phishing_kit_hash", GENERIC_KIT, "benign_decoy",
                       feed_sightings=412, note="Commodity kit sold widely; seen across unrelated operators.")

    campaign_domains: dict[str, list[dict]] = {}
    campaign_ips: dict[str, list[dict]] = {}
    for c in CAMPAIGNS:
        cid, start = c["id"], c["start"]
        window_end = start + timedelta(days=70)

        def day(lo: int = 0, hi: int = 70) -> date:
            return start + timedelta(days=rng.randint(lo, hi))

        attrs: dict[str, list[dict]] = {}
        attrs["upi_id"] = [node("upi_id", f"{c['upi']}{i:02d}@{rng.choice(c['psp'])}.example", cid,
                                first_seen=day(0, 50).isoformat()) for i in range(1, COUNTS["upi_id"] + 1)]
        attrs["cert_fingerprint"] = [node("cert_fingerprint", hexid(cid, "cert", i), cid, first_seen=day(0, 30).isoformat())
                                     for i in range(COUNTS["cert_fingerprint"])]
        attrs["analytics_id"] = [node("analytics_id", f"G-EX{hexid(cid, 'ga', i, n=8).upper()}", cid)
                                 for i in range(COUNTS["analytics_id"])]
        attrs["ip"] = [node("ip", ip_pool.pop(), cid, hosting="dedicated", first_seen=day(0, 40).isoformat())
                       for _ in range(COUNTS["ip"])]
        attrs["phone"] = [node("phone", f"+91-90000-{phone_pool.pop():05d}", cid) for _ in range(COUNTS["phone"])]
        attrs["telegram_channel"] = [node("telegram_channel", f"@syn_{c['tg']}_{i}", cid, first_seen=day(0, 20).isoformat())
                                     for i in range(1, COUNTS["telegram_channel"] + 1)]
        kit = (node("phishing_kit_hash", f"kit_hash_{hexid(cid, 'kit', n=16)}", cid, feed_sightings=rng.randint(1, 4))
               if c["kit"] == "exclusive" else generic_kit)
        campaign_ips[cid] = attrs["ip"]

        domains = []
        n_sleepers = SLEEPERS.get(cid, 0)
        for i in range(DOMAINS_PER_CAMPAIGN):
            seen = day(0, 60)
            name = f"{rng.choice(c['words'])}-{rng.randint(10, 999)}.example"
            while name in used_values:
                name = f"{rng.choice(c['words'])}-{rng.randint(10, 999)}.example"
            d = node("domain", name, cid, first_seen=seen.isoformat(), last_seen=min(window_end, seen + timedelta(days=rng.randint(5, 30))).isoformat())
            domains.append(d)
            src = f"crawl-{hexid(name, n=8)}"
            link(d, rng.choice(registrars), "registered_with", seen, f"whois-{hexid(name, 'w', n=8)}")
            if i < n_sleepers:  # weak links only: shared hosting + registrar
                link(d, shared_ip, "resolves_to", seen, f"pdns-{hexid(name, n=8)}")
                continue
            # Each scam domain carries at least one strong, operator-specific signal.
            strong = [("displays_upi", "upi_id", 0.8), ("serves_cert", "cert_fingerprint", 0.5), ("embeds_analytics_id", "analytics_id", 0.6)]
            hit = False
            for rel, kind, p in strong:
                if rng.random() < p:
                    link(d, rng.choice(attrs[kind]), rel, seen, src); hit = True
            if not hit:
                link(d, rng.choice(attrs["upi_id"]), "displays_upi", seen, src)
            if rng.random() < 0.7:
                link(d, kit, "uses_kit", seen, f"kitscan-{hexid(name, n=8)}")
            link(d, rng.choice(attrs["ip"]), "resolves_to", seen, f"pdns-{hexid(name, n=8)}")
            if rng.random() < 0.3:
                link(d, rng.choice(attrs["phone"]), "lists_phone", seen, src)
            if rng.random() < 0.25:
                link(d, rng.choice(attrs["telegram_channel"]), "promoted_by", seen, f"tgmon-{hexid(name, n=8)}")
            if rng.random() < 0.08:
                link(d, cdn_ip, "resolves_to", seen, f"pdns-{hexid(name, 'cdn', n=8)}")
        # Every attribute must be observed at least once; channels list a phone.
        for kind, items in attrs.items():
            for a in items:
                if not any(a["key"] in (e["source"], e["target"]) for e in edges):
                    link(rng.choice(domains[n_sleepers:]), a, {"upi_id": "displays_upi", "cert_fingerprint": "serves_cert",
                         "analytics_id": "embeds_analytics_id", "ip": "resolves_to", "phone": "lists_phone",
                         "telegram_channel": "promoted_by"}[kind], start, f"crawl-backfill-{hexid(a['value'], n=8)}")
        for tg in attrs["telegram_channel"]:
            link(tg, rng.choice(attrs["phone"]), "lists_phone", start, f"tgmon-{hexid(tg['value'], n=8)}")
        campaign_domains[cid] = domains

    # Decoy 1: shared hosting IP with 45 benign tenants and 2 scam domains.
    for cid in ("camp_echallan", "camp_courier_customs"):
        d = campaign_domains[cid][-1]
        link(d, shared_ip, "resolves_to", date.fromisoformat(d["first_seen"]), f"pdns-{hexid(d['value'], 'shared', n=8)}")
    for j in range(1, 46):
        site = node("domain", f"{rng.choice(['corner', 'sunrise', 'lakeview', 'heritage', 'greenleaf'])}-{rng.choice(['bakery', 'tailors', 'clinic', 'tutors', 'hardware', 'florist'])}-{j:02d}.example",
                    "benign_decoy", first_seen=f"20{rng.randint(18, 23)}-0{rng.randint(1, 9)}-1{rng.randint(0, 9)}")
        link(site, shared_ip, "resolves_to", date(2024, 11, 1), f"pdns-{hexid(site['value'], n=8)}")
        link(site, rng.choice(registrars), "registered_with", date(2024, 11, 1), f"whois-{hexid(site['value'], n=8)}")

    # Decoy 3: benign sites behind the same registrar and CDN edge node.
    for j in range(1, 13):
        site = node("domain", f"{rng.choice(['city', 'metro', 'apex', 'river'])}-{rng.choice(['school', 'pharmacy', 'cooperative', 'library'])}-{j:02d}.example",
                    "benign_decoy", first_seen="2022-06-01")
        link(site, cdn_ip, "resolves_to", date(2024, 12, 1), f"pdns-{hexid(site['value'], n=8)}")
        link(site, registrars[j % 2], "registered_with", date(2024, 12, 1), f"whois-{hexid(site['value'], n=8)}")

    # Decoy 4: recycled parked domains whose historical DNS overlaps campaign IPs.
    for j, cid in enumerate([c["id"] for c in CAMPAIGNS] * 2, 1):
        old = node("domain", f"old-offer-{j:02d}.example", "benign_decoy", first_seen="2016-04-01", status="parked",
                   history=[{"from": "2016-04-01", "to": "2021-09-30", "use": "small retail site (benign)"},
                            {"from": "2023-02-01", "to": None, "use": "parked page; re-registered"}])
        link(old, rng.choice(campaign_ips[cid]), "historical_dns", date(2020, 5, 1), f"pdns-hist-{hexid(old['value'], n=8)}")
        link(old, rng.choice(registrars), "registered_with", date(2023, 2, 1), f"whois-{hexid(old['value'], n=8)}")

    # Neutral IDs: per-type counters over a shuffled order, so an ID reveals nothing.
    order = nodes[:]
    rng.shuffle(order)
    prefix = {"domain": "dom", "ip": "ip", "upi_id": "upi", "cert_fingerprint": "cert", "analytics_id": "ga",
              "phone": "ph", "telegram_channel": "tg", "phishing_kit_hash": "kit", "registrar": "reg"}
    counters: dict[str, int] = {}
    key_to_id = {}
    for n in order:
        counters[n["type"]] = counters.get(n["type"], 0) + 1
        key_to_id[n["key"]] = f"{prefix[n['type']]}-{counters[n['type']]:03d}"
    world_nodes = sorted(({"id": key_to_id[n["key"]], **{k: v for k, v in n.items() if k != "key"}} for n in nodes), key=lambda n: n["id"])
    world_edges = [{"id": f"ev-{i:04d}", **e, "source": key_to_id[e["source"]], "target": key_to_id[e["target"]]}
                   for i, e in enumerate(edges, 1)]
    world = {"schema_version": 2, "generated": "synthetic-only; deterministic seed %d" % SEED,
             "notice": "All indicators are fictional and use reserved ranges. Raw observations only; no labels.",
             "nodes": world_nodes, "edges": world_edges}
    (DATA / "world.json").write_text(json.dumps(world, indent=1), encoding="utf-8")

    answer = {"description": "Ground truth for evaluation only. Read solely by app/evaluator.py.",
              "campaigns": {c["id"]: c["name"] for c in CAMPAIGNS},
              "labels": {key_to_id[k]: v for k, v in sorted(labels.items(), key=lambda kv: key_to_id[kv[0]])}}
    (DATA / "answer_key.json").write_text(json.dumps(answer, indent=1), encoding="utf-8")

    registry = build_registry()
    (DATA / "registry_records.json").write_text(json.dumps(registry, indent=1), encoding="utf-8")
    print(f"Generated {len(world_nodes)} indicators, {len(world_edges)} observations, "
          f"{len(registry['records'])} registry records.")
    return world


def build_registry() -> dict:
    """Fictional registry extract. IDs carry a SYN- prefix so they cannot be mistaken for real ones."""
    def rec(i, name, status, state, inc, regulator=None, reg_no=None, domains=(), activity="", notes=""):
        return {"record_id": f"REG-{i:03d}", "name": name, "status": status, "registry": "MCA (synthetic)",
                "cin": f"SYN-CIN-{state}-{inc[:4]}-{i:04d}", "gstin": None if status == "Strike Off" else f"SYN-GST-{state}-{i:04d}",
                "state": state, "incorporated": inc, "activity": activity,
                "regulator": regulator, "regulator_registration": reg_no, "official_domains": list(domains), "notes": notes}
    records = [
        rec(1, "Dharma Securities Limited", "Active", "MH", "2009-07-14", "SEBI", "SYN-SEBI-INZ-000417",
            ["dharmasecurities.example"], "Stock broking", "Genuine SEBI-registered broker."),
        rec(2, "Dharma Securities Limited", "Active", "TN", "2016-02-02", None, None,
            ["dharma-print.example"], "Printing of security labels",
            "Unrelated legitimate company with the exact same name; not a market intermediary."),
        rec(3, "Sahyog Bank Limited", "Active", "KA", "1998-11-30", "RBI", "SYN-RBI-BANK-0112",
            ["sahyogbank.example"], "Scheduled commercial bank",
            "Genuine bank; its name is used by the fake KYC / PAN update campaign."),
        rec(4, "Sahyadri Textiles Private Limited", "Strike Off", "GJ", "2004-05-21", None, None,
            [], "Textile manufacturing", "Struck off the register; not permitted to trade."),
        rec(5, "Narmada Payments Limited", "Active", "MH", "2017-03-09", "RBI", "SYN-RBI-PA-0031",
            ["narmadapay.example"], "Payment aggregator"),
        rec(6, "Blue Banyan Foods Private Limited", "Active", "DL", "2015-08-19", None, None, ["bluebanyan.example"], "Packaged foods"),
        rec(7, "Kaveri Solar Systems Limited", "Active", "TN", "2012-01-27", None, None, ["kaverisolar.example"], "Solar installation"),
        rec(8, "Indus Learning Services Private Limited", "Active", "UP", "2019-06-03", None, None, ["induslearning.example"], "Education services"),
        rec(9, "Pioneer Micro Credit Private Limited", "Active", "WB", "2011-10-10", "RBI", "SYN-RBI-NBFC-0458",
            ["pioneermicro.example"], "Microfinance (NBFC)"),
        rec(10, "Eastern Parcel Network Limited", "Active", "OD", "2013-04-22", None, None, ["easternparcel.example"],
            "Courier and logistics", "Courier brand; generic courier-fee scam pages do not cite its domain."),
        rec(11, "Marigold Healthcare Private Limited", "Active", "RJ", "2018-12-12", None, None, ["marigoldhealth.example"], "Clinics"),
        rec(12, "Konark Wealth Advisors Private Limited", "Active", "OD", "2020-09-01", "SEBI", "SYN-SEBI-INA-000902",
            ["konarkwealth.example"], "Investment advisory"),
    ]
    return {"source": "Synthetic registry extract. No live lookup. Absent entities (e.g. 'Bharat Guaranteed Returns Limited') are intentionally not listed.",
            "records": records}


if __name__ == "__main__":
    generate()

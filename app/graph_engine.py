"""Explainable offline pivots and unsupervised campaign discovery.

Inputs: data/world.json only (raw observations, no labels). This module never
imports the evaluator and never opens the ground-truth file.
Every signal class and confidence is derived here from observed evidence.
"""
from __future__ import annotations

import copy
import hashlib
import heapq
import json
import math
import re
import threading
import time
from collections import Counter, defaultdict
from pathlib import Path

import networkx as nx

ROOT = Path(__file__).resolve().parents[1]
WORLD_PATH = ROOT / "data" / "world.json"

TRAVERSE_MIN = 0.25          # links at or below this confidence are never expanded
SHARED_HOST_MIN_TENANTS = 20  # an IP serving this many domains is treated as shared hosting
COMMODITY_KIT_SIGHTINGS = 25  # a kit seen this often in feeds is commodity, not operator-specific

# signal -> (confidence, strength, plain-English rationale)
SIGNALS = {
    "shared_upi": (0.95, "strong", "a UPI payment handle is controlled by whoever collects the money"),
    "shared_cert_fingerprint": (0.97, "strong", "the same TLS certificate means the same key holder deployed both"),
    "shared_analytics_id": (0.92, "strong", "an analytics account ID is tied to a single operator's dashboard"),
    "exclusive_kit_hash": (0.88, "strong", "this phishing-kit build is rare in feeds, so reuse points to one operator"),
    "shared_telegram_channel": (0.82, "medium", "the same promotion channel drives traffic to both"),
    "shared_phone": (0.80, "medium", "the same contact number is listed on both"),
    "dedicated_hosting_ip": (0.72, "medium", "a low-tenancy IP usually serves a single operator"),
    "shared_hosting_ip": (0.20, "weak", "shared hosting serves many unrelated tenants"),
    "shared_cdn_edge": (0.18, "weak", "a CDN edge node fronts thousands of unrelated sites"),
    "commodity_kit_hash": (0.15, "weak", "this kit is sold widely and reused by unrelated operators"),
    "historical_record": (0.12, "weak", "a past DNS record from a previous owner says nothing about today's operator"),
    "same_registrar": (0.10, "weak", "a registrar serves millions of unrelated customers"),
}

RAW_RELATIONS = {"displays_upi", "serves_cert", "embeds_analytics_id", "uses_kit", "resolves_to",
                 "lists_phone", "promoted_by", "registered_with", "historical_dns", "analyst_link"}

THEMES = [
    ("Fake E-Challan Payment Portal", ("challan", "traffic", "fine", "vahan")),
    ("Fake Bank KYC / PAN Update", ("kyc", "pan-link", "netbank", "bank")),
    ("Fake India Post / Courier Customs Hold", ("parcel", "customs", "courier", "redelivery", "post-")),
    ("Prepaid Telegram Task / Part-Time Job Scam", ("task", "job", "earn", "reward", "parttime")),
]

# Validators for live ingestion: synthetic, reserved formats only.
VALIDATORS = {
    "domain": re.compile(r"(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+example"),
    "ip": re.compile(r"(?:192\.0\.2|198\.51\.100|203\.0\.113)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)"),
    "upi_id": re.compile(r"[a-z0-9._-]{2,64}@[a-z0-9-]{2,32}\.example"),
    "phone": re.compile(r"\+91-90000-\d{5}"),
    "cert_fingerprint": re.compile(r"[0-9a-f]{64}"),
    "phishing_kit_hash": re.compile(r"kit_hash_[a-z0-9_]{4,64}"),
    "analytics_id": re.compile(r"G-EX[0-9A-Z]{4,16}"),
    "telegram_channel": re.compile(r"@syn_[a-z0-9_]{3,64}"),
}
TYPE_FOR_RELATION = {"displays_upi": "upi_id", "serves_cert": "cert_fingerprint", "embeds_analytics_id": "analytics_id",
                     "uses_kit": "phishing_kit_hash", "resolves_to": "ip", "lists_phone": "phone",
                     "promoted_by": "telegram_channel", "historical_dns": "ip"}


class GraphEngine:
    def __init__(self, path: Path | None = None):
        self.path = Path(path or WORLD_PATH)
        self._lock = threading.RLock()
        world = json.loads(self.path.read_text(encoding="utf-8"))
        self.nodes: dict[str, dict] = {n["id"]: n for n in world["nodes"]}
        self.edges: list[dict] = list(world["edges"])
        self.by_value = {n["value"].lower(): n["id"] for n in self.nodes.values()}
        self._reindex()  # live ingestion is in-memory only; restart returns to the generated world

    # ------------------------------------------------------------------ index
    def _reindex(self) -> None:
        self.adj: dict[str, list[dict]] = defaultdict(list)
        for e in self.edges:
            self.adj[e["source"]].append(e)
            self.adj[e["target"]].append(e)
        self._classified = {e["id"]: self._classify(e) for e in self.edges}
        self._clusters = None

    def _domain_degree(self, nid: str) -> int:
        return sum(1 for e in self.adj[nid] if e["relation"] == "resolves_to")

    def _classify(self, e: dict) -> dict:
        rel = e["relation"]
        a, b = self.nodes[e["source"]], self.nodes[e["target"]]
        other = b if a["type"] == "domain" else a
        if rel == "displays_upi": sig = "shared_upi"
        elif rel == "serves_cert": sig = "shared_cert_fingerprint"
        elif rel == "embeds_analytics_id": sig = "shared_analytics_id"
        elif rel == "lists_phone": sig = "shared_phone"
        elif rel == "promoted_by": sig = "shared_telegram_channel"
        elif rel == "registered_with": sig = "same_registrar"
        elif rel == "historical_dns": sig = "historical_record"
        elif rel == "uses_kit":
            sig = "commodity_kit_hash" if other.get("feed_sightings", 0) >= COMMODITY_KIT_SIGHTINGS else "exclusive_kit_hash"
        elif rel == "resolves_to":
            hosting = other.get("hosting")
            if hosting == "cdn": sig = "shared_cdn_edge"
            elif hosting == "shared" or self._domain_degree(other["id"]) >= SHARED_HOST_MIN_TENANTS: sig = "shared_hosting_ip"
            else: sig = "dedicated_hosting_ip"
        elif rel == "analyst_link":
            conf = float(e.get("confidence", 0.5))
            return {"signal": "analyst_link", "confidence": conf, "strength": "strong" if conf >= .85 else "medium" if conf > TRAVERSE_MIN else "weak",
                    "reason": f"An analyst linked {a['value']} and {b['value']}: {e.get('note') or 'no note supplied'}."}
        else:
            return {"signal": rel, "confidence": 0.0, "strength": "weak", "reason": "Unknown relation; not used."}
        conf, strength, why = SIGNALS[sig]
        reason = f"{a['value']} and {b['value']} are linked by {sig.replace('_', ' ')}: {why}."
        if sig == "shared_hosting_ip":
            reason += f" This IP serves {self._domain_degree(other['id'])} domains, so it is shown but not followed."
        return {"signal": sig, "confidence": conf, "strength": strength, "reason": reason}

    def link(self, e: dict) -> dict:
        c = self._classified[e["id"]]
        return {"id": e["id"], "source": e["source"], "target": e["target"], "relation": e["relation"],
                "signal": c["signal"], "strength": c["strength"], "confidence": c["confidence"], "reason": c["reason"],
                "evidence": {"source_ref": e.get("source_ref"), "observed": e.get("observed"), "citation": f"world.json#{e['id']}"}}

    def traversable(self, e: dict) -> bool:
        return self._classified[e["id"]]["confidence"] > TRAVERSE_MIN

    def find(self, seed: str) -> dict | None:
        s = str(seed or "").strip()
        if s in self.nodes: return self.nodes[s]
        nid = self.by_value.get(s.lower())
        return self.nodes[nid] if nid else None

    # ------------------------------------------------------------------ Part A
    def pivot(self, seed: str, max_hops: int = 6) -> dict:
        t0 = time.perf_counter()
        with self._lock:
            start = self.find(seed)
            if not start:
                return {"seed": seed, "found": False, "nodes": [], "edges": [], "pruned": [], "elapsed_ms": 0,
                        "summary": "No matching indicator exists in the offline synthetic world.",
                        "trace": [{"step": 1, "decision": "seed_not_found", "reason": "No matching indicator exists in the offline synthetic world."}]}
            # Best-path search: path confidence is the product of link confidences.
            best = {start["id"]: (1.0, 0, None)}
            heap = [(-1.0, 0, start["id"])]
            done, trace, order = set(), [], []
            pruned: dict[tuple, dict] = {}
            while heap:
                negc, hops, cur = heapq.heappop(heap)
                if cur in done: continue
                done.add(cur); order.append(cur)
                via = best[cur][2]
                if via is not None:
                    lk = self.link(via)
                    frm = via["source"] if via["target"] == cur else via["target"]
                    trace.append({"step": len(trace) + 1, "decision": "included", "hop": hops, "from": frm, "to": cur,
                                  "from_value": self.nodes[frm]["value"], "to_value": self.nodes[cur]["value"],
                                  "signal": lk["signal"], "confidence": lk["confidence"], "path_confidence": round(-negc, 3),
                                  "reason": lk["reason"], "citation": lk["evidence"]["citation"]})
                for e in self.adj[cur]:
                    other = e["target"] if e["source"] == cur else e["source"]
                    if not self.traversable(e):
                        key = (self._classified[e["id"]]["signal"], other)
                        if other not in done and key not in pruned:
                            pruned[key] = {"node": self.nodes[other], "signal": key[0], "confidence": self._classified[e["id"]]["confidence"],
                                           "reason": self._classified[e["id"]]["reason"], "from": [], "edge_ids": []}
                        if key in pruned:
                            pruned[key]["from"].append(cur); pruned[key]["edge_ids"].append(e["id"])
                        continue
                    if hops + 1 > max_hops: continue
                    c = -negc * self._classified[e["id"]]["confidence"]
                    if other not in done and c > best.get(other, (0,))[0]:
                        best[other] = (c, hops + 1, e)
                        heapq.heappush(heap, (-c, hops + 1, other))
            visited = set(order)
            pruned_list = [p for p in pruned.values() if p["node"]["id"] not in visited]
            for p in sorted(pruned_list, key=lambda p: (p["signal"], p["node"]["value"])):
                trace.append({"step": len(trace) + 1, "decision": "pruned_weak_edge", "to": p["node"]["id"], "to_value": p["node"]["value"],
                              "signal": p["signal"], "confidence": p["confidence"], "links": len(p["from"]),
                              "reason": f"{p['signal'].replace('_', ' ')} ({p['confidence']}) from {len(p['from'])} indicator(s) to {p['node']['value']}: "
                                        f"{SIGNALS.get(p['signal'], (0, 0, 'weak evidence'))[2]}. Not expanded."})
            nodes = [{**self.nodes[i], "path_confidence": round(best[i][0], 3), "hops": best[i][1]} for i in order]
            edges = [self.link(e) for e in self.edges if e["source"] in visited and e["target"] in visited and self.traversable(e)]
            counts = Counter(n["type"] for n in nodes)
            summary = (f"Seed {start['value']} ({start['type']}) connects to {len(nodes) - 1} indicators through "
                       f"{len(edges)} strong/medium links" + (f"; {len(pruned_list)} weak clue(s) were shown but not followed." if pruned_list else "."))
            if len(nodes) == 1 and pruned_list:
                summary = (f"Seed {start['value']} has only weak links ({', '.join(sorted({p['signal'] for p in pruned_list}))}). "
                           "No campaign attribution is made from weak evidence alone.")
            return {"seed": start["id"], "seed_value": start["value"], "found": True, "summary": summary,
                    "type_counts": dict(counts), "nodes": nodes, "edges": edges,
                    "pruned": [{"node": p["node"], "signal": p["signal"], "confidence": p["confidence"], "links": len(p["from"]),
                                "from": p["from"][:20], "edge_ids": p["edge_ids"][:20], "reason": p["reason"]} for p in pruned_list],
                    "trace": trace, "elapsed_ms": round((time.perf_counter() - t0) * 1000, 2)}

    # ------------------------------------------------------------------ Part B
    def clusters(self) -> list[dict]:
        with self._lock:
            if self._clusters is None:
                self._clusters = self._compute_clusters()
            return copy.deepcopy(self._clusters)

    def _compute_clusters(self) -> list[dict]:
        g = nx.Graph()
        g.add_nodes_from(self.nodes)
        for e in self.edges:
            if self.traversable(e):
                g.add_edge(e["source"], e["target"])
        found = []
        for comp in nx.connected_components(g):
            ids = sorted(comp)
            types = Counter(self.nodes[i]["type"] for i in ids)
            has_operator_anchor = any(types[t] for t in ("upi_id", "cert_fingerprint", "analytics_id")) or any(
                self._classified[e["id"]]["signal"] == "exclusive_kit_hash" for i in ids for e in self.adj[i])
            if len(ids) >= 5 and types["domain"] >= 2 and has_operator_anchor:
                found.append(ids)
        found.sort(key=lambda ids: (min(self.nodes[i].get("first_seen") or "9999" for i in ids), ids[0]))
        return [self._profile(f"cluster-{k:02d}", ids) for k, ids in enumerate(found, 1)]

    def _profile(self, cid: str, ids: list[str]) -> dict:
        idset = set(ids)
        ns = [self.nodes[i] for i in ids]
        inner = [e for i in ids for e in self.adj[i] if e["source"] in idset and e["target"] in idset and e["source"] == i]
        degree = Counter()
        for e in inner:
            if self._classified[e["id"]]["strength"] == "strong":
                degree[e["source"]] += 1; degree[e["target"]] += 1
        def top(kind, k=6):
            items = sorted((n for n in ns if n["type"] == kind), key=lambda n: (-degree[n["id"]], n["value"]))
            return [{"id": n["id"], "value": n["value"], "links": degree[n["id"]]} for n in items[:k]]
        text = " ".join(n["value"] for n in ns if n["type"] in ("domain", "telegram_channel"))
        scores = [(sum(text.count(w) for w in words), theme) for theme, words in THEMES]
        total = sum(s for s, _ in scores) or 1
        best_score, theme = max(scores)
        domains = [n for n in ns if n["type"] == "domain"]
        with_strong = sum(1 for d in domains if any(self._classified[e["id"]]["strength"] == "strong" for e in self.adj[d["id"]]))
        strong_conf = [self._classified[e["id"]]["confidence"] for e in inner if self._classified[e["id"]]["strength"] == "strong"]
        confidence = round(min(0.98, (sum(strong_conf) / len(strong_conf) if strong_conf else .5) * (with_strong / max(1, len(domains)))), 3)
        dates = sorted(d for n in ns for d in (n.get("first_seen"), n.get("last_seen")) if d)
        kits = sorted({self.nodes[o]["value"] for i in ids for e in self.adj[i] for o in (e["source"], e["target"])
                       if self.nodes[o]["type"] == "phishing_kit_hash"})
        return {"id": cid, "suspected_theme": theme if best_score else "Unclassified infrastructure",
                "theme_basis": f"{best_score} keyword hits in domain and channel names ({round(100 * best_score / total)}% of themed hits)",
                "indicator_count": len(ids), "type_counts": dict(Counter(n["type"] for n in ns)),
                "anchors": {"upi_id": top("upi_id"), "domain": top("domain", 8), "cert_fingerprint": top("cert_fingerprint"),
                            "analytics_id": top("analytics_id"), "telegram_channel": top("telegram_channel"), "phone": top("phone")},
                "kit_hashes": kits, "active_window": {"first_seen": dates[0] if dates else None, "last_seen": dates[-1] if dates else None},
                "confidence": confidence,
                "confidence_basis": f"{with_strong}/{len(domains)} domains carry a strong operator signal; mean strong-link confidence "
                                    f"{round(sum(strong_conf) / len(strong_conf), 3) if strong_conf else 'n/a'}",
                "indicators": ids}

    def cluster_of(self, nid: str) -> dict | None:
        return next((c for c in self.clusters() if nid in c["indicators"]), None)

    # ------------------------------------------------------------------ ingest
    def ingest(self, records: list[dict]) -> dict:
        """Add synthetic indicators/links atomically: all records apply, or none do."""
        if not isinstance(records, list) or not records:
            raise ValueError("records must be a non-empty list")
        if len(records) > 500:
            raise ValueError("at most 500 records per call")
        with self._lock:
            nodes, edges, by_value = dict(self.nodes), list(self.edges), dict(self.by_value)
            added_nodes, added_edges = [], []
            for r in records:
                if not isinstance(r, dict): raise ValueError("each record must be an object")
                kind = str(r.get("type", "")).strip()
                value = str(r.get("value", "")).strip()
                if kind not in VALIDATORS: raise ValueError(f"Unsupported indicator type: {kind!r}")
                value = value.upper() if kind == "analytics_id" else value.lower()
                if not VALIDATORS[kind].fullmatch(value):
                    raise ValueError(f"{value!r} is not a valid synthetic {kind} (reserved .example / TEST-NET / +91-90000 formats only)")
                nid = by_value.get(value.lower())
                if nid is None:
                    nid = str(r.get("id") or f"new-{kind[:4]}-{hashlib.sha256(value.encode()).hexdigest()[:8]}")
                    if not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", nid): raise ValueError("id must be a simple token")
                    if nid in nodes: raise ValueError(f"Indicator id already exists: {nid}")
                    nodes[nid] = {"id": nid, "type": kind, "value": value, "origin": "analyst_ingest",
                                  "first_seen": r.get("first_seen") if isinstance(r.get("first_seen"), str) else None}
                    by_value[value.lower()] = nid; added_nodes.append(nid)
                rel_to = r.get("related_to")
                if rel_to:
                    anchor = nodes.get(rel_to) or (nodes.get(by_value.get(str(rel_to).lower(), "")))
                    if not anchor: raise ValueError(f"related_to indicator not found: {rel_to}")
                    relation = r.get("relation") or "analyst_link"
                    if relation not in RAW_RELATIONS: raise ValueError(f"Unsupported relation: {relation}")
                    e = {"id": f"ev-new-{len(edges) + 1:04d}", "source": nid, "target": anchor["id"], "relation": relation,
                         "observed": r.get("observed"), "source_ref": "analyst_ingest", "note": str(r.get("note", ""))[:200]}
                    if relation == "analyst_link":
                        conf = float(r.get("confidence", 0.5))
                        if not math.isfinite(conf) or not 0 <= conf <= 1: raise ValueError("confidence must be between 0.0 and 1.0")
                        e["confidence"] = conf
                    else:
                        want = TYPE_FOR_RELATION.get(relation, "registrar")
                        pair = sorted([nodes[nid]["type"], anchor["type"]])
                        if pair != sorted(["domain", want]) and not (relation == "lists_phone" and pair == ["phone", "telegram_channel"]):
                            raise ValueError(f"relation {relation} must link a domain to a {want}")
                        if nodes[nid]["type"] != "domain":  # store as domain -> attribute like the world file
                            e["source"], e["target"] = e["target"], e["source"]
                    edges.append(e); added_edges.append(e["id"])
            self.nodes, self.edges, self.by_value = nodes, edges, by_value
            self._reindex()
            return {"added_nodes": added_nodes, "added_edges": added_edges, "nodes": len(self.nodes), "edges": len(self.edges)}

    def stats(self) -> dict:
        return {"nodes": len(self.nodes), "edges": len(self.edges), "types": dict(Counter(n["type"] for n in self.nodes.values()))}

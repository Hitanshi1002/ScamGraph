"""FastAPI app: Parts A-D over the offline synthetic dataset."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .case_file import CaseNotFound, build_case, render_pdf
from .evaluator import evaluate
from .graph_engine import GraphEngine
from .kundli import verify

ROOT = Path(__file__).resolve().parents[1]
app = FastAPI(title="Scam Graph Investigator", version="2.0",
              description="Offline infrastructure pivots, campaign unmasking, case files and business checks on synthetic data.")
engine = GraphEngine()
app.mount("/static", StaticFiles(directory=ROOT / "static"), name="static")


class PivotRequest(BaseModel):
    seed: str = Field(..., max_length=300)


class IngestRequest(BaseModel):
    records: list[dict] = Field(..., max_length=500)


class CaseFileRequest(BaseModel):
    seed: str | None = Field(None, max_length=300)
    campaign_id: str | None = Field(None, max_length=40)
    format: Literal["json", "pdf"] = "json"


class KundliRequest(BaseModel):
    text: str = Field(..., max_length=10_000)


@app.get("/", include_in_schema=False)
def home():
    return FileResponse(ROOT / "static" / "index.html")


@app.get("/api/health")
def health():
    return {"status": "ok", "offline": True, **engine.stats()}


@app.get("/api/samples")
def samples():
    """Demo seeds derived from engine output (never from the answer key)."""
    clusters = engine.clusters()
    nodes = engine.nodes.values()
    pick = lambda pred: next((n["value"] for n in sorted(nodes, key=lambda n: n["id"]) if pred(n)), None)
    return {
        "campaign_seeds": [{"cluster": c["id"], "theme": c["suspected_theme"], "domain": c["anchors"]["domain"][0]["value"],
                            "upi_id": c["anchors"]["upi_id"][0]["value"] if c["anchors"]["upi_id"] else None} for c in clusters],
        "decoys": {"shared_hosting_ip": pick(lambda n: n["type"] == "ip" and n.get("hosting") == "shared"),
                   "cdn_edge_ip": pick(lambda n: n["type"] == "ip" and n.get("hosting") == "cdn"),
                   "recycled_domain": pick(lambda n: n.get("status") == "parked"),
                   "commodity_kit": pick(lambda n: n["type"] == "phishing_kit_hash" and n.get("feed_sightings", 0) >= 25)},
    }


@app.post("/api/pivot")
def pivot(req: PivotRequest):
    return engine.pivot(req.seed)


@app.post("/api/ingest")
def ingest(req: IngestRequest):
    try:
        result = engine.ingest(req.records)
    except (ValueError, TypeError, KeyError) as exc:
        raise HTTPException(400, str(exc))
    return {**result, "note": "Added to the in-memory graph only; restart returns to the generated world."}


@app.get("/api/campaigns")
def campaigns():
    clusters = engine.clusters()
    return {"campaigns": clusters, "metrics": evaluate(clusters)}


def _case_response(seed, campaign_id, fmt):
    if not seed and not campaign_id:
        raise HTTPException(400, "Provide seed or campaign_id")
    try:
        case = build_case(engine, seed=seed, campaign_id=campaign_id)
    except CaseNotFound as exc:
        raise HTTPException(404, str(exc))
    if fmt == "pdf":
        try:
            data = render_pdf(case)
        except RuntimeError as exc:
            raise HTTPException(503, str(exc))
        return Response(data, media_type="application/pdf",
                        headers={"Content-Disposition": f'attachment; filename="{case["case_id"]}.pdf"'})
    return case


@app.post("/api/case-file")
def case_file(req: CaseFileRequest):
    return _case_response(req.seed, req.campaign_id, req.format)


@app.get("/api/case-file")
def case_file_download(seed: str | None = Query(None, max_length=300), campaign_id: str | None = Query(None, max_length=40),
                       format: Literal["json", "pdf"] = "json"):
    result = _case_response(seed, campaign_id, format)
    if format == "json":
        return Response(json.dumps(result, indent=2), media_type="application/json",
                        headers={"Content-Disposition": f'attachment; filename="{result["case_id"]}.json"'})
    return result


@app.post("/api/kundli")
def kundli(req: KundliRequest):
    return verify(req.text, engine=engine)

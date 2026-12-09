"""SCSGate SBOM Service — хранение SBOM (SPDX/CycloneDX) и дифф состава пакетов."""
import json
import os

import psycopg
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

DSN = os.environ.get("SCSGATE_DSN", "postgresql://scsgate:scsgate@postgres:5432/scsgate")

app = FastAPI(title="SCSGate SBOM Service", version="1.0.0")


def conn():
    return psycopg.connect(DSN)


@app.on_event("startup")
def init_schema():
    with conn() as c:
        c.execute(
            """CREATE TABLE IF NOT EXISTS sboms (
                 digest TEXT PRIMARY KEY,
                 sbom JSONB NOT NULL,
                 packages INT NOT NULL,
                 created_at TIMESTAMPTZ DEFAULT now())"""
        )


class SbomIn(BaseModel):
    digest: str
    sbom: dict


def _packages(sbom: dict) -> set:
    """Извлекает множество пакетов из SPDX 2.x или CycloneDX JSON."""
    out = set()
    for pkg in sbom.get("packages", []):
        name = pkg.get("name")
        ver = pkg.get("versionInfo") or ""
        if name:
            out.add(f"{name}@{ver}")
    for comp in sbom.get("components", []):
        name = comp.get("name")
        ver = comp.get("version") or ""
        if name:
            out.add(f"{name}@{ver}")
    return out


@app.get("/healthz")
def healthz():
    return {"status": "ok", "service": "sbom-service"}


@app.post("/sbom")
def put_sbom(item: SbomIn):
    pkgs = _packages(item.sbom)
    with conn() as c:
        c.execute(
            """INSERT INTO sboms (digest, sbom, packages) VALUES (%s, %s, %s)
               ON CONFLICT (digest) DO UPDATE SET sbom = EXCLUDED.sbom,
                 packages = EXCLUDED.packages""",
            (item.digest, json.dumps(item.sbom), len(pkgs)),
        )
    return {"digest": item.digest, "packages": len(pkgs)}


@app.get("/sbom/{digest}")
def get_sbom(digest: str):
    with conn() as c:
        row = c.execute(
            "SELECT digest, sbom, packages, created_at FROM sboms WHERE digest = %s", (digest,)
        ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="sbom not found")
    return {"digest": row[0], "sbom": row[1], "packages": row[2], "created_at": row[3].isoformat()}


@app.get("/diff/{digest_a}/{digest_b}")
def diff(digest_a: str, digest_b: str):
    with conn() as c:
        rows = c.execute(
            "SELECT digest, sbom FROM sboms WHERE digest IN (%s, %s)", (digest_a, digest_b)
        ).fetchall()
    found = {r[0] for r in rows}
    missing = [d for d in (digest_a, digest_b) if d not in found]
    if missing:
        raise HTTPException(status_code=404, detail=f"sbom not found: {missing}")
    sb = {r[0]: _packages(r[1]) for r in rows}
    a, b = sb[digest_a], sb[digest_b]
    return {
        "added": sorted(b - a),
        "removed": sorted(a - b),
        "unchanged": len(a & b),
    }

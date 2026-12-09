"""SCSGGate Policy Engine — хранение и выдача политик приёмки артефактов."""
import json
import os

import psycopg
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

DSN = os.environ.get("SCSGATE_DSN", "postgresql://scsgate:scsgate@postgres:5432/scsgate")

app = FastAPI(title="SCSGate Policy Engine", version="1.0.0")


def conn():
    return psycopg.connect(DSN)


@app.on_event("startup")
def init_schema():
    with conn() as c:
        c.execute(
            """CREATE TABLE IF NOT EXISTS policies (
                 id SERIAL PRIMARY KEY,
                 project TEXT UNIQUE NOT NULL,
                 spec JSONB NOT NULL,
                 updated_at TIMESTAMPTZ DEFAULT now())"""
        )


class Policy(BaseModel):
    project: str
    max_critical: int = 0
    max_high: int = 2
    require_signature: bool = True
    require_sbom: bool = True


@app.get("/healthz")
def healthz():
    return {"status": "ok", "service": "policy-engine"}


@app.post("/policies")
def put_policy(p: Policy):
    spec = p.model_dump()
    with conn() as c:
        c.execute(
            """INSERT INTO policies (project, spec) VALUES (%s, %s)
               ON CONFLICT (project) DO UPDATE SET spec = EXCLUDED.spec,
                 updated_at = now()""",
            (p.project, json.dumps(spec)),
        )
    return spec


@app.get("/policies/{project}")
def get_policy(project: str):
    with conn() as c:
        row = c.execute("SELECT spec FROM policies WHERE project = %s", (project,)).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="policy not found")
    return row[0]

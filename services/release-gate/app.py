"""SCSGate Release Gate — агрегирует проверки и выносит вердикт по политике приёмки."""
import json
import os
import time

import httpx
import psycopg
from fastapi import FastAPI, HTTPException
from prometheus_client import Counter, Histogram
from prometheus_fastapi_instrumentator import Instrumentator
from pydantic import BaseModel

DSN = os.environ.get("SCSGATE_DSN", "postgresql://scsgate:scsgate@postgres:5432/scsgate")
POLICY_URL = os.environ.get("POLICY_URL", "http://policy-engine:8001")
VERIFY_URL = os.environ.get("VERIFY_URL", "http://verification-service:8003")
SBOM_URL = os.environ.get("SBOM_URL", "http://sbom-service:8002")

app = FastAPI(title="SCSGate Release Gate", version="1.0.0")
Instrumentator().instrument(app).expose(app, endpoint="/metrics")

VERDICTS = Counter("scsgate_verdicts_total", "Всего вердиктов", ["decision"])
BLOCKED = Counter("scsgate_blocked_total", "Блокировки артефактов", ["reason"])
DECISION_TIME = Histogram(
    "scsgate_decision_duration_seconds",
    "Латентность вынесения вердикта",
    buckets=(0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0),
)


def conn():
    return psycopg.connect(DSN)


@app.on_event("startup")
def init_schema():
    with conn() as c:
        c.execute(
            """CREATE TABLE IF NOT EXISTS verdicts (
                 id SERIAL PRIMARY KEY,
                 image TEXT,
                 digest TEXT NOT NULL,
                 repository TEXT NOT NULL,
                 pipeline_id TEXT,
                 commit_sha TEXT,
                 decision TEXT NOT NULL,
                 reasons JSONB NOT NULL DEFAULT '[]'::jsonb,
                 policy JSONB,
                 latency_ms INT,
                 created_at TIMESTAMPTZ DEFAULT now())"""
        )
        c.execute(
            """CREATE TABLE IF NOT EXISTS audit_events (
                 id SERIAL PRIMARY KEY,
                 event_type TEXT NOT NULL,
                 actor TEXT,
                 payload JSONB NOT NULL,
                 created_at TIMESTAMPTZ DEFAULT now())"""
        )


class VerdictRequest(BaseModel):
    image: str
    digest: str
    repository: str
    pipeline_id: str | None = None
    commit_sha: str | None = None


async def _audit(event_type: str, actor: str, payload: dict):
    try:
        with conn() as c:
            c.execute(
                "INSERT INTO audit_events (event_type, actor, payload) VALUES (%s, %s, %s)",
                (event_type, actor, json.dumps(payload)),
            )
    except Exception:
        pass


@app.get("/healthz")
def healthz():
    return {"status": "ok", "service": "release-gate"}


def decide(policy: dict | None, ver: dict | None) -> tuple[str, list[str]]:
    """Чистая функция политики приёмки: (decision, reasons) по данным проверок."""
    if policy is None:
        return "deny", ["policy: политика приёмки не задана"]
    if ver is None:
        return "deny", ["verification: артефакт не найден в реестре"]
    reasons = []
    if policy["require_signature"] and not ver["signed"]:
        reasons.append("signature: отсутствует cosign-подпись")
    if policy["require_sbom"] and not ver["sbom_present"]:
        reasons.append("sbom: SBOM не предоставлен")
    scan = ver["scan"]
    if scan["critical"] > policy["max_critical"]:
        reasons.append(f"cve: critical {scan['critical']} > {policy['max_critical']}")
    if scan["high"] > policy["max_high"]:
        reasons.append(f"cve: high {scan['high']} > {policy['max_high']}")
    return ("deny" if reasons else "allow"), reasons


@app.post("/verdict")
async def verdict(req: VerdictRequest):
    t0 = time.monotonic()

    async with httpx.AsyncClient(timeout=10) as client:
        pol_r = await client.get(f"{POLICY_URL}/policies/{req.repository.split('/')[0]}")
        if pol_r.status_code == 404:
            pol = None
        else:
            pol_r.raise_for_status()
            pol = pol_r.json()

        ver_r = await client.post(
            f"{VERIFY_URL}/verify",
            json={"digest": req.digest, "repository": req.repository},
        )
        if ver_r.status_code == 404:
            ver = None
        else:
            ver_r.raise_for_status()
            ver = ver_r.json()

    decision, reasons = decide(pol, ver)

    latency_ms = int((time.monotonic() - t0) * 1000)
    VERDICTS.labels(decision=decision).inc()
    for r in reasons:
        BLOCKED.labels(reason=r.split(":")[0]).inc()
    DECISION_TIME.observe(latency_ms / 1000)

    with conn() as c:
        c.execute(
            """INSERT INTO verdicts (image, digest, repository, pipeline_id, commit_sha,
                                     decision, reasons, policy, latency_ms)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)""",
            (req.image, req.digest, req.repository, req.pipeline_id, req.commit_sha,
             decision, json.dumps(reasons),
             json.dumps(pol) if pol else None, latency_ms),
        )

    await _audit("verdict", "release-gate", {
        "image": req.image, "digest": req.digest, "decision": decision,
        "reasons": reasons, "pipeline_id": req.pipeline_id,
    })

    return {"decision": decision, "reasons": reasons, "latency_ms": latency_ms,
            "digest": req.digest, "image": req.image}


@app.get("/verdict")
async def lookup(image: str):
    """Поиск последнего вердикта по ссылке образа — используется политикой Kyverno."""
    with conn() as c:
        row = c.execute(
            """SELECT decision, reasons FROM verdicts
               WHERE image = %s ORDER BY created_at DESC LIMIT 1""",
            (image,),
        ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="verdict not found")
    return {"decision": row[0], "reasons": row[1]}

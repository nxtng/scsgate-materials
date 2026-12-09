"""SCSGate Verification Service — проверка подписи, скана и SBOM через Harbor API."""
import os

import httpx
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

HARBOR_URL = os.environ.get("HARBOR_URL", "https://harbor.local")
HARBOR_USER = os.environ.get("HARBOR_USER", "")
HARBOR_TOKEN = os.environ.get("HARBOR_TOKEN", "")
SBOM_URL = os.environ.get("SBOM_URL", "http://sbom-service:8002")

app = FastAPI(title="SCSGate Verification Service", version="1.0.0")


class VerifyIn(BaseModel):
    digest: str
    repository: str
    reference: str | None = None


def _split_repo(repository: str) -> tuple[str, str]:
    parts = repository.split("/", 1)
    if len(parts) != 2:
        raise HTTPException(status_code=400, detail="repository must be 'project/name'")
    return parts[0], parts[1]


async def _harbor_artifact(repository: str, reference: str) -> dict:
    project, repo = _split_repo(repository)
    url = (f"{HARBOR_URL}/api/v2.0/projects/{project}/repositories/{repo}"
           f"/artifacts/{reference}")
    params = {"with_signature": "true", "with_scan_overview": "true", "with_sbom": "true"}
    auth = (HARBOR_USER, HARBOR_TOKEN) if HARBOR_TOKEN else None
    async with httpx.AsyncClient(verify=False, timeout=10) as client:
        r = await client.get(url, params=params, auth=auth)
        if r.status_code == 404:
            raise HTTPException(status_code=404, detail="artifact not found in Harbor")
        r.raise_for_status()
        return r.json()


@app.get("/healthz")
def healthz():
    return {"status": "ok", "service": "verification-service"}


@app.post("/verify")
async def verify(item: VerifyIn):
    reference = item.reference or item.digest
    art = await _harbor_artifact(item.repository, reference)

    signatures = art.get("signatures") or []
    signed = len(signatures) > 0

    scan_overview = art.get("scan_overview") or {}
    summary = {}
    for report in scan_overview.values():
        summary = report.get("summary", {}) or {}
    critical = int(summary.get("critical", 0))
    high = int(summary.get("high", 0))
    unknown = int(summary.get("unknown", 0))

    # Наличие SBOM проверяем в собственном хранилище (CI публикует SBOM туда)
    sbom_present = False
    try:
        r = await httpx.AsyncClient(timeout=5).get(f"{SBOM_URL}/sbom/{item.digest}")
        sbom_present = r.status_code == 200
    except httpx.HTTPError:
        sbom_present = False

    return {
        "digest": item.digest,
        "repository": item.repository,
        "signed": signed,
        "scan": {"critical": critical, "high": high, "unknown": unknown},
        "sbom_present": sbom_present,
        "scan_completed": bool(scan_overview),
    }

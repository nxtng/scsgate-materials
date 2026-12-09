"""SCSGate Audit & Dashboard — только чтение вердиктов и событий, HTML-дашборд. В скриптах"""
import os

import psycopg
from fastapi import FastAPI
from fastapi.responses import HTMLResponse

DSN = os.environ.get("SCSGATE_DSN", "postgresql://scsgate:scsgate@postgres:5432/scsgate")

app = FastAPI(title="SCSGate Audit & Dashboard", version="1.0.0")


def conn():
    return psycopg.connect(DSN, readonly=True)


@app.get("/healthz")
def healthz():
    return {"status": "ok", "service": "audit-dashboard"}


@app.get("/events")
def events(limit: int = 50):
    with conn() as c:
        rows = c.execute(
            """SELECT id, event_type, actor, payload, created_at
               FROM audit_events ORDER BY created_at DESC LIMIT %s""",
            (min(limit, 500),),
        ).fetchall()
    return [{"id": r[0], "event_type": r[1], "actor": r[2],
             "payload": r[3], "created_at": r[4].isoformat()} for r in rows]


@app.get("/verdicts")
def verdicts(limit: int = 50):
    with conn() as c:
        rows = c.execute(
            """SELECT image, digest, decision, reasons, latency_ms, created_at
               FROM verdicts ORDER BY created_at DESC LIMIT %s""",
            (min(limit, 500),),
        ).fetchall()
    return [{"image": r[0], "digest": r[1], "decision": r[2],
             "reasons": r[3], "latency_ms": r[4], "created_at": r[5].isoformat()} for r in rows]


PAGE = """<!doctype html><html lang="ru"><head><meta charset="utf-8">
<title>SCSGGate — дашборд</title>
<style>
 body {{ font-family: Arial, sans-serif; margin: 32px; }}
 h1 {{ font-size: 24px; }}
 table {{ border-collapse: collapse; width: 100%; }}
 th, td {{ border: 1px solid #999; padding: 6px 10px; text-align: left; font-size: 14px; }}
 th {{ background: #f2f2f2; }}
 .allow {{ color: #0a7d2f; font-weight: bold; }}
 .deny {{ color: #b3121f; font-weight: bold; }}
</style></head><body>
<h1>SCSGGate — последние вердикты</h1>
<table><tr><th>Время</th><th>Образ</th><th>Решение</th><th>Причины</th><th>Латентность, мс</th></tr>
{rows}
</table></body></html>"""


@app.get("/dashboard", response_class=HTMLResponse)
def dashboard():
    with conn() as c:
        rows = c.execute(
            """SELECT created_at, image, decision, reasons, latency_ms
               FROM verdicts ORDER BY created_at DESC LIMIT 30"""
        ).fetchall()
    trs = []
    for r in rows:
        reasons = ", ".join(r[3]) if r[3] else "—"
        trs.append(
            f"<tr><td>{r[0].strftime('%d.%m %H:%M:%S')}</td><td>{r[1]}</td>"
            f"<td class='{r[2]}'>{r[2].upper()}</td><td>{reasons}</td><td>{r[4]}</td></tr>"
        )
    return PAGE.format(rows="\n".join(trs) or "<tr><td colspan=5>нет данных</td></tr>")

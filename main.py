from fastapi import FastAPI, HTTPException
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, StreamingResponse
from pydantic import BaseModel, Field
from pathlib import Path
from datetime import datetime, timezone
import io, json
from .scope import validate_target, ScopeError
from .scanners.web import scan_web
from .scanners.api import scan_api
from .risk import score, normalize
from . import db

BASE=Path(__file__).resolve().parent.parent
app=FastAPI(title="SentinelX X",version="1.0.0",description="Loopback-only educational web and API security assessment platform")
db.init()
class ScanRequest(BaseModel): target:str=Field(min_length=8,max_length=2048)
@app.get("/api/health")
def health(): return {"status":"ok","scope":"loopback-only","version":"1.0.0"}
@app.post("/api/scan")
async def start_scan(req:ScanRequest):
    try: target=validate_target(req.target)
    except ScopeError as e: raise HTTPException(400,str(e))
    web_findings,pages=await scan_web(target)
    api_findings,apis=await scan_api(target)
    findings=normalize(web_findings+api_findings); risk=score(findings)
    created=datetime.now(timezone.utc).isoformat()
    sid=db.save(target,pages,risk,findings,created)
    return {"id":sid,"target":target,"created_at":created,"pages_scanned":pages,"api_specs":apis,"risk_score":risk,"risk_note":"Project heuristic; not CVSS.","findings":findings}
@app.get("/api/history")
def get_history(): return db.history()
@app.get("/api/scans/{scan_id}")
def scan_detail(scan_id:int):
    item=db.get_scan(scan_id)
    if not item: raise HTTPException(404,"Scan not found")
    return item
@app.get("/api/scans/{scan_id}/json")
def export_json(scan_id:int):
    item=db.get_scan(scan_id)
    if not item: raise HTTPException(404,"Scan not found")
    return item
@app.get("/api/scans/{scan_id}/pdf")
def export_pdf(scan_id:int):
    item=db.get_scan(scan_id)
    if not item: raise HTTPException(404,"Scan not found")
    try:
        from reportlab.lib.pagesizes import A4
        from reportlab.pdfgen import canvas
        buf=io.BytesIO(); c=canvas.Canvas(buf,pagesize=A4); w,h=A4; y=h-48
        c.setFont("Helvetica-Bold",20); c.drawString(42,y,"SentinelX X - Assessment Report"); y-=28
        c.setFont("Helvetica",9)
        for line in [f"Scan ID: {item['id']}",f"Target: {item['target']}",f"Date: {item['created_at']}",f"Pages scanned: {item['pages']}",f"Heuristic risk score: {item['risk']}/100 (not CVSS)",f"Findings: {len(item['findings'])}"]:
            c.drawString(42,y,line); y-=15
        y-=10
        for f in item['findings']:
            if y<90: c.showPage(); y=h-48; c.setFont("Helvetica",9)
            c.setFont("Helvetica-Bold",10); c.drawString(42,y,f"{f['severity'].upper()} - {f['title'][:95]}"); y-=14
            c.setFont("Helvetica",8)
            for label,val in [("URL",f.get('url','')),("Evidence",f.get('evidence','')),("Fix",f.get('recommendation',''))]:
                c.drawString(48,y,(label+": "+str(val))[:130]); y-=12
            y-=8
        c.save(); buf.seek(0)
        return StreamingResponse(buf,media_type="application/pdf",headers={"Content-Disposition":f"attachment; filename=sentinelx-scan-{scan_id}.pdf"})
    except ImportError: raise HTTPException(500,"Install reportlab to enable PDF export")
app.mount("/assets",StaticFiles(directory=BASE/"frontend"),name="assets")
@app.get("/")
def home(): return FileResponse(BASE/"frontend"/"index.html")

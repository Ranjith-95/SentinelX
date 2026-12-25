import sqlite3, json
from pathlib import Path
DB=Path(__file__).resolve().parent.parent/"sentinelx.db"
def connect():
    c=sqlite3.connect(DB); c.row_factory=sqlite3.Row; return c
def init():
    with connect() as c:
        c.execute("CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY, target TEXT, created_at TEXT, pages INTEGER, risk INTEGER, findings TEXT)")
def save(target,pages,risk,findings,created):
    with connect() as c:
        cur=c.execute("INSERT INTO scans(target,created_at,pages,risk,findings) VALUES(?,?,?,?,?)",(target,created,pages,risk,json.dumps(findings)))
        return cur.lastrowid
def history():
    with connect() as c: return [dict(r) for r in c.execute("SELECT id,target,created_at,pages,risk FROM scans ORDER BY id DESC LIMIT 30")]
def get_scan(scan_id):
    with connect() as c:
        r=c.execute("SELECT * FROM scans WHERE id=?",(scan_id,)).fetchone()
        if not r:return None
        d=dict(r); d["findings"]=json.loads(d["findings"]); return d

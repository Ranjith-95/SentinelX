import httpx
from urllib.parse import urljoin

async def scan_api(base_url: str):
    candidates=("/openapi.json","/swagger.json","/api-docs","/v3/api-docs")
    findings=[]; discovered=[]
    async with httpx.AsyncClient(timeout=6.0, follow_redirects=False) as client:
        for path in candidates:
            url=urljoin(base_url+"/",path.lstrip("/"))
            try:
                r=await client.get(url)
                if r.status_code==200 and "json" in r.headers.get("content-type",""):
                    data=r.json(); discovered.append({"url":url,"paths":len(data.get("paths",{}))})
                    for p,methods in data.get("paths",{}).items():
                        for method,detail in methods.items():
                            if method.lower() in ("get","post","put","patch","delete") and isinstance(detail,dict):
                                sec=detail.get("security",data.get("security",[]))
                                if not sec:
                                    findings.append({"title":"API operation has no declared security requirement","severity":"medium","category":"api-design","url":url,"evidence":f"{method.upper()} {p}","recommendation":"Review whether this operation should require authentication. OpenAPI metadata is advisory; validate server-side controls."})
            except Exception: pass
    return findings,discovered

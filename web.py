import httpx
from urllib.parse import urljoin, urlparse

SECURITY_HEADERS={
 "strict-transport-security":"HSTS not present",
 "content-security-policy":"Content Security Policy not present",
 "x-content-type-options":"X-Content-Type-Options not present",
 "referrer-policy":"Referrer-Policy not present",
 "permissions-policy":"Permissions-Policy not present",
}

def severity_for_header(name):
    return "high" if name in ("content-security-policy","strict-transport-security") else "medium"

async def scan_web(base_url: str, max_pages: int=12):
    findings=[]; visited=set(); queue=[base_url]
    timeout=httpx.Timeout(8.0, connect=3.0)
    async with httpx.AsyncClient(follow_redirects=False, timeout=timeout, verify=True) as client:
        while queue and len(visited)<max_pages:
            url=queue.pop(0)
            if url in visited: continue
            visited.add(url)
            try:
                r=await client.get(url)
            except Exception as e:
                findings.append({"title":"Request failed","severity":"info","category":"availability","url":url,"evidence":type(e).__name__,"recommendation":"Confirm the local lab service is running."}); continue
            headers={k.lower():v for k,v in r.headers.items()}
            for h,msg in SECURITY_HEADERS.items():
                if h not in headers and (h!="strict-transport-security" or urlparse(url).scheme=="https"):
                    findings.append({"title":msg,"severity":severity_for_header(h),"category":"security-header","url":url,"evidence":f"HTTP {r.status_code}; header absent","recommendation":f"Configure {h} appropriately for this application."})
            for raw in r.headers.get_list("set-cookie"):
                low=raw.lower(); name=raw.split("=",1)[0]
                for attr in ("secure","httponly","samesite"):
                    if attr not in low:
                        findings.append({"title":f"Cookie missing {attr.title()} attribute","severity":"medium" if attr!="samesite" else "low","category":"cookie","url":url,"evidence":f"Cookie {name}: {attr} absent (value not stored)","recommendation":f"Set the {attr.title()} cookie attribute where appropriate."})
            ctype=headers.get("content-type","")
            if "text/html" in ctype:
                text=r.text[:300000]
                import re
                for href in re.findall(r'href="([^"]+)"',text,re.I):
                    nxt=urljoin(str(r.url),href)
                    p=urlparse(nxt); origin=urlparse(base_url)
                    if p.scheme in ("http","https") and p.netloc==origin.netloc and nxt not in visited and len(queue)+len(visited)<max_pages: queue.append(nxt)
    return findings, len(visited)

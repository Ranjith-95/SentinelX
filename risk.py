ORDER={"critical":5,"high":4,"medium":3,"low":2,"info":1}
def score(findings):
    # Transparent project heuristic, not CVSS.
    total=sum(ORDER.get(x.get("severity","info"),1) for x in findings)
    return min(100,total*4)
def normalize(findings):
    for i,f in enumerate(findings,1): f["id"]=f"SX-{i:04d}"
    return findings

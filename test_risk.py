from backend.risk import score,normalize
def test_score_empty(): assert score([])==0
def test_score_caps(): assert score([{"severity":"critical"}]*10)==100
def test_normalize_ids(): assert normalize([{},{}])[1]["id"]=="SX-0002"

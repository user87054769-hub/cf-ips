#!/usr/bin/env python3
"""China-probe Cloudflare preferred-IP generator (GitHub Actions edition).

Method (mirrors the public methodology of LeilaoMi/preferred-sub-generator,
own implementation, verified locally 2026-12-15):
  - Globalping eyeball-network probes in China: CT(AS4134) / CU(AS4837) /
    CM(AS9808), one probe each, sticky probe set per round (serial first
    target fixes the set before concurrency).
  - HTTPS GET /cdn-cgi/trace with SNI speed.cloudflare.com against each
    candidate IP; RTT = TCP connect time; landing colo parsed from body.
  - Hong Kong (HKG) landings are excluded from the output lists.
  - Cross-round weighting over a rolling 3-day history (history.json):
    weight = 0.5 ** (age_hours / 24), peak rounds (20:00-23:00 Beijing)
    count x1.5, failed measurements add a penalty sample. Ranking score is
    the weighted average TCP time per IP per ISP.
  - No tokens, no Cloudflare account contact, no secrets anywhere.
    Runs inside Globalping's unregistered quota (budget-checked per round).

Outputs (repo root): ct.txt / cu.txt / cm.txt (IP:port#COLO, top 20 each),
stats-latest.json (this round), history.json (rolling window, committed).

Speed honesty: probe TCP numbers are NOT end-user latency. A 66 ms probe
TCP time converts to roughly 170-220 ms in a full client handshake test
(e.g. Hiddify URL test). Peak-hour <100 ms full-test latency is NOT
guaranteed by this list; the list's value is automatic refresh + liveness.
"""
import json, os, re, sys, time, urllib.request, urllib.error
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone, timedelta

API = "https://api.globalping.io/v1"
UA = {"User-Agent": "cf-preferred-ip-generator/1.0"}
ISP_ASN = {"CT": 4134, "CU": 4837, "CM": 9808}
ASN_TO_ISP = {4134:"CT",4812:"CT",4809:"CT",134774:"CT",136188:"CT",
              4837:"CU",17621:"CU",17622:"CU",17623:"CU",9929:"CU",4808:"CU",
              9808:"CM",24400:"CM",24445:"CM",56040:"CM",56041:"CM",56042:"CM",56044:"CM",56046:"CM",56047:"CM",56048:"CM"}
SOURCES = [
    ("lancelotrar-top100", "https://raw.githubusercontent.com/LancelotRar/best-cf-ips/main/best-cf-ip-scanned-top100.txt", 100),
    ("ipdb-bestcfv4", "https://raw.githubusercontent.com/ymyuuu/IPDB/main/BestCF/bestcfv4.txt", 60),
    ("cmliu-addressesapi", "https://raw.githubusercontent.com/cmliu/WorkerVless2sub/main/addressesapi.txt", 60),
    ("uouin", "https://bestcf.pages.dev/uouin/all.txt", 60),
]
IP_RE = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3})(?::(\d+))?(?:#(.*))?$")
BJ = timezone(timedelta(hours=8))
WINDOW_HOURS = 72          # rolling history window (3 days)
HALF_LIFE_HOURS = 24.0     # weight half-life
PEAK_WEIGHT = 1.5          # peak-round (20:00-23:00 Beijing) multiplier
FAIL_PENALTY_MS = 1000.0   # virtual sample added on failure
FAIL_WEIGHT = 0.5
TOP_N = 20
MIN_OK_TO_OVERWRITE = 5    # keep previous list if a round is nearly empty

def bj_now():
    return datetime.now(BJ)

def is_peak(dt):
    return 20 <= dt.hour < 23

def fetch_text(url, timeout=20):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8", "replace")

def fetch_json(url, timeout=20):
    return json.loads(fetch_text(url, timeout))

def build_pool():
    pool, seen, src_counts = [], set(), {}
    for name, url, cap in SOURCES:
        try:
            text = fetch_text(url)
        except Exception as e:
            src_counts[name] = f"fetch-failed: {e}"
            continue
        n = 0
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            m = IP_RE.match(line)
            if not m:
                continue
            ip, port = m.group(1), int(m.group(2) or 443)
            if port in (80, 8080, 8880, 2052, 2082, 2086, 2095):
                continue
            if ip in seen:
                continue
            seen.add(ip)
            pool.append({"ip": ip, "port": port, "source": name})
            n += 1
            if n >= cap:
                break
        src_counts[name] = n
    return pool, src_counts

def probe_coverage():
    try:
        probes = fetch_json(f"{API}/probes")
    except Exception as e:
        return {"error": str(e)}
    cov = {"CT": [], "CU": [], "CM": [], "CN-other": 0, "CN-total": 0}
    for p in probes:
        loc = p.get("location") or {}
        if loc.get("country") != "CN":
            continue
        cov["CN-total"] += 1
        isp = ASN_TO_ISP.get(int(loc.get("asn") or 0))
        tags = p.get("tags") or []
        if isp and "eyeball-network" in tags:
            cov[isp].append({"city": loc.get("city"), "asn": loc.get("asn")})
        elif isp:
            pass
        else:
            cov["CN-other"] += 1
    return cov

def remaining_credits():
    try:
        d = fetch_json(f"{API}/limits")
        return d["rateLimit"]["measurements"]["create"]["remaining"]
    except Exception:
        return None

def create_measurement(ip, port, locations):
    body = {"type": "http", "target": ip,
            "measurementOptions": {"protocol": "HTTPS", "port": port,
                                   "request": {"host": "speed.cloudflare.com", "path": "/cdn-cgi/trace", "method": "GET"}},
            "locations": locations}
    req = urllib.request.Request(f"{API}/measurements", data=json.dumps(body).encode(),
                                 headers={**UA, "Content-Type": "application/json"}, method="POST")
    for attempt in range(3):
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return json.loads(r.read().decode())
        except urllib.error.HTTPError as e:
            return {"error": e.code, "body": e.read().decode("utf-8", "replace")[:200]}
        except Exception as e:
            if attempt == 2:
                return {"error": f"exception: {e}"}
            time.sleep(3)

def wait_measurement(mid, timeout=40):
    deadline = time.time() + timeout
    while time.time() < deadline:
        time.sleep(1.5)
        try:
            d = fetch_json(f"{API}/measurements/{mid}")
        except Exception:
            continue
        if d.get("status") and d["status"] != "in-progress":
            return d
    return None

def parse_result(res):
    out = []
    for r in (res or {}).get("results") or []:
        probe = r.get("probe") or {}
        ploc = probe.get("location") or {}
        result = r.get("result") or {}
        asn = probe.get("asn") or ploc.get("asn")
        isp = ASN_TO_ISP.get(int(asn or 0), "CN")
        tcp = (result.get("timings") or {}).get("tcp")
        body = result.get("rawBody") or ""
        m = re.search(r"colo=([A-Z]{3})", body)
        colo = m.group(1) if m else ""
        ok = result.get("status") == "finished" and isinstance(tcp, (int, float)) and bool(colo)
        out.append({"isp": isp, "city": probe.get("city") or ploc.get("city"), "asn": asn,
                    "tcp_ms": round(float(tcp), 1) if isinstance(tcp, (int, float)) else None,
                    "colo": colo, "ok": ok})
    return out

def run_round(budget_cap):
    pool, src_counts = build_pool()
    cov = probe_coverage()
    rem = remaining_credits()
    budget = budget_cap
    if rem is not None:
        budget = max(0, min(budget_cap, (rem - 30) // 3))
    print(f"pool={len(pool)} sources={src_counts} remaining={rem} budget={budget}")
    print(f"coverage: CT-eyeball={len(cov.get('CT',[]))} CU={len(cov.get('CU',[]))} CM={len(cov.get('CM',[]))} CN-total={cov.get('CN-total')}")
    targets = pool[:budget]
    locations = [{"country": "CN", "asn": asn, "tags": ["eyeball-network"], "limit": 1} for asn in ISP_ASN.values()]
    sticky = [None]
    entries = []
    def work(t):
        loc = sticky[0] or locations
        created = create_measurement(t["ip"], t["port"], loc)
        if created.get("error") == 422 and sticky[0]:
            sticky[0] = None
            created = create_measurement(t["ip"], t["port"], locations)
        if not created.get("id"):
            return {"ip": t["ip"], "port": t["port"], "source": t["source"], "error": created}
        if not sticky[0] and int(created.get("probesCount") or 0) >= 3:
            sticky[0] = created["id"]
        res = wait_measurement(created["id"])
        return {"ip": t["ip"], "port": t["port"], "source": t["source"], "probes": parse_result(res)}
    if targets:
        first = work(targets[0])
        entries.append(first)
        print(f"  1/{len(targets)} {first['ip']} (serial, sticky set)")
    with ThreadPoolExecutor(max_workers=4) as ex:
        for i, e in enumerate(ex.map(work, targets[1:]), 2):
            entries.append(e)
            print(f"  {i}/{len(targets)} {e['ip']}")
    return entries, {"pool": len(pool), "sources": src_counts,
                     "coverage": {k: (len(v) if isinstance(v, list) else v) for k, v in cov.items()},
                     "ct_probe_cities": [p["city"] for p in cov.get("CT", [])]}

def load_history(path="history.json"):
    if os.path.exists(path):
        try:
            with open(path) as f:
                return json.load(f)
        except Exception:
            return []
    return []

def save_history(history, path="history.json"):
    cutoff = time.time() - WINDOW_HOURS * 3600
    history = [h for h in history if h.get("ts", 0) >= cutoff]
    with open(path, "w") as f:
        json.dump(history, f, ensure_ascii=False)
    return history

def weighted_ranking(history, isp, now_ts):
    """Return sorted [(score, ip, port, colo, samples)] for one ISP."""
    agg = {}
    for h in history:
        age_h = (now_ts - h["ts"]) / 3600.0
        w = 0.5 ** (age_h / HALF_LIFE_HOURS)
        if h.get("peak"):
            w *= PEAK_WEIGHT
        for s in h.get("samples", []):
            if s["isp"] != isp:
                continue
            key = (s["ip"], s["port"])
            a = agg.setdefault(key, {"num": 0.0, "den": 0.0, "ok": 0, "colo": "", "last_tcp": None})
            if s["ok"] and s["colo"] != "HKG":
                a["num"] += w * s["tcp_ms"]
                a["den"] += w
                a["ok"] += 1
                a["colo"] = s["colo"]
                a["last_tcp"] = s["tcp_ms"]
            elif s["ok"] and s["colo"] == "HKG":
                a["hk"] = True
            else:
                a["num"] += FAIL_WEIGHT * w * FAIL_PENALTY_MS
                a["den"] += FAIL_WEIGHT * w
    ranked = []
    for (ip, port), a in agg.items():
        if a["ok"] == 0 or a["den"] == 0 or a.get("hk"):
            continue
        ranked.append((round(a["num"] / a["den"], 1), ip, port, a["colo"], a["ok"]))
    ranked.sort()
    return ranked

def stats(vals):
    if not vals:
        return None
    v = sorted(vals); n = len(v)
    return {"n": n, "min": v[0], "median": v[n//2] if n % 2 else round((v[n//2-1]+v[n//2])/2, 1),
            "p90": v[min(n-1, int(n*0.9))], "max": v[-1], "under100": sum(1 for x in v if x < 100)}

def main():
    budget_cap = int(sys.argv[1]) if len(sys.argv) > 1 else 60
    now = bj_now()
    peak = is_peak(now)
    entries, meta = run_round(budget_cap)
    samples = []
    for e in entries:
        for p in e.get("probes", []):
            samples.append({"ip": e["ip"], "port": e["port"], "isp": p["isp"],
                            "tcp_ms": p["tcp_ms"], "colo": p["colo"], "ok": p["ok"],
                            "city": p["city"]})
    history = load_history()
    history.append({"ts": int(time.time()), "bj": now.strftime("%Y-%m-%d %H:%M"),
                    "peak": peak, "samples": samples})
    history = save_history(history)
    now_ts = time.time()
    out = {}
    for isp, fname in (("CT", "ct.txt"), ("CU", "cu.txt"), ("CM", "cm.txt")):
        ranked = weighted_ranking(history, isp, now_ts)
        round_ok = sum(1 for s in samples if s["isp"] == isp and s["ok"] and s["colo"] != "HKG")
        if len(ranked) >= MIN_OK_TO_OVERWRITE and round_ok >= 1:
            with open(fname, "w") as f:
                for score, ip, port, colo, n in ranked[:TOP_N]:
                    f.write(f"{ip}:{port}#{colo}\n")
            out[fname] = {"written": min(len(ranked), TOP_N), "best_score": ranked[0][0] if ranked else None}
        else:
            out[fname] = {"written": 0, "kept_previous": True, "ranked": len(ranked), "round_ok": round_ok}
        print(f"{fname}: {out[fname]}")
    ct_vals = [s["tcp_ms"] for s in samples if s["isp"] == "CT" and s["ok"] and s["colo"] != "HKG"]
    summary = {"bj_time": now.strftime("%Y-%m-%d %H:%M:%S"), "peak": peak, **meta,
               "tested": len(entries), "ct_round_stats": stats(ct_vals),
               "history_rounds": len(history), "outputs": out}
    with open("stats-latest.json", "w") as f:
        json.dump(summary, f, ensure_ascii=False, indent=1)
    print(json.dumps(summary, ensure_ascii=False))

if __name__ == "__main__":
    main()

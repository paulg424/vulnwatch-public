#!/usr/bin/env python3
"""
VulnWatch - a personal dashboard for critical and zero-day vulnerabilities.

Fetches from trusted sources (CISA KEV, NVD, Microsoft MSRC, BleepingComputer,
The Hacker News, Krebs, SecurityWeek), flags zero-day / actively exploited and
critical items, cross-references CVEs against CISA's KEV catalog, and serves a
dashboard at http://127.0.0.1:8000. Optional push alerts through ntfy.sh.

Run:   python vulnwatch.py
Needs: Python 3.8+, no third-party packages.

Environment variables (all optional):
    PORT              default 8000
    REFRESH_MINUTES   default 30
    WATCHLIST         "microsoft,fortinet,exchange,linux"  (phone alerts for critical
                      items that match; the dashboard star is separate)
    NTFY_TOPIC        push alerts via https://ntfy.sh/<topic>
    NVD_API_KEY       free key from nvd.nist.gov (higher rate limit)
    CLAUDE_OPEN       "web" (default) or "desktop": where the Advisory button opens Claude
    PRIORITY_VENDORS  "Microsoft,Cisco,Fortinet": your default priority vendor list
"""

import html
import json
import os
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

# ---------------------------------------------------------------- CONFIG ----
PORT = int(os.getenv("PORT", "8000"))
REFRESH_MINUTES = int(os.getenv("REFRESH_MINUTES", "30"))
WATCHLIST = [w.strip().lower() for w in os.getenv("WATCHLIST", "").split(",") if w.strip()]
NTFY_TOPIC = os.getenv("NTFY_TOPIC", "")
NVD_API_KEY = os.getenv("NVD_API_KEY", "")
CLAUDE_DESKTOP = os.getenv("CLAUDE_OPEN", "web").lower() == "desktop"
KEEP_DAYS = 60
CACHE_FILE = Path(os.getenv("CACHE_FILE", "vulnwatch_cache.json"))

# Add or remove sources freely. type: kev | nvd | rss
SOURCES = [
    {"name": "CISA KEV", "type": "kev",
     "url": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"},
    {"name": "NVD Critical", "type": "nvd",
     "url": "https://services.nvd.nist.gov/rest/json/cves/2.0"},
    {"name": "Microsoft MSRC", "type": "rss", "vendors": ["Microsoft"],
     "url": "https://api.msrc.microsoft.com/update-guide/rss"},
    {"name": "BleepingComputer", "type": "rss",
     "url": "https://www.bleepingcomputer.com/feed/"},
    {"name": "The Hacker News", "type": "rss",
     "url": "https://feeds.feedburner.com/TheHackersNews"},
    {"name": "Krebs on Security", "type": "rss",
     "url": "https://krebsonsecurity.com/feed/"},
    {"name": "SecurityWeek", "type": "rss",
     "url": "https://feeds.feedburner.com/securityweek"},
]
# ---------------------------------------------------------------------------

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
ZERO_DAY_RE = re.compile(
    r"zero[- ]?day|\b0[- ]?day\b|exploited in the wild|actively exploited|"
    r"exploited as (a )?zero|in the wild", re.I)
CRITICAL_RE = re.compile(r"\bcritical\b", re.I)

# ------------------------------------------------------------- vendors ------
VENDOR_KEYWORDS = {
    "Microsoft": ["microsoft", "windows", "exchange server", "sharepoint", "azure", "asp.net",
                  ".net framework", "outlook", "hyper-v", "sql server", "active directory",
                  "microsoft edge", "office 365", "microsoft 365", "microsoft teams"],
    "Cisco": ["cisco", "ios xe", "ios xr", "nx-os", "firepower", "webex", "meraki", "anyconnect"],
    "Fortinet": ["fortinet", "fortigate", "fortios", "fortiweb", "fortimanager", "fortianalyzer",
                 "forticlient", "fortiproxy", "fortisiem", "fortiswitch", "fortisandbox"],
    "Palo Alto Networks": ["palo alto", "pan-os", "globalprotect", "cortex xdr"],
    "Ivanti": ["ivanti", "pulse secure", "connect secure", "mobileiron"],
    "Citrix": ["citrix", "netscaler", "xenapp", "xendesktop"],
    "VMware": ["vmware", "esxi", "vcenter", "vsphere"],
    "Apple": ["apple", "iphone", "ipados", "macos", "safari", "webkit", "watchos", "tvos", "visionos"],
    "Google": ["google", "chrome", "chromium", "android", "pixel", "gmail"],
    "Adobe": ["adobe", "acrobat", "coldfusion", "photoshop", "illustrator", "indesign"],
    "Oracle": ["oracle", "weblogic", "mysql", "virtualbox", "peoplesoft", "java se"],
    "SAP": ["sap", "netweaver"],
    "Apache": ["apache", "tomcat", "struts", "log4j", "activemq"],
    "Linux": ["linux kernel"],
    "Red Hat": ["red hat", "redhat", "rhel", "openshift"],
    "Atlassian": ["atlassian", "confluence", "jira", "bitbucket"],
    "Check Point": ["check point", "checkpoint"],
    "F5": ["f5 networks", "big-ip", "big-iq"],
    "Juniper": ["juniper", "junos"],
    "SonicWall": ["sonicwall", "sonicos"],
    "Mozilla": ["mozilla", "firefox", "thunderbird"],
    "Zyxel": ["zyxel"], "Veeam": ["veeam"], "WordPress": ["wordpress"], "Samsung": ["samsung"],
    "Dell": ["dell"], "SolarWinds": ["solarwinds"], "Zimbra": ["zimbra"], "GitLab": ["gitlab"],
    "Progress": ["moveit", "progress software"],
}
VENDOR_PATTERNS = {
    name: re.compile(r"(?<![a-z0-9])(?:" + "|".join(re.escape(k) for k in kws) + r")(?![a-z0-9])")
    for name, kws in VENDOR_KEYWORDS.items()
}
_VENDOR_SLUGS = {re.sub(r"[^a-z0-9]", "", n.lower()): n for n in VENDOR_KEYWORDS}


def canon_vendor(raw):
    """Normalise vendor names from KEV / NVD CPE data ('palo_alto_networks' -> 'Palo Alto Networks')."""
    raw = (raw or "").strip()
    if not raw or raw in ("*", "-"):
        return ""
    key = re.sub(r"[^a-z0-9]", "", raw.lower())
    if key in _VENDOR_SLUGS:
        return _VENDOR_SLUGS[key]
    if raw != raw.lower():
        return raw[:40]
    return raw.replace("_", " ").replace("-", " ").title()[:40]


def detect_vendors(text, extra=()):
    low = text.lower()
    found = [name for name, pat in VENDOR_PATTERNS.items() if pat.search(low)]
    for e in extra:
        n = canon_vendor(e)
        if n and n not in found:
            found.append(n)
    return found


def cpe_vendors(configs):
    out = []
    for conf in configs or []:
        for node in conf.get("nodes", []):
            for m in node.get("cpeMatch", []):
                if not m.get("vulnerable"):
                    continue
                parts = m.get("criteria", "").split(":")
                n = canon_vendor(parts[3]) if len(parts) > 3 else ""
                if n and n not in out:
                    out.append(n)
    return out[:6]


_DEFAULT_PRIORITY = [
    "Microsoft", "Cisco", "Fortinet", "Palo Alto Networks", "Ivanti", "Citrix", "VMware", "Apple",
    "Google", "Adobe", "Oracle", "SAP", "Apache", "Linux", "Red Hat", "Atlassian", "Check Point",
    "F5", "Juniper", "SonicWall"]
PRIORITY_VENDORS = [canon_vendor(v) for v in os.getenv("PRIORITY_VENDORS", "").split(",")
                    if v.strip()] or _DEFAULT_PRIORITY

LOCK = threading.Lock()
STATE = {"items": {}, "sources": {}, "updated": None}
NOTIFIED = set()
REFRESHING = threading.Event()
SCORES = {}  # CVE -> {"score": float or None, "ver": "3.1", "ts": epoch}
SCORING = threading.Event()
SCORE_TTL_OK = 7 * 24 * 3600     # re-check known scores weekly
SCORE_TTL_NONE = 6 * 3600        # re-check "not scored yet" every 6 hours


# ------------------------------------------------------------- helpers ------
def http_get(url, headers=None, timeout=30):
    h = {"User-Agent": "VulnWatch/1.0 (personal dashboard)"}
    h.update(headers or {})
    req = urllib.request.Request(url, headers=h)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def now_utc():
    return datetime.now(timezone.utc)


def parse_date(s):
    if not s:
        return now_utc()
    s = s.strip()
    try:
        d = parsedate_to_datetime(s)
    except (TypeError, ValueError):
        try:
            d = datetime.fromisoformat(s.replace("Z", "+00:00"))
        except ValueError:
            return now_utc()
    if d.tzinfo is None:
        d = d.replace(tzinfo=timezone.utc)
    return d.astimezone(timezone.utc)


def strip_tags(t):
    t = re.sub(r"<[^>]+>", " ", t or "")
    return re.sub(r"\s+", " ", html.unescape(t)).strip()


def make_item(source, title, link, summary, published, score=None,
              kev=False, ransomware=False, vendors=()):
    text = f"{title} {summary}"
    cves = sorted({c.upper() for c in CVE_RE.findall(text)})
    zero_day = bool(ZERO_DAY_RE.search(text)) or kev
    critical = bool(CRITICAL_RE.search(text)) or (score is not None and score >= 9.0)
    return {
        "id": link or f"{source}:{title}",
        "source": source,
        "title": title[:300],
        "link": link,
        "summary": summary[:400],
        "published": published.isoformat(),
        "cves": cves,
        "score": score,
        "zero_day": zero_day,
        "critical": critical,
        "kev": kev,
        "ransomware": ransomware,
        "vendors": detect_vendors(text, vendors),
    }


# ------------------------------------------------------------- fetchers -----
def fetch_kev(src):
    data = json.loads(http_get(src["url"]))
    out = []
    cutoff = now_utc() - timedelta(days=KEEP_DAYS)
    for v in data.get("vulnerabilities", []):
        added = parse_date(v.get("dateAdded"))
        if added < cutoff:
            continue
        title = (f"{v['cveID']}: {v.get('vendorProject', '')} "
                 f"{v.get('product', '')} - {v.get('vulnerabilityName', '')}")
        summary = (f"{v.get('shortDescription', '')} Action: "
                   f"{v.get('requiredAction', '')}")
        item = make_item(
            src["name"], title,
            f"https://nvd.nist.gov/vuln/detail/{v['cveID']}",
            summary, added, kev=True,
            ransomware=v.get("knownRansomwareCampaignUse") == "Known",
            vendors=[v.get("vendorProject", "")])
        item["action"] = v.get("requiredAction", "")
        out.append(item)
    return out


def fetch_nvd(src):
    end = now_utc()
    start = end - timedelta(days=7)
    fmt = "%Y-%m-%dT%H:%M:%S.000"
    params = urllib.parse.urlencode({
        "cvssV3Severity": "CRITICAL",
        "pubStartDate": start.strftime(fmt),
        "pubEndDate": end.strftime(fmt),
        "resultsPerPage": 200,
    })
    headers = {"apiKey": NVD_API_KEY} if NVD_API_KEY else {}
    data = json.loads(http_get(f"{src['url']}?{params}", headers=headers))
    out = []
    for entry in data.get("vulnerabilities", []):
        c = entry["cve"]
        desc = next((d["value"] for d in c.get("descriptions", [])
                     if d.get("lang") == "en"), "")
        score = None
        for key in ("cvssMetricV31", "cvssMetricV30"):
            if c.get("metrics", {}).get(key):
                score = c["metrics"][key][0]["cvssData"]["baseScore"]
                break
        out.append(make_item(
            src["name"], f"{c['id']}: {desc[:110]}",
            f"https://nvd.nist.gov/vuln/detail/{c['id']}",
            desc, parse_date(c.get("published")), score=score,
            vendors=cpe_vendors(c.get("configurations"))))
    return out


def fetch_rss(src):
    root = ET.fromstring(http_get(src["url"]))
    local = lambda tag: tag.rsplit("}", 1)[-1]
    out = []
    for el in root.iter():
        if local(el.tag) not in ("item", "entry"):
            continue
        d, link = {}, ""
        for c in el:
            n = local(c.tag)
            if n == "title":
                d["title"] = strip_tags(c.text)
            elif n == "link":
                if c.get("href") and c.get("rel") in (None, "alternate"):
                    link = link or c.get("href")
                elif (c.text or "").strip():
                    link = link or c.text.strip()
            elif n in ("description", "summary", "content"):
                d.setdefault("summary", strip_tags(c.text))
            elif n in ("pubDate", "published", "updated", "date"):
                d.setdefault("date", c.text)
        if not d.get("title"):
            continue
        out.append(make_item(src["name"], d["title"], link,
                             d.get("summary", ""), parse_date(d.get("date")),
                             vendors=src.get("vendors", ())))
    return out


FETCHERS = {"kev": fetch_kev, "nvd": fetch_nvd, "rss": fetch_rss}


# ------------------------------------------------------------- refresh ------
def notify(item):
    if not NTFY_TOPIC:
        return
    label = "ZERO-DAY" if item["zero_day"] else "CRITICAL"
    title = f"[{label}] {item['title'][:80]}".encode("latin-1", "ignore").decode("latin-1")
    try:
        req = urllib.request.Request(
            f"https://ntfy.sh/{NTFY_TOPIC}",
            data=item["summary"][:300].encode("utf-8"),
            headers={"Title": title, "Click": item["link"] or "",
                     "Priority": "5" if item["zero_day"] else "4",
                     "Tags": "rotating_light"},
            method="POST")
        urllib.request.urlopen(req, timeout=15).close()
    except (urllib.error.URLError, OSError) as e:
        print(f"[warn] ntfy failed: {e}")


def watch_match(item):
    if not WATCHLIST:
        return False
    text = f"{item['title']} {item['summary']}".lower()
    return any(w in text for w in WATCHLIST)


def refresh():
    if REFRESHING.is_set():
        return
    REFRESHING.set()
    try:
        fetched, status = [], {}
        for src in SOURCES:
            try:
                items = FETCHERS[src["type"]](src)
                fetched.extend(items)
                status[src["name"]] = {"ok": True, "count": len(items),
                                       "error": None, "at": now_utc().isoformat()}
            except Exception as e:  # one bad source must not stop the rest
                status[src["name"]] = {"ok": False, "count": 0,
                                       "error": str(e)[:160],
                                       "at": now_utc().isoformat()}
                print(f"[warn] {src['name']}: {e}")

        kev_ids = {c for it in fetched if it["kev"] for c in it["cves"]}
        cutoff = now_utc() - timedelta(days=KEEP_DAYS)
        first_run = not STATE["items"] and not CACHE_FILE.exists()

        with LOCK:
            items = STATE["items"]
            for it in fetched:
                if any(c in kev_ids for c in it["cves"]):
                    it["kev"] = True
                    it["zero_day"] = True
                # keep only relevant items, not every news article
                if not (it["zero_day"] or it["critical"] or it["cves"]):
                    continue
                old = items.get(it["id"])
                it["first_seen"] = old["first_seen"] if old else now_utc().isoformat()
                items[it["id"]] = it
            STATE["items"] = {k: v for k, v in items.items()
                              if parse_date(v["published"]) >= cutoff}
            STATE["sources"] = status
            STATE["updated"] = now_utc().isoformat()
            snapshot = list(STATE["items"].values())
            CACHE_FILE.write_text(json.dumps(
                {"items": STATE["items"], "notified": sorted(NOTIFIED), "scores": SCORES}))

        for it in snapshot:
            key = group_key(it)
            already = it["id"] in NOTIFIED or key in NOTIFIED
            NOTIFIED.add(it["id"])
            NOTIFIED.add(key)
            if already or first_run:
                continue  # one alert per CVE; none on first launch
            if it["zero_day"] or (it["critical"] and watch_match(it)):
                notify(it)
        print(f"{time.strftime('%F %T')} refreshed: {len(snapshot)} items")
        threading.Thread(target=enrich_scores, daemon=True).start()
    finally:
        REFRESHING.clear()


def fetch_score(cve):
    """CVSS base score + affected vendors for one CVE from NVD."""
    headers = {"apiKey": NVD_API_KEY} if NVD_API_KEY else {}
    url = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=" + cve
    data = json.loads(http_get(url, headers=headers))
    vulns = data.get("vulnerabilities", [])
    if not vulns:
        return {"score": None, "ver": None, "vendors": []}
    c = vulns[0]["cve"]
    out = {"score": None, "ver": None, "vendors": cpe_vendors(c.get("configurations"))}
    metrics = c.get("metrics", {})
    for key, label in (("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"),
                       ("cvssMetricV40", "4.0")):
        arr = metrics.get(key)
        if arr:
            m = next((x for x in arr if x.get("type") == "Primary"), arr[0])
            sc = m.get("cvssData", {}).get("baseScore")
            if sc is not None:
                out.update(score=float(sc), ver=label)
                break
    return out


def save_cache():
    with LOCK:
        CACHE_FILE.write_text(json.dumps(
            {"items": STATE["items"], "notified": sorted(NOTIFIED), "scores": SCORES}))


def enrich_scores():
    """Slowly look up CVSS scores (NVD rate-limits), newest CVEs first."""
    if SCORING.is_set():
        return
    SCORING.set()
    try:
        delay = 0.8 if NVD_API_KEY else 6.5
        with LOCK:
            ordered = sorted(STATE["items"].values(), key=lambda i: i["published"], reverse=True)
        todo, seen = [], set()
        for it in ordered:
            if len(it["cves"]) > 3:
                continue
            for c in it["cves"]:
                if c in seen:
                    continue
                seen.add(c)
                rec = SCORES.get(c)
                ttl = SCORE_TTL_OK if rec and rec.get("score") is not None else SCORE_TTL_NONE
                if not rec or "vendors" not in rec or time.time() - rec.get("ts", 0) > ttl:
                    todo.append(c)
        failures = done = 0
        for c in todo:
            try:
                SCORES[c] = dict(fetch_score(c), ts=time.time())
                failures = 0
                done += 1
                if done % 10 == 0:
                    save_cache()
            except Exception as e:
                failures += 1
                print(f"[warn] score lookup {c}: {e}")
                if failures >= 3:
                    break  # rate-limited or offline; retry on next refresh
                time.sleep(30)
                continue
            time.sleep(delay)
        if done:
            save_cache()
            print(f"{time.strftime('%F %T')} looked up {done} CVSS scores")
    finally:
        SCORING.clear()


def load_cache():
    if CACHE_FILE.exists():
        try:
            data = json.loads(CACHE_FILE.read_text())
            STATE["items"] = data.get("items", {})
            NOTIFIED.update(data.get("notified", []))
            SCORES.update(data.get("scores", {}))
        except (json.JSONDecodeError, OSError):
            pass


def background_loop():
    while True:
        try:
            refresh()
        except Exception as e:
            print(f"[error] refresh failed: {e}")
        time.sleep(REFRESH_MINUTES * 60)


# ------------------------------------------------------------- grouping -----
SOURCE_PRIORITY = {"CISA KEV": 0, "Microsoft MSRC": 1, "NVD Critical": 2}


def group_key(it):
    """One CVE = one record. Roundup articles (4+ CVEs) stay standalone."""
    if it["cves"] and len(it["cves"]) <= 3:
        return it["cves"][0]
    return it["id"]


def group_items(items):
    buckets = {}
    for it in items:
        keys = it["cves"] if it["cves"] and len(it["cves"]) <= 3 else [it["id"]]
        for k in keys:
            buckets.setdefault(k, []).append(it)
    groups = []
    for key, members in buckets.items():
        members.sort(key=lambda m: m["published"], reverse=True)
        lead = min(members, key=lambda m: SOURCE_PRIORITY.get(m["source"], 9))
        seen_src, sources = set(), []
        for m in members:
            if m["source"] not in seen_src:
                seen_src.add(m["source"])
                sources.append(m["source"])
        scores = [m["score"] for m in members if m.get("score") is not None]
        firsts = [m.get("first_seen") or m["published"] for m in members]
        is_cve = key.upper().startswith("CVE-")
        score, ver = (max(scores) if scores else None), None
        rec = SCORES.get(key.upper()) if is_cve else None
        if score is None and rec and rec.get("score") is not None:
            score = rec["score"]
        if rec:
            ver = rec.get("ver")
        vendors = []
        for m in members:
            vendors += [v for v in m.get("vendors", []) if v not in vendors]
        if rec:
            vendors += [v for v in rec.get("vendors", []) if v not in vendors]
        score_state = "ok" if score is not None else ("pending" if (is_cve and rec is None) else "none")
        # when a CVSS score is known it decides "critical"; otherwise fall back to keywords
        critical = (score >= 9.0) if score is not None else any(m["critical"] for m in members)
        groups.append({
            "id": key,
            "cves": [key.upper()] if is_cve else lead["cves"],
            "title": lead["title"],
            "summary": lead["summary"],
            "link": lead["link"],
            "published": members[0]["published"],
            "first_published": members[-1]["published"],
            "first_seen": min(firsts),
            "last_seen": max(firsts),
            "zero_day": any(m["zero_day"] for m in members),
            "critical": critical,
            "kev": any(m["kev"] for m in members),
            "ransomware": any(m["ransomware"] for m in members),
            "vendors": vendors,
            "kind": "vuln" if (is_cve or any(m["source"] in SOURCE_PRIORITY for m in members)) else "news",
            "action": next((m.get("action") for m in members if m.get("action")), ""),
            "score": score, "cvss_ver": ver, "score_state": score_state,
            "sources": sources,
            "refs": [{"source": m["source"], "title": m["title"], "link": m["link"],
                      "published": m["published"], "summary": m["summary"]}
                     for m in members],
            "search": " ".join(f"{m['title']} {m['summary']}" for m in members),
        })
    groups.sort(key=lambda g: g["published"], reverse=True)
    return groups


# ------------------------------------------------------------- web UI -------
PAGE = r"""<!doctype html>
<html lang="en"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>VulnWatch</title>
<style>
:root{--bg:#f6f7f9;--card:#fff;--text:#1b1f24;--muted:#667085;--line:#e4e7ec;--tint:#f2f4f7;
--red:#d92d20;--orange:#dc6803;--blue:#1570ef;--purple:#7a5af8;--green:#12b76a;--star:#f79009}
@media (prefers-color-scheme:dark){:root{--bg:#0f1318;--card:#171c23;--text:#e6e9ee;
--muted:#8b95a5;--line:#262d37;--tint:#1e242c}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);
font:15px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
header{padding:20px 24px 8px;max-width:960px;margin:0 auto}
h1{margin:0;font-size:22px}
.sub{color:var(--muted);font-size:13px}
.bar{max-width:960px;margin:0 auto;padding:6px 24px;display:flex;flex-wrap:wrap;gap:8px;align-items:center}
.chip{border:1px solid var(--line);background:var(--card);color:var(--text);
padding:6px 12px;border-radius:999px;cursor:pointer;font-size:13px}
.chip.on{background:var(--text);color:var(--bg);border-color:var(--text)}
input,select,button.btn{border:1px solid var(--line);background:var(--card);color:var(--text);
padding:7px 10px;border-radius:8px;font-size:13px}
button.btn{cursor:pointer}
button.btn:hover{border-color:var(--muted)}
input[type=search]{flex:1;min-width:160px}
main{max-width:960px;margin:0 auto;padding:8px 24px 24px}
.row{background:var(--card);border:1px solid var(--line);border-radius:8px;
padding:7px 12px;margin:5px 0;cursor:pointer}
.row.new{border-left:3px solid var(--blue)}
.row:hover{border-color:var(--muted)}
.row.rev .ttl a,.row.rev .cveid{color:var(--muted)}
.l1{display:flex;gap:8px;align-items:center}
.cveid{font-family:ui-monospace,Menlo,monospace;font-size:12.5px;font-weight:600;
width:132px;flex:none;white-space:nowrap}
.ttl{flex:1;min-width:0;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;font-size:14px}
.ttl a{color:inherit;text-decoration:none}
.ttl a:hover{text-decoration:underline}
.dt{flex:none;color:var(--muted);font-size:12px;white-space:nowrap}
.ck{flex:none;margin:0;width:16px;height:16px;cursor:pointer}
.ic{flex:none;background:none;border:none;padding:2px;color:var(--muted);cursor:pointer;
display:flex;align-items:center;border-radius:6px}
.ic:hover{color:var(--text)}
.ic.on{color:var(--star)}
.l2{display:flex;flex-wrap:wrap;gap:6px;align-items:center;margin-top:3px;
font-size:11.5px;color:var(--muted);padding-left:48px}
.b{padding:1px 6px;border-radius:6px;font-weight:600;font-size:10.5px;color:#fff}
.b.zd{background:var(--red)}.b.cr{background:var(--orange)}.b.kev{background:var(--purple)}
.b.rw{background:#475467}.b.new{background:var(--green)}.b.stale{background:var(--orange)}
.pill{background:var(--line);color:var(--text);padding:1px 7px;border-radius:999px;font-size:10.5px}
.detail{display:none;font-size:13px;color:var(--muted);margin:6px 0 2px 48px;cursor:default}
.row.open .detail{display:block}
.row.open .ttl{white-space:normal}
.refs{margin-top:6px;border-top:1px solid var(--line);padding-top:6px}
.ref{display:flex;gap:10px;align-items:baseline;font-size:12.5px;padding:2px 0}
.rs{flex:none;width:132px;color:var(--muted);font-weight:600}
.rt{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.rt a{color:var(--blue);text-decoration:none}
.rt a:hover{text-decoration:underline}
.rd{flex:none;color:var(--muted)}
.b.news{background:#667085}
.dd{position:relative}
.dd .panel{display:none;position:absolute;z-index:30;top:calc(100% + 4px);left:0;width:300px;max-width:88vw;
background:var(--card);border:1px solid var(--line);border-radius:10px;padding:8px;box-shadow:0 8px 24px rgba(0,0,0,.18)}
.dd.open .panel{display:block}
.dd label{display:flex;gap:8px;align-items:center;padding:3px 4px;font-size:13px;cursor:pointer;border-radius:6px}
.dd label:hover{background:var(--tint)}
.dd .cnt{margin-left:auto;color:var(--muted);font-size:11.5px}
.dd .hd{font-size:11px;font-weight:700;color:var(--muted);text-transform:uppercase;letter-spacing:.04em;margin:8px 4px 2px}
.dd .acts{display:flex;gap:6px;flex-wrap:wrap;margin-bottom:6px}
.dd .note{font-size:12px;color:var(--muted);margin:4px 2px 6px}
.dd input[type=search],.dd .addrow input{width:100%}
.dd .vlist{max-height:260px;overflow:auto;margin:6px 0}
.dd .addrow{display:flex;gap:6px;border-top:1px solid var(--line);padding-top:8px}
button.btn.sm{padding:3px 9px;font-size:12px}
.xbtn{background:none;border:none;color:var(--muted);cursor:pointer;font-size:15px;line-height:1;padding:0 2px}
.xbtn:hover{color:var(--red)}
.lnk{background:none;border:none;color:var(--blue);cursor:pointer;padding:0;font-size:13px}
.vd{font-weight:600;color:var(--text)}
.sc{flex:none;width:92px;text-align:center;border-radius:6px;font-size:11px;font-weight:700;
padding:1px 0;color:#fff;white-space:nowrap}
.sc.crit{background:var(--red)}.sc.high{background:var(--orange)}
.sc.med{background:#eab308;color:#422006}.sc.low{background:#2e90fa}
.sc.na{color:var(--muted);font-weight:600}
button.btn.adv{padding:2px 9px;font-size:11.5px;flex:none}
footer{max-width:960px;margin:0 auto;padding:0 24px 40px;color:var(--muted);font-size:12px}
.src-bad{color:var(--red)}
.empty{padding:40px;text-align:center;color:var(--muted)}
@media (max-width:620px){
.l1{flex-wrap:wrap;gap:2px 8px}.cveid{width:auto}.sc{width:auto;padding:1px 7px}.ttl{flex-basis:100%;order:9}
.l2,.detail{padding-left:0;margin-left:0}.rs{width:auto}.ref{flex-wrap:wrap}.rt{flex-basis:100%;white-space:normal}}
</style></head><body>
<header>
  <h1>VulnWatch</h1>
  <div class="sub" id="status">Loading…</div>
</header>
<div class="bar">
  <button class="chip on" data-f="all">All</button>
  <button class="chip" data-f="unrev">Unreviewed</button>
  <button class="chip" data-f="zero_day">Zero-day / exploited</button>
  <button class="chip" data-f="critical">Critical</button>
  <button class="chip" data-f="watch" id="wchip">Watchlist</button>
</div>
<div class="bar">
  <input id="q" type="search" placeholder="Search title, CVE, vendor…">
  <div class="dd" id="srcDD"><button class="btn ddbtn" id="srcBtn">Sources: all</button><div class="panel" id="srcPanel"></div></div>
  <div class="dd" id="venDD"><button class="btn ddbtn" id="venBtn">Vendors</button><div class="panel" id="venPanel"></div></div>
  <select id="type"><option value="">All types</option><option value="vuln">Vulnerabilities</option><option value="news">News and updates</option></select>
  <button class="btn" id="expand">Expand all</button>
  <button class="btn" id="refresh">↻ Refresh</button>
</div>
<div class="sub" id="info" style="max-width:960px;margin:0 auto;padding:2px 24px 0"></div>
<main id="list"></main>
<footer>
  <div id="foot"></div>
  <div style="margin-top:8px">Checkbox = reviewed. Star = watchlist. Advisory = opens Claude with your vulnerability-advisory skill. News = an article with no CVE record yet. Starred items always show, even if the vendor filter would hide them. Stars, reviewed marks and filter choices are saved in this browser.</div>
</footer>
<script>
const $ = s => document.querySelector(s);
let DATA = {items: [], sources: {}, updated: null, claude_desktop: false};
let filter = 'all', allOpen = false;
const openKeys = {};
let pendingTimer;
const lastVisit = Number(localStorage.getItem('lastVisit') || 0);

function loadStore(n) { try { return JSON.parse(localStorage.getItem(n) || '{}'); } catch (e) { return {}; } }
function saveStore(n, v) { try { localStorage.setItem(n, JSON.stringify(v)); } catch (e) {} }
let starred = loadStore('starred'), reviewed = loadStore('reviewed');

const clean = t => t.replace(/^CVE-\d{4}-\d{4,7}[:\s-]*/i, '') || t;
const esc = s => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
const cveOf = it => /^CVE-\d{4}-\d{4,7}$/i.test(it.id) ? it.id.toUpperCase() : '';
const isStale = it => reviewed[it.id] && reviewed[it.id] < it.refs.length;
const isRev = it => reviewed[it.id] && !isStale(it);
function fmtDate(iso) {
  return new Date(iso).toLocaleDateString('en-GB', {day: 'numeric', month: 'short', year: 'numeric'});
}
function ago(iso) {
  const s = (Date.now() - new Date(iso)) / 1000;
  if (s < 3600) return Math.max(1, Math.round(s / 60)) + 'm ago';
  if (s < 86400) return Math.round(s / 3600) + 'h ago';
  return Math.round(s / 86400) + 'd ago';
}
function sevOf(x) {
  if (x >= 9) return {cls: 'crit', label: 'Critical'};
  if (x >= 7) return {cls: 'high', label: 'High'};
  if (x >= 4) return {cls: 'med', label: 'Medium'};
  return {cls: 'low', label: 'Low'};
}
function badge(text, cls) {
  const b = document.createElement('span');
  b.className = 'b ' + cls; b.textContent = text; return b;
}
function starSvg(on) {
  return '<svg width="16" height="16" viewBox="0 0 24 24" fill="' + (on ? 'currentColor' : 'none') +
    '" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"><polygon points="12,3 14.6,9 21,9.5 16,13.8 17.7,20.2 12,16.8 6.3,20.2 8,13.8 3,9.5 9.4,9"/></svg>';
}

/* ---------- advisory (hands off to your Claude skill) ---------- */
function openClaude(it) {
  const cve = cveOf(it);
  if (!cve) return;
  const q = encodeURIComponent('Use my vulnerability-advisory skill to create an advisory for ' + cve);
  if (DATA.claude_desktop) window.location.href = 'claude://claude.ai/new?q=' + q;
  else window.open('https://claude.ai/new?q=' + q, '_blank', 'noopener');
}

/* ---------- filters: sources and vendors (multi-select) ---------- */
const UNID = '(Unidentified)';
let srcOff = loadStore('srcOff');   // {sourceName: 1} = hidden sources
let vs = loadStore('vendors');      // {all, picked: {}, custom: []}
let venBuilt = false;
const escRe = s => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const reCache = {};
const customRe = c => reCache[c] || (reCache[c] = new RegExp('(^|[^a-z0-9])' + escRe(c.toLowerCase()) + '([^a-z0-9]|$)'));
const customHit = (it, c) => (it.vendors || []).some(v => v.toLowerCase() === c.toLowerCase()) ||
  customRe(c).test((it.search || '').toLowerCase());
const mkBtn = (t, fn) => { const b = document.createElement('button'); b.className = 'btn sm'; b.textContent = t; b.onclick = fn; return b; };

function initVendors() {
  if (!vs.picked) {
    vs = {all: false, picked: {}, custom: []};
    (DATA.priority_vendors || []).forEach(v => { vs.picked[v] = 1; });
    saveStore('vendors', vs);
  }
}
function vendorMatch(it) {
  if (vs.all) return true;
  const picked = vs.picked || {}, vend = it.vendors || [];
  if (vend.some(v => picked[v])) return true;
  for (const c of vs.custom || []) if (picked[c] && customHit(it, c)) return true;
  return !!picked[UNID] && !vend.length;
}
function closeDDs() { document.querySelectorAll('.dd.open').forEach(d => d.classList.remove('open')); }
function setupDD(sel) {
  const dd = $(sel);
  dd.querySelector('.ddbtn').onclick = e => {
    e.stopPropagation();
    const was = dd.classList.contains('open');
    closeDDs();
    if (!was) dd.classList.add('open');
  };
  dd.querySelector('.panel').onclick = e => e.stopPropagation();
}
document.addEventListener('click', closeDDs);
document.addEventListener('keydown', e => { if (e.key === 'Escape') closeDDs(); });

function buildSrcPanel() {
  const p = $('#srcPanel'); p.replaceChildren();
  const names = Object.keys(DATA.sources);
  const acts = document.createElement('div'); acts.className = 'acts';
  acts.append(
    mkBtn('All', () => { srcOff = {}; saveStore('srcOff', srcOff); buildSrcPanel(); render(); }),
    mkBtn('None', () => { srcOff = {}; names.forEach(n => { srcOff[n] = 1; }); saveStore('srcOff', srcOff); buildSrcPanel(); render(); }));
  p.appendChild(acts);
  for (const n of names) {
    const lab = document.createElement('label');
    const cb = document.createElement('input'); cb.type = 'checkbox'; cb.checked = !srcOff[n];
    cb.onchange = () => { if (cb.checked) delete srcOff[n]; else srcOff[n] = 1; saveStore('srcOff', srcOff); render(); };
    const nm = document.createElement('span'); nm.textContent = n;
    const ct = document.createElement('span'); ct.className = 'cnt';
    ct.textContent = DATA.items.filter(i => i.sources.includes(n)).length;
    lab.append(cb, nm, ct); p.appendChild(lab);
  }
}
function buildVenSkeleton() {
  const p = $('#venPanel'); p.replaceChildren();
  const prio = () => DATA.priority_vendors || [];
  const acts = document.createElement('div'); acts.className = 'acts';
  acts.append(
    mkBtn('Priority only', () => { vs.all = false; vs.picked = {}; prio().forEach(v => { vs.picked[v] = 1; }); saveStore('vendors', vs); renderVenList(); render(); }),
    mkBtn('All vendors', () => { vs.all = true; saveStore('vendors', vs); renderVenList(); render(); }),
    mkBtn('None', () => { vs.all = false; vs.picked = {}; saveStore('vendors', vs); renderVenList(); render(); }));
  const note = document.createElement('div'); note.id = 'venNote'; note.className = 'note';
  const search = document.createElement('input'); search.id = 'venSearch'; search.type = 'search';
  search.placeholder = 'Find a vendor…'; search.oninput = renderVenList;
  const list = document.createElement('div'); list.id = 'venList'; list.className = 'vlist';
  const add = document.createElement('div'); add.className = 'addrow';
  const ai = document.createElement('input'); ai.id = 'venAdd'; ai.placeholder = "Add a client's vendor (e.g. Veeam)";
  const doAdd = () => {
    const name = ai.value.trim().slice(0, 40);
    if (!name) return;
    const known = [].concat(prio(), vs.custom || [], Object.keys(vendorCounts().c))
      .find(v => v.toLowerCase() === name.toLowerCase());
    if (known) vs.picked[known] = 1;
    else { (vs.custom = vs.custom || []).push(name); vs.picked[name] = 1; }
    vs.all = false; ai.value = '';
    saveStore('vendors', vs); renderVenList(); render();
  };
  ai.onkeydown = e => { if (e.key === 'Enter') doAdd(); };
  add.append(ai, mkBtn('Add', doAdd));
  p.append(acts, note, search, list, add);
}
function vendorCounts() {
  const c = {}; let unid = 0;
  for (const it of DATA.items) {
    if (!(it.vendors || []).length) unid++;
    for (const v of it.vendors || []) c[v] = (c[v] || 0) + 1;
  }
  return {c, unid};
}
function renderVenList() {
  const list = $('#venList'); if (!list) return;
  const st = list.scrollTop; list.replaceChildren();
  const {c, unid} = vendorCounts();
  const prio = DATA.priority_vendors || [], customs = vs.custom || [];
  const q = ($('#venSearch').value || '').trim().toLowerCase();
  $('#venNote').textContent = vs.all
    ? 'Vendor filter is off: all vendors are shown. Tick a vendor to turn it back on.'
    : 'Showing only the ticked vendors. Starred items always show.';
  const others = Object.keys(c).filter(v => !prio.includes(v) && !customs.includes(v))
    .sort((a, b) => c[b] - c[a] || a.localeCompare(b));
  const section = (title, names, kind) => {
    const rows = names.filter(n => !q || n.toLowerCase().includes(q));
    if (!rows.length) return;
    const h = document.createElement('div'); h.className = 'hd'; h.textContent = title; list.appendChild(h);
    for (const name of rows) {
      const lab = document.createElement('label');
      const cb = document.createElement('input'); cb.type = 'checkbox'; cb.checked = !!(vs.picked || {})[name];
      cb.onchange = () => {
        if (cb.checked) vs.picked[name] = 1; else delete vs.picked[name];
        vs.all = false; saveStore('vendors', vs); renderVenList(); render();
      };
      const nm = document.createElement('span'); nm.textContent = name;
      const ct = document.createElement('span'); ct.className = 'cnt';
      ct.textContent = kind === 'custom' ? DATA.items.filter(i => customHit(i, name)).length
                     : kind === 'unid' ? unid : (c[name] || 0);
      lab.append(cb, nm, ct);
      if (kind === 'custom') {
        const x = document.createElement('button'); x.className = 'xbtn'; x.textContent = '×';
        x.title = 'Remove ' + name; x.setAttribute('aria-label', 'Remove ' + name);
        x.onclick = e => {
          e.preventDefault(); e.stopPropagation();
          vs.custom = vs.custom.filter(v => v !== name); delete vs.picked[name];
          saveStore('vendors', vs); renderVenList(); render();
        };
        lab.appendChild(x);
      }
      list.appendChild(lab);
    }
  };
  section('Priority vendors', prio, 'prio');
  section("My clients' vendors", customs, 'custom');
  section('Other vendors seen in the feeds', others, 'other');
  section('Not identified', [UNID], 'unid');
  list.scrollTop = st;
}
function updateLabels() {
  const names = Object.keys(DATA.sources), off = names.filter(n => srcOff[n]).length;
  $('#srcBtn').textContent = off ? 'Sources: ' + (names.length - off) + ' of ' + names.length : 'Sources: all';
  const prio = DATA.priority_vendors || [], picked = vs.picked || {}, n = Object.keys(picked).length;
  const isPrio = prio.length && n === prio.length && prio.every(v => picked[v]);
  $('#venBtn').textContent = vs.all ? 'Vendors: all' : (isPrio ? 'Vendors: priority (' + n + ')' : 'Vendors: ' + n + ' selected');
}
function refreshFilters() {
  buildSrcPanel();
  if (!venBuilt) { buildVenSkeleton(); venBuilt = true; }
  renderVenList();
}

/* ---------- list ---------- */
function render() {
  const q = $('#q').value.trim().toLowerCase();
  const srcOffN = Object.keys(srcOff).length;
  const list = $('#list');
  list.replaceChildren();
  let shown = 0, vendorHidden = 0;
  for (const it of DATA.items) {
    const isW = !!starred[it.id];
    if (filter === 'zero_day' && !it.zero_day) continue;
    if (filter === 'critical' && !it.critical) continue;
    if (filter === 'watch' && !isW) continue;
    if (filter === 'unrev' && isRev(it)) continue;
    if ($('#type').value && it.kind !== $('#type').value) continue;
    if (srcOffN && it.sources.every(x => srcOff[x])) continue;
    if (q && !((it.search || '') + ' ' + it.cves.join(' ')).toLowerCase().includes(q)) continue;
    if (!isW && !vendorMatch(it)) { vendorHidden++; continue; }
    shown++;
    const rev = isRev(it);
    const isNew = !rev && lastVisit && new Date(it.first_seen) > lastVisit;
    const row = document.createElement('div');
    row.className = 'row' + (isNew ? ' new' : '') + (rev ? ' rev' : '') +
      ((allOpen || openKeys[it.id]) ? ' open' : '');

    const l1 = document.createElement('div'); l1.className = 'l1';
    const ck = document.createElement('input'); ck.type = 'checkbox'; ck.className = 'ck';
    ck.checked = !!rev; ck.title = 'Mark as reviewed';
    ck.setAttribute('aria-label', 'Mark ' + it.id + ' as reviewed');
    ck.onclick = e => e.stopPropagation();
    ck.onchange = () => {
      if (ck.checked) reviewed[it.id] = it.refs.length; else delete reviewed[it.id];
      saveStore('reviewed', reviewed); render();
    };
    const sb = document.createElement('button'); sb.className = 'ic' + (isW ? ' on' : '');
    sb.innerHTML = starSvg(isW); sb.title = isW ? 'Remove from watchlist' : 'Add to watchlist';
    sb.setAttribute('aria-label', sb.title);
    sb.onclick = e => {
      e.stopPropagation();
      if (starred[it.id]) delete starred[it.id]; else starred[it.id] = 1;
      saveStore('starred', starred); render();
    };
    const cve = document.createElement('span'); cve.className = 'cveid';
    cve.textContent = it.cves[0] || 'No CVE yet';
    const sc = document.createElement('span'); sc.className = 'sc';
    if (it.score != null) {
      const sv = sevOf(it.score);
      sc.classList.add(sv.cls);
      sc.textContent = it.score.toFixed(1) + ' ' + sv.label;
      sc.title = 'CVSS base score ' + it.score.toFixed(1) + (it.cvss_ver ? ' (v' + it.cvss_ver + ')' : '') + ' - ' + sv.label;
    } else if (it.cves.length && it.kind === 'vuln' || it.score_state === 'pending') {
      sc.classList.add('na');
      sc.textContent = it.score_state === 'pending' ? '…' : '—';
      sc.title = it.score_state === 'pending' ? 'Looking up the CVSS score from NVD' : 'No CVSS score published yet';
    }
    const ttl = document.createElement('span'); ttl.className = 'ttl';
    const title = clean(it.title); ttl.title = title;
    const a = document.createElement('a');
    a.href = it.link; a.target = '_blank'; a.rel = 'noopener noreferrer';
    a.textContent = title; ttl.appendChild(a);
    let mb = null;
    if (cveOf(it)) {
      mb = document.createElement('button'); mb.className = 'btn adv'; mb.textContent = 'Advisory';
      mb.title = 'Open Claude with your vulnerability-advisory skill';
      mb.setAttribute('aria-label', 'Create advisory for ' + it.id + ' in Claude');
      mb.onclick = e => { e.stopPropagation(); openClaude(it); };
    }
    const dt = document.createElement('span'); dt.className = 'dt'; dt.textContent = fmtDate(it.published);
    l1.append(ck, sb, cve, sc, ttl);
    if (mb) l1.append(mb);
    l1.append(dt);
    row.appendChild(l1);

    const l2 = document.createElement('div'); l2.className = 'l2';
    if (it.kind === 'news') l2.appendChild(badge('NEWS', 'news'));
    if (isNew) l2.appendChild(badge('NEW', 'new'));
    if (isStale(it)) l2.appendChild(badge('NEW REFERENCE SINCE REVIEW', 'stale'));
    if (it.zero_day) l2.appendChild(badge(it.kev ? 'EXPLOITED' : 'ZERO-DAY', 'zd'));
    if (it.critical && it.score == null) l2.appendChild(badge('CRITICAL', 'cr'));
    if (it.kev && !it.zero_day) l2.appendChild(badge('KEV', 'kev'));
    if (it.ransomware) l2.appendChild(badge('RANSOMWARE', 'rw'));
    if ((it.vendors || []).length) {
      const vd = document.createElement('span'); vd.className = 'vd';
      vd.textContent = it.vendors.slice(0, 2).join(', ') + (it.vendors.length > 2 ? ' +' + (it.vendors.length - 2) : '');
      vd.title = 'Vendors: ' + it.vendors.join(', ');
      l2.appendChild(vd);
    }
    const info = document.createElement('span');
    info.textContent = it.sources.slice(0, 2).join(', ') +
      (it.sources.length > 2 ? ' +' + (it.sources.length - 2) : '') + ' · ' + ago(it.published) +
      (it.cves.length > 1 ? ' · ' + it.cves.length + ' CVEs' : '');
    l2.appendChild(info);
    if (it.refs.length > 1) {
      const pill = document.createElement('span'); pill.className = 'pill';
      pill.textContent = it.refs.length + ' references'; l2.appendChild(pill);
    }
    row.appendChild(l2);

    const detail = document.createElement('div'); detail.className = 'detail';
    detail.onclick = e => e.stopPropagation();
    const sum = document.createElement('div');
    sum.textContent = (it.summary || '') + (it.cves.length > 1 ? '  [' + it.cves.join(', ') + ']' : '');
    detail.appendChild(sum);
    if (it.refs.length > 1) {
      const refs = document.createElement('div'); refs.className = 'refs';
      for (const r of it.refs) {
        const line = document.createElement('div'); line.className = 'ref';
        const rs = document.createElement('span'); rs.className = 'rs'; rs.textContent = r.source;
        const rt = document.createElement('span'); rt.className = 'rt';
        const ra = document.createElement('a');
        ra.href = r.link; ra.target = '_blank'; ra.rel = 'noopener noreferrer';
        ra.textContent = clean(r.title); rt.title = ra.textContent; rt.appendChild(ra);
        const rd = document.createElement('span'); rd.className = 'rd'; rd.textContent = fmtDate(r.published);
        line.append(rs, rt, rd); refs.appendChild(line);
      }
      detail.appendChild(refs);
    }
    row.appendChild(detail);

    row.onclick = e => {
      if (e.target.closest('a')) return;
      if (openKeys[it.id]) delete openKeys[it.id]; else openKeys[it.id] = 1;
      render();
    };
    list.appendChild(row);
  }
  if (!shown) {
    const e = document.createElement('div'); e.className = 'empty';
    e.textContent = DATA.items.length ? 'Nothing matches these filters.' : 'No data yet. First fetch may take a few seconds.';
    list.appendChild(e);
  }
  const infoEl = $('#info'); infoEl.replaceChildren();
  infoEl.append(document.createTextNode(shown + ' shown' +
    (vendorHidden ? ' · ' + vendorHidden + ' hidden by the vendor filter ' : '')));
  if (vendorHidden) {
    const lk = document.createElement('button'); lk.className = 'lnk'; lk.textContent = 'Show all vendors';
    lk.onclick = () => { vs.all = true; saveStore('vendors', vs); renderVenList(); render(); };
    infoEl.appendChild(lk);
  }
  updateLabels();
  const n = DATA.items.length;
  const zd = DATA.items.filter(i => i.zero_day).length;
  const unrev = DATA.items.filter(i => !isRev(i)).length;
  const wn = DATA.items.filter(i => starred[i.id]).length;
  $('#status').textContent = n + ' vulnerabilities · ' + zd + ' zero-day/exploited · ' + unrev +
    ' unreviewed · updated ' + (DATA.updated ? ago(DATA.updated) : 'never');
  $('#wchip').textContent = 'Watchlist (' + wn + ')';
}
function renderMeta() {
  const foot = $('#foot'); foot.replaceChildren();
  for (const [name, s] of Object.entries(DATA.sources)) {
    const span = document.createElement('div');
    span.className = s.ok ? '' : 'src-bad';
    span.textContent = (s.ok ? '✓ ' : '✗ ') + name + (s.ok ? ' (' + s.count + ')' : ' – ' + s.error);
    foot.appendChild(span);
  }
}
async function load() {
  try {
    const r = await fetch('/api/items');
    DATA = await r.json();
  } catch (e) { $('#status').textContent = 'Cannot reach the local server.'; return; }
  renderMeta(); initVendors(); refreshFilters(); render();
  clearTimeout(pendingTimer);
  if (DATA.items.some(i => i.score_state === 'pending')) pendingTimer = setTimeout(load, 20000);
}
document.querySelectorAll('[data-f]').forEach(b => b.onclick = () => {
  document.querySelectorAll('[data-f]').forEach(x => x.classList.remove('on'));
  b.classList.add('on'); filter = b.dataset.f; render();
});
$('#q').oninput = render;
setupDD('#srcDD'); setupDD('#venDD');
$('#type').onchange = render;
$('#expand').onclick = () => {
  allOpen = !allOpen; $('#expand').textContent = allOpen ? 'Collapse all' : 'Expand all'; render();
};
$('#refresh').onclick = async () => {
  $('#status').textContent = 'Refreshing…';
  await fetch('/api/refresh', {method: 'POST'});
  setTimeout(load, 6000);
};
load();
setInterval(load, 5 * 60 * 1000);
setTimeout(() => localStorage.setItem('lastVisit', Date.now()), 8000);
</script></body></html>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ctype="application/json"):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", f"{ctype}; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/":
            self._send(200, PAGE, "text/html")
        elif parsed.path == "/api/items":
            with LOCK:
                items = group_items(list(STATE["items"].values()))
                payload = {"items": items, "sources": STATE["sources"],
                           "updated": STATE["updated"], "claude_desktop": CLAUDE_DESKTOP,
                           "priority_vendors": PRIORITY_VENDORS}
            self._send(200, json.dumps(payload))
        else:
            self._send(404, "{}")

    def do_POST(self):
        if self.path == "/api/refresh":
            threading.Thread(target=refresh, daemon=True).start()
            self._send(202, "{}")
        else:
            self._send(404, "{}")


def main():
    load_cache()
    threading.Thread(target=background_loop, daemon=True).start()
    server = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    print(f"VulnWatch running at http://127.0.0.1:{PORT}  (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nBye.")


if __name__ == "__main__":
    main()

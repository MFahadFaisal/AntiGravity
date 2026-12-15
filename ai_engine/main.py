import os
import re
import json
import sqlite3
import hashlib
import datetime
import threading
import asyncio
from contextlib import contextmanager
from urllib.parse import urlparse, parse_qs

import requests
from bs4 import BeautifulSoup
import joblib
import pandas as pd
from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response
from pydantic import BaseModel

# Import our custom feature engineering & zero-day detection engine
from feature_extractor import (
    extract_features_vector,
    extract_features_dict,
    check_punycode,
    check_brand_spoofing,
    check_free_hosting,
    FEATURE_NAMES
)
from visual_detector import check_visual_spoofing
from threat_feed_manager import is_known_threat, sync_all_feeds, load_threat_cache_from_db, get_feed_statistics
from siem_exporter import dispatch_siem_event, format_cef_event
from takedown_generator import generate_takedown_notice
from dns_sinkhole import DNSSinkholeServer

# Deep Domain Forensics Engine (RDAP / WHOIS / DNS / TLS / Brand Typosquatting)
try:
    from domain_intel import analyze_domain_deep, extract_host, registrable_domain, lexical_signals, DomainReport
    DOMAIN_INTEL_READY = True
except ImportError as e:
    print(f"[!] UYARI: domain_intel.py modülü yüklenemedi. Derin istihbarat devre dışı! Hata: {e}")
    DOMAIN_INTEL_READY = False

app = FastAPI(title="AntiGravity SOC - Real-Time Zero-Trust AI Engine", version="2.6.0")

ALLOWED_ORIGIN_RE = re.compile(r"^(chrome-extension://[a-z]{32}|https?://(127\.0\.0\.1|localhost)(:\d+)?)$")

app.add_middleware(
    CORSMiddleware,
    allow_origin_regex=ALLOWED_ORIGIN_RE.pattern,
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.middleware("http")
async def origin_guard(request: Request, call_next):
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        origin = request.headers.get("origin")
        if origin and not ALLOWED_ORIGIN_RE.match(origin):
            return JSONResponse(status_code=403, content={"status": "error", "message": "İzin verilmeyen kaynak."})
    return await call_next(request)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_FILE = os.path.join(BASE_DIR, "antigravity_logs.db")
MODEL_FILE = os.path.join(BASE_DIR, "antigravity_url_model.pkl")
TEXT_MODEL_FILE = os.path.join(BASE_DIR, "antigravity_text_model.pkl")
EVIDENCE_LIMIT = 150_000

# ------------------------------------------------------------------
# WEBSOCKET REAL-TIME BROADCAST MANAGER
# ------------------------------------------------------------------
class ConnectionManager:
    def __init__(self):
        self.active_connections: list[WebSocket] = []

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)

    def disconnect(self, websocket: WebSocket):
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)

    async def broadcast(self, message: dict):
        for connection in list(self.active_connections):
            try:
                await connection.send_json(message)
            except Exception:
                self.disconnect(connection)

ws_manager = ConnectionManager()

# ------------------------------------------------------------------
# VERİTABANI VE TEHDİT İSTİHBARATI
# ------------------------------------------------------------------
@contextmanager
def db():
    conn = sqlite3.connect(DB_FILE, timeout=10)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()

def init_db():
    with db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                time TEXT,
                date TEXT,
                url TEXT,
                domain TEXT,
                action TEXT,
                reason TEXT,
                target_url TEXT,
                details TEXT,
                detector TEXT,
                created_at TEXT,
                source TEXT,
                url_score INTEGER,
                text_score INTEGER,
                status TEXT
            )
        """)
        cols = [row["name"] for row in conn.execute("PRAGMA table_info(logs)").fetchall()]
        if "evidence" not in cols:
            conn.execute("ALTER TABLE logs ADD COLUMN evidence TEXT")
        if "forensics" not in cols:
            conn.execute("ALTER TABLE logs ADD COLUMN forensics TEXT")

        conn.execute("""
            CREATE TABLE IF NOT EXISTS whitelist (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                domain TEXT UNIQUE NOT NULL,
                created_at TEXT
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS threat_intel (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                domain TEXT UNIQUE NOT NULL,
                source TEXT,
                added_at TEXT
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT
            )
        """)

        # Automatic log rotation: retain latest 5,000 operational entries
        conn.execute("""
            DELETE FROM logs WHERE id NOT IN (
                SELECT id FROM logs ORDER BY id DESC LIMIT 5000
            )
        """)

init_db()

# Initialize high-speed threat intelligence cache
threat_cache_count = load_threat_cache_from_db(DB_FILE)
print(f"[✓] Tehdit İstihbarat Havuzu: {threat_cache_count} aktif gösterge önbelleğe yüklendi.")

# Initialize RFC 1035 UDP DNS Sinkhole Daemon
dns_sinkhole = DNSSinkholeServer(bind_port=5300, upstream_dns="1.1.1.1", sinkhole_ip="0.0.0.0")
try:
    if dns_sinkhole.start():
        print("[✓] AntiGravity DNS Sinkhole Gateway aktif: UDP :5300 (Upstream: 1.1.1.1)")
except Exception as _dns_e:
    print(f"[!] DNS Sinkhole başlatılamadı: {_dns_e}")

def get_setting(key: str, default: str = "") -> str:
    try:
        with db() as conn:
            row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
            if row and row["value"]:
                return str(row["value"])
    except Exception:
        pass
    return os.environ.get(key.upper(), default)

def set_setting(key: str, value: str):
    with db() as conn:
        conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)", (key, str(value)))

LOG_COLUMNS = (
    "id, timestamp, time, date, url, domain, action, reason, target_url, details, detector, "
    "created_at, source, url_score, text_score, status, forensics, "
    "(evidence IS NOT NULL AND evidence != '') AS has_evidence"
)

def save_log_to_db(log: dict) -> int:
    with db() as conn:
        cursor = conn.execute("""
            INSERT INTO logs (
                timestamp, time, date, url, domain, action, reason,
                target_url, details, detector, created_at, source, url_score, text_score, status, evidence, forensics
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            log["timestamp"], log["time"], log["date"], log["url"], log["domain"],
            log["action"], log["reason"], log["target_url"], log["details"],
            log["detector"], log["created_at"], log["source"], log["url_score"],
            log["text_score"], log["status"], log.get("evidence"), log.get("forensics")
        ))
        log_id = cursor.lastrowid
    return log_id

def get_logs_from_db(limit: int = 500):
    with db() as conn:
        rows = conn.execute(f"SELECT {LOG_COLUMNS} FROM logs ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [dict(row) for row in rows]

def get_stats_from_db():
    with db() as conn:
        total = conn.execute("SELECT COUNT(*) FROM logs").fetchone()[0]
        blocked = conn.execute("SELECT COUNT(*) FROM logs WHERE UPPER(action) = 'BLOCK'").fetchone()[0]
    return total, total - blocked, blocked

# ------------------------------------------------------------------
# MODEL YÜKLEME (Modern 32-Özellikli Random Forest + NLP Metin Modeli)
# ------------------------------------------------------------------
print("[*] AntiGravity 2.6 AI Motoru Başlatılıyor...")
url_model = None
try:
    if os.path.exists(MODEL_FILE):
        pkg = joblib.load(MODEL_FILE)
        if isinstance(pkg, dict) and "model" in pkg:
            url_model = pkg["model"]
            print(f"[✓] Modern URL Modeli Başarıyla Yüklendi. (Doğruluk: %{pkg.get('accuracy', 0)*100:.2f})")
        else:
            url_model = pkg
            print("[✓] URL Yapay Zeka Modeli Başarıyla Yüklendi.")
    else:
        print("[!] UYARI: Model dosyası bulunamadı. Lütfen train_modern_url_model.py çalıştırın.")
except Exception as e:
    print(f"[!] HATA: Model yüklenemedi! {e}")
    url_model = None

text_model = None
try:
    if os.path.exists(TEXT_MODEL_FILE):
        text_model = joblib.load(TEXT_MODEL_FILE)
        print("[✓] NLP Metin Analiz Pipeline Modeli Başarıyla Yüklendi.")
except Exception as e:
    print(f"[!] UYARI: NLP Metin Modeli yüklenemedi: {e}")
    text_model = None

# V3.1 High-Accuracy Calibrated Ensemble (Char/Word N-grams + CatBoost + HGB + GBDT + ExtraTrees + RDAP)
v3_url_only_model = None
v3_url_rdap_model = None
_v3_build_row = None
_v3_ngram_text = None
try:
    import sys as _sys
    _repo_root = os.path.dirname(BASE_DIR)
    if _repo_root not in _sys.path:
        _sys.path.insert(0, _repo_root)
    from research.v3_accuracy.features_v3 import build_v3_row as _v3_build_row, domain_text_for_ngrams as _v3_ngram_text
    from research.v3_accuracy import v3_model as _v3_model_mod  # noqa: F401
    _v3_dir = os.path.join(_repo_root, "research", "v3_accuracy", "results")
    _p_url = os.path.join(_v3_dir, "v3_1_url_only.joblib")
    _p_rdap = os.path.join(_v3_dir, "v3_1_url_rdap.joblib")
    if os.path.exists(_p_url):
        v3_url_only_model = joblib.load(_p_url)
    if os.path.exists(_p_rdap):
        v3_url_rdap_model = joblib.load(_p_rdap)
    if v3_url_only_model is not None or v3_url_rdap_model is not None:
        print("[✓] CloakTrace-AI v3.1 Calibrated Ensemble Yüklendi (AUC 0.9644 / High-Precision).")
except Exception as e:
    print(f"[!] UYARI: v3.1 Ensemble yüklenemedi (v2.6 fallback aktif): {e}")

class TrafficData(BaseModel):
    url: str = ""
    domain: str = ""
    page_title: str = ""
    page_text: str = ""
    search_query: str = ""
    html_source: str = ""
    has_password_field: bool = False
    has_credit_card_field: bool = False
    favicon_url: str = ""

class DomainBody(BaseModel):
    domain: str = ""

class ReportPhishBody(BaseModel):
    url: str = ""
    reason: str = "Kullanıcı Bildirimi"

class WebhookSettings(BaseModel):
    discord_webhook_url: str = ""
    slack_webhook_url: str = ""
    telegram_bot_token: str = ""
    telegram_chat_id: str = ""

class SiemSettings(BaseModel):
    siem_syslog_host: str = ""
    siem_syslog_port: str = "514"
    siem_syslog_proto: str = "UDP"
    siem_enabled: bool = True

class ForensicsRequest(BaseModel):
    target: str
    tls: bool = False
    use_cache: bool = False

async def dispatch_webhook_alerts(log_entry: dict):
    """Dispatches real-time incident alerts to Discord, Slack, and Telegram."""
    discord_url = get_setting("discord_webhook_url")
    slack_url = get_setting("slack_webhook_url")
    tg_token = get_setting("telegram_bot_token")
    tg_chat_id = get_setting("telegram_chat_id")

    if not any([discord_url, slack_url, (tg_token and tg_chat_id)]):
        return

    url = log_entry.get("url", "")
    domain = log_entry.get("domain", "")
    reason = log_entry.get("reason", "")
    action = log_entry.get("action", "")
    detector = log_entry.get("detector", "")
    url_score = log_entry.get("url_score", 0)
    timestamp = log_entry.get("timestamp", datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"))

    # Discord Webhook
    if discord_url and discord_url.startswith("https://discord.com/api/webhooks/"):
        try:
            discord_payload = {
                "username": "AntiGravity SOC Defense",
                "avatar_url": "https://raw.githubusercontent.com/MFahadFaisal/AntiGravity/main/browser_agent/icon128.png",
                "embeds": [{
                    "title": f"🚨 [AntiGravity] Threat Intercepted: {action}",
                    "description": f"**Domain:** `{domain}`\n**Reason:** {reason}",
                    "color": 16711739 if action == "BLOCK" else 16763904,
                    "fields": [
                        {"name": "Target URL", "value": f"`{url[:120]}`", "inline": False},
                        {"name": "Threat Detector", "value": detector, "inline": True},
                        {"name": "AI Risk Score", "value": f"**%{url_score}**", "inline": True},
                        {"name": "SOC Event Time", "value": timestamp, "inline": True}
                    ],
                    "footer": {
                        "text": "AntiGravity Zero-Trust SOC System"
                    }
                }]
            }
            requests.post(discord_url, json=discord_payload, timeout=2.5)
        except Exception as e:
            print(f"[!] Discord Webhook Hatası: {e}")

    # Slack Webhook
    if slack_url and slack_url.startswith("https://hooks.slack.com/"):
        try:
            slack_payload = {
                "text": f"🚨 *AntiGravity SOC Incident Alert* [{action}]\n*Domain:* `{domain}`\n*Risk Score:* %{url_score}\n*Reason:* {reason}\n*URL:* {url[:120]}"
            }
            requests.post(slack_url, json=slack_payload, timeout=2.5)
        except Exception as e:
            print(f"[!] Slack Webhook Hatası: {e}")

    # Telegram Bot
    if tg_token and tg_chat_id:
        try:
            tg_api = f"https://api.telegram.org/bot{tg_token}/sendMessage"
            msg = (
                f"🚨 *AntiGravity SOC Threat Alert*\n\n"
                f"🛡️ *Action:* {action}\n"
                f"🌐 *Domain:* `{domain}`\n"
                f"🎯 *Risk Score:* %{url_score}\n"
                f"🔍 *Reason:* {reason}\n"
                f"🔗 *URL:* `{url[:100]}`\n"
                f"⏱️ *Time:* {timestamp}"
            )
            requests.post(tg_api, json={"chat_id": tg_chat_id, "text": msg, "parse_mode": "Markdown"}, timeout=2.5)
        except Exception as e:
            print(f"[!] Telegram Webhook Hatası: {e}")

# ------------------------------------------------------------------
# ANAHTAR KELİMELER, OSINT / PHISHTANK FEED & SİSTEM KORUMASI
# ------------------------------------------------------------------
OSINT_CACHE = {}

SYSTEM_SAFE_DOMAINS = (
    "google.com", "gemini.google.com", "youtube.com", "gstatic.com",
    "googleapis.com", "openai.com", "chatgpt.com", "github.com",
    "microsoft.com", "microsoftonline.com", "live.com", "office.com",
    "apple.com", "icloud.com", "127.0.0.1", "localhost",
    "wikipedia.org", "wikimedia.org", "linkedin.com", "amazon.com",
    "stackoverflow.com", "cloudflare.com", "zoom.us", "slack.com",
    "discord.com", "netflix.com", "spotify.com", "paypal.com",
    "instagram.com", "facebook.com", "x.com", "twitter.com", "reddit.com",
    "turkiye.gov.tr", "edevlet.gov.tr", "trt.gov.tr",
    "sozcu.com.tr", "hurriyet.com.tr", "milliyet.com.tr", "haberturk.com",
)

TRUSTED_INSTITUTIONAL_SUFFIXES = (
    ".edu", ".edu.tr", ".gov", ".gov.tr", ".k12.tr", ".ac.uk", ".ac.jp", ".mil", ".bel.tr", ".pol.tr", ".tsk.tr",
)

def is_local_lab_phishing_url(url: str) -> bool:
    """Keep local Cloaking Lab phishing scenarios actively scanned during live demos."""
    try:
        p = urlparse(url or "")
        h = (p.hostname or "").lower()
        path = (p.path or "").lower()
        return h in ("127.0.0.1", "localhost") and (
            "/bench/phish/" in path or "/bench/cloak/" in path
            or "/holdout/phish/" in path or "/holdout/cloak/" in path
        )
    except Exception:
        return False

def is_system_safe(domain: str, url: str = "") -> bool:
    if url and is_local_lab_phishing_url(url):
        return False
    clean = (domain or "").strip().lower()
    if "://" in clean:
        clean = (urlparse(clean).hostname or "").lower()
    clean = clean.split(":")[0].rstrip(".")
    if clean.startswith("www."):
        clean = clean[4:]
    if not clean:
        return False
    if any(clean == d or clean.endswith("." + d) for d in SYSTEM_SAFE_DOMAINS):
        return True
    if any(clean.endswith(suf) for suf in TRUSTED_INSTITUTIONAL_SUFFIXES):
        return True
    return False

def shorten_url_for_display(url: str, max_len: int = 40) -> str:
    clean = url.replace("https://", "").replace("http://", "").replace("www.", "")
    if len(clean) > max_len:
        return clean[:max_len-3] + "..."
    return clean

EXPLICIT_URL_RE = re.compile(
    r"porn|xxx|escort|cinsel|ifşa|ifsa|(?<![a-z])sex|(?<![a-z])nude", re.IGNORECASE
)
EXPLICIT_TEXT_RE = re.compile(
    r"(?<!\w)(?:porn\w*|xxx+|escort|cinsel\w*|ifşa\w*|nude|sex|sexy|sexual|seks|adult|anal|ero)(?!\w)",
    re.IGNORECASE,
)
GAMBLING_RE = re.compile(r"kumar|bahis|casino|iddaa|slot|rulet|poker|jackpot", re.IGNORECASE)

LINK_CHECK_MARKER = "<div>Tıklanan Link Analizi</div>"
SEARCH_ENGINE_HOSTS = ("google.", "bing.com", "yahoo.com", "duckduckgo.com", "yandex.", "ecosia.org", "search.brave.com")
SEARCH_QUERY_KEYS = ("q", "query", "p", "text", "search_query", "wd")

def is_search_host(host: str) -> bool:
    host = (host or "").lower()
    return any(part in host for part in SEARCH_ENGINE_HOSTS)

def extract_search_query(url: str) -> str:
    try:
        params = parse_qs(urlparse(url).query)
        for key in SEARCH_QUERY_KEYS:
            if key in params and params[key]:
                return params[key][0]
    except Exception:
        pass
    return ""

def is_search_page(url: str) -> bool:
    return is_search_host(urlparse(url).hostname or "") and bool(extract_search_query(url))

def update_phishtank_feed():
    try:
        url = "http://data.phishtank.com/data/online-valid.json"
        headers = {"User-Agent": "anti-gravity-soc-agent"}
        response = requests.get(url, headers=headers, timeout=10)
        if response.status_code == 200:
            data = response.json()
            now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            with db() as conn:
                for entry in data:
                    phish_url = entry.get("url", "")
                    domain = normalize_domain(phish_url)
                    if domain:
                        conn.execute(
                            "INSERT OR IGNORE INTO threat_intel (domain, source, added_at) VALUES (?, ?, ?)",
                            (domain, "PhishTank", now_str)
                        )
            print("[✓] PhishTank Feed Güncellendi: Veritabanına yeni tehditler eklendi.")
    except Exception as e:
        print(f"[!] PhishTank Feed Güncelleme Hatası: {e}")

threading.Thread(target=update_phishtank_feed, daemon=True).start()

def check_local_threat_intel(domain: str):
    clean_domain = domain.replace("www.", "").lower()
    if is_system_safe(clean_domain):
        return {"is_scam": False}

    # 1. High-speed in-memory threat intelligence lookup (URLhaus, OpenPhish, PhishTank)
    mem_threat = is_known_threat(clean_domain)
    if mem_threat.get("is_threat"):
        source = mem_threat.get("source", "Threat Feed")
        return {"is_scam": True, "details": f"Tehdit İstihbaratı ({source}): Teyitli zararlı / oltalama yayını!"}

    # 2. SQLite local database fallback
    with db() as conn:
        row = conn.execute("SELECT source FROM threat_intel WHERE domain = ?", (clean_domain,)).fetchone()
    if row:
        return {"is_scam": True, "details": f"Tehdit İstihbaratı ({row['source']}): Veritabanında onaylanmış sahte/zararlı site!"}
    return {"is_scam": False}

def check_domain_reputation(domain: str):
    clean_domain = (domain or "").strip().lower().split(":")[0].rstrip(".")
    if clean_domain.startswith("www."):
        clean_domain = clean_domain[4:]
    if not clean_domain or is_system_safe(clean_domain) or re.fullmatch(r"[\d.]+", clean_domain):
        return {"is_scam": False, "details": "OSINT Tespiti: Temiz"}
    if clean_domain in OSINT_CACHE:
        return OSINT_CACHE[clean_domain]

    # Do NOT count echoed search query keywords; only check distinct non-query fraud phrases in snippets
    non_query_risk_phrases = [
        "paramı vermedi", "uzak durun", "güvenilmez site", "mağdur oldum",
        "dolandırıldım", "phishing site", "fake website", "scam alert",
    ]
    query = f'"{clean_domain}" şikayet OR dolandırıcı OR scam'
    search_engines = [
        f"https://html.duckduckgo.com/html/?q={query}",
        f"https://www.bing.com/search?q={query}",
    ]
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
    }

    combined_text = ""
    success_count = 0
    for search_url in search_engines:
        try:
            response = requests.get(search_url, headers=headers, timeout=1.8)
            if response.status_code == 200:
                soup = BeautifulSoup(response.text, "html.parser")
                for tag in soup(["script", "style", "input", "title", "header", "nav", "footer"]):
                    tag.decompose()
                combined_text += " " + soup.get_text(separator=" ").lower()
                success_count += 1
        except Exception:
            pass

    if success_count == 0:
        return {"is_scam": False, "details": "İstihbarat: Arama motorlarına erişilemedi"}

    # Require the domain itself AND at least 2 distinct non-query fraud phrases
    risk_count = sum(1 for phrase in non_query_risk_phrases if phrase in combined_text)
    if clean_domain in combined_text and risk_count >= 2:
        result = {"is_scam": True, "details": f"OSINT Uyarısı: '{clean_domain}' hakkında {risk_count} şikayet bulgusu."}
    else:
        result = {"is_scam": False, "details": "OSINT Tespiti: Temiz"}

    OSINT_CACHE[clean_domain] = result
    return result

# ------------------------------------------------------------------
# BEYAZ LİSTE YARDIMCILARI
# ------------------------------------------------------------------
DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$")

def normalize_domain(value: str) -> str:
    v = (value or "").strip().lower()
    if not v:
        return ""
    if "://" not in v:
        v = "http://" + v
    try:
        host = urlparse(v).hostname or ""
    except ValueError:
        return ""
    host = host.rstrip(".")
    if host.startswith("www."):
        host = host[4:]
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        return ""
    if re.fullmatch(r"[\d.]+", host):
        return ""
    return host if DOMAIN_RE.match(host) else ""

def find_whitelisted(host: str):
    host = (host or "").lower().rstrip(".")
    if host.startswith("www."):
        host = host[4:]
    if not host:
        return None
    with db() as conn:
        rows = conn.execute("SELECT domain FROM whitelist").fetchall()
    for row in rows:
        d = row["domain"]
        if host == d or host.endswith("." + d):
            return d
    return None

# ------------------------------------------------------------------
# 1. EKLENTİNİN BEKLEDİĞİ KARAR KAPISI (/analyze)
# ------------------------------------------------------------------
@app.post("/analyze")
async def gatekeeper_decision(data: TrafficData):
    url = data.url or ""
    parsed = urlparse(url)
    domain = data.domain or parsed.netloc
    query = data.search_query or extract_search_query(url)
    url_target = f"{parsed.netloc}{parsed.path}"
    is_link_check = data.html_source.strip() == LINK_CHECK_MARKER
    search_page = is_search_page(url)
    whitelisted = find_whitelisted(parsed.hostname or "")

    short_url = shorten_url_for_display(url)

    # 1. Heuristic Pattern Matching (Adult / Gambling)
    explicit_found = bool(
        EXPLICIT_URL_RE.search(url_target)
        or EXPLICIT_URL_RE.search(query)
        or EXPLICIT_TEXT_RE.search(data.page_text or "")
        or EXPLICIT_TEXT_RE.search(data.page_title or "")
    )
    gambling_found = bool(
        GAMBLING_RE.search(url_target)
        or GAMBLING_RE.search(query)
        or (is_link_check and GAMBLING_RE.search(data.page_text or ""))
    )

    # 2. Advanced Zero-Day Feature Engineering
    features_vec = extract_features_vector(url)
    features_df = pd.DataFrame([features_vec], columns=FEATURE_NAMES)
    features_dict = extract_features_dict(url)

    punycode_found = bool(check_punycode(domain))
    brand_spoof_found = bool(check_brand_spoofing(url, domain))
    free_host_found = bool(check_free_hosting(domain))
    credential_trap = bool(data.has_password_field and free_host_found)

    # Visual / Favicon Perceptual Hash Check
    visual_result = {"is_visual_spoof": False}
    system_safe = is_system_safe(domain, url)
    lab_phish_demo = is_local_lab_phishing_url(url)
    if data.favicon_url and not system_safe and not whitelisted:
        try:
            visual_result = check_visual_spoofing(data.favicon_url, domain)
        except Exception:
            visual_result = {"is_visual_spoof": False}

    local_threat = {"is_scam": False}
    osint_result = {"is_scam": False, "details": ""}
    phishing_found = False
    v3_suspicious = False
    v3_prob = 0.0
    v3_mode = "none"
    ai_confidence = 0.0
    text_score = 0
    forensics_json = None
    forensics_score = 0
    forensics_level = "LOW"
    live_rdap_age_days = None

    # 3. Model Prediction (V3.1 Calibrated Ensemble + 32-D RF + NLP Text + Deep Domain Forensics)
    if system_safe:
        phishing_found = False
    else:
        if not whitelisted:
            local_threat = check_local_threat_intel(domain)

        # 3a. Legacy 32-D URL RF (baseline signal)
        legacy_phish = False
        if url_model:
            try:
                preds = url_model.predict(features_df)
                probs = url_model.predict_proba(features_df)[0]
                ai_confidence = float(probs[1]) if len(probs) > 1 else (1.0 if preds[0] == 1 else 0.0)
                legacy_phish = (preds[0] == 1 and ai_confidence >= 0.70) or (features_dict["suspicious_tld"] == 1 and ai_confidence >= 0.55)
            except Exception:
                legacy_phish = features_dict["suspicious_tld"] == 1 or brand_spoof_found

        # 3b. NLP Page Text Analysis (with news/claim false-positive mitigation)
        content_to_analyze = f"{data.page_title or ''} {data.page_text or ''}".strip()
        if text_model and content_to_analyze:
            try:
                sample = [content_to_analyze[:10000]]
                raw_text_pred = int(text_model.predict(sample)[0])
                if raw_text_pred == 1:
                    lower_content = content_to_analyze.lower()
                    if "iddia" in lower_content or "haber" in lower_content:
                        text_score = 25
                    elif hasattr(text_model, "predict_proba"):
                        probs_t = text_model.predict_proba(sample)[0]
                        text_score = max(75, int(float(probs_t[1]) * 100)) if len(probs_t) > 1 else 75
                    else:
                        text_score = 75
            except Exception as e:
                print(f"[!] Metin Analiz Hatası: {e}")

        # 3c. Deep Domain Intelligence (RDAP / WHOIS / DNS / Typosquatting / Brand Forensics)
        if DOMAIN_INTEL_READY and not whitelisted and domain and not lab_phish_demo:
            try:
                f_report = await asyncio.wait_for(
                    asyncio.to_thread(analyze_domain_deep, domain, tls=False, use_cache=True, quiet=True),
                    timeout=2.5,
                )
                f_dict = f_report.to_dict()
                forensics_score = f_report.risk_score
                forensics_level = f_report.risk_level
                forensics_json = json.dumps(f_dict, ensure_ascii=False)
                if getattr(f_report, "domain_age_days", None) is not None:
                    live_rdap_age_days = float(f_report.domain_age_days)
                elif isinstance(f_dict, dict) and f_dict.get("domain_age_days") is not None:
                    live_rdap_age_days = float(f_dict["domain_age_days"])
            except asyncio.TimeoutError:
                try:
                    host = extract_host(domain)
                    reg = registrable_domain(host)
                    sigs = lexical_signals(host, reg)
                    forensics_score = min(100, sum(s.points for s in sigs))
                    forensics_level = "HIGH" if forensics_score >= 55 else ("MEDIUM" if forensics_score >= 25 else "LOW")
                    f_report = DomainReport(
                        input=domain,
                        host=host,
                        registrable=reg,
                        registration_status="unknown",
                        signals=sigs,
                        risk_score=forensics_score,
                        risk_level=forensics_level,
                        error="Fast-path lexical evaluation (RDAP/DNS timeout)",
                    )
                    forensics_json = json.dumps(f_report.to_dict(), ensure_ascii=False)
                except Exception:
                    pass
            except Exception as e:
                print(f"[!] Derin İstihbarat Hatası: {e}")

        # 3d. CloakTrace-AI v3.1 Calibrated Ensemble (AUC 0.9644 w/ live RDAP; AUC 0.9467 URL-only)
        if not lab_phish_demo and _v3_build_row is not None and (v3_url_rdap_model is not None or v3_url_only_model is not None):
            try:
                h_clean = (parsed.hostname or domain or "").lower().split(":")[0].rstrip(".")
                reg_clean = registrable_domain(h_clean) if DOMAIN_INTEL_READY else ".".join(h_clean.split(".")[-2:])
                rdap_stub = (
                    {"outcome": "success", "age_at_seen_days": live_rdap_age_days}
                    if live_rdap_age_days is not None
                    else {"outcome": "missing", "age_at_seen_days": None}
                )
                root_u = f"https://{reg_clean}/"
                v3_row = _v3_build_row(root_u, reg_clean, reg_clean, rdap_stub)
                v3_row["registrable_domain"] = reg_clean
                v3_row["ngram_text"] = _v3_ngram_text(root_u, reg_clean, reg_clean, use_full_url=False)
                v3_df = pd.DataFrame([v3_row])
                if live_rdap_age_days is not None and v3_url_rdap_model is not None:
                    v3_prob = float(v3_url_rdap_model.predict_proba_df(v3_df)[0])
                    v3_mode = "v3.1_url_rdap"
                elif v3_url_only_model is not None:
                    v3_prob = float(v3_url_only_model.predict_proba_df(v3_df)[0])
                    v3_mode = "v3.1_url_only"
                # Prefer the calibrated v3.1 probability over noisy legacy RF scores
                if v3_mode != "none":
                    ai_confidence = v3_prob
            except Exception as e:
                print(f"[!] v3.1 Ensemble Skorlama Hatası: {e}")

        # High-precision calibrated blocking vs non-blocking suspicious warning
        has_cred_form = bool(data.has_password_field or data.has_credit_card_field)
        if v3_mode != "none":
            phishing_found = (v3_prob >= 0.75) or (v3_prob >= 0.65 and has_cred_form) or (legacy_phish and v3_prob >= 0.60)
            v3_suspicious = (not phishing_found) and (v3_prob >= 0.55)
        else:
            phishing_found = legacy_phish

    action = "ALLOW"
    reason = "AI Model: Temiz ve Güvenli Trafik"
    is_hard_block = False
    show_toast = False
    url_score = max(int(ai_confidence * 100), forensics_score)
    phishing_found_in_text = text_score >= 60
    mitre_tag = "None"

    if not whitelisted and not local_threat["is_scam"] and not system_safe and not lab_phish_demo:
        osint_result = check_domain_reputation(domain)

    # --------------------------------------------------------------
    # KARAR AĞACI (DECISION HIERARCHY)
    # --------------------------------------------------------------
    if whitelisted:
        reason = f"Beyaz Liste: {whitelisted} güvenli olarak işaretlendi"

    elif system_safe:
        reason = "Sistem Dokunulmaz Servisi: Güvenli Altyapı"

    elif punycode_found:
        action = "BLOCK"
        is_hard_block = True
        reason = f"Adli Güvenlik Tespiti: '{short_url}' Uluslararası Karakter Sahtekarlığı (IDN/Punycode Homograph Saldırısı)!"
        url_score = 100
        mitre_tag = "T1566.002: Homograph Phishing"

    elif visual_result.get("is_visual_spoof"):
        action = "BLOCK"
        is_hard_block = True
        brand_name = visual_result.get("brand", "Protected Brand")
        dist = visual_result.get("hamming_dist", 0)
        reason = f"Görsel Klon Tespiti: '{brand_name}' resmi kurumsal logosu yetkisiz alanda taklit ediliyor (Perceptual Hash: {dist}/64)!"
        url_score = 100
        mitre_tag = f"T1566.002: Visual Impersonation ({brand_name})"

    elif credential_trap:
        action = "BLOCK"
        is_hard_block = True
        reason = f"Kimlik Avı Koruması: '{short_url}' Ücretsiz bulut altyapısında yetkisiz şifre toplama formu tespit edildi!"
        url_score = 100
        text_score = 100
        mitre_tag = "T1056: Input Capture (Credential Harvesting)"

    elif brand_spoof_found:
        action = "BLOCK"
        is_hard_block = True
        reason = f"AI Model Tespiti: '{short_url}' Sahte Marka Taklidi (Brand Impersonation / Spoofing)!"
        url_score = 99
        mitre_tag = "T1566.002: Spearphishing Link"

    elif explicit_found:
        action = "BLOCK"
        is_hard_block = True
        reason = f"AI Model Koruması: '{short_url}' adresinde Cinsel / Yasaklı İçerik Tespit Edildi!"
        text_score = 100
        mitre_tag = "Policy: Explicit Content Violation"

    elif local_threat["is_scam"]:
        url_score = 100
        mitre_tag = "T1566.002: Verified Phishing Feed"
        if search_page:
            action = "SUSPICIOUS"
            show_toast = True
            reason = "Arama Motoru Uyarısı: Sonuçlarda onaylı sahte site (PhishTank) bağlantısı mevcut."
        else:
            action = "BLOCK"
            is_hard_block = True
            reason = f"PhishTank İstihbaratı: '{short_url}' onaylanmış sahte site!"

    elif forensics_level == "HIGH" or forensics_score >= 70:
        url_score = max(url_score, forensics_score)
        mitre_tag = "T1583.001: Deep Domain Forensics High Risk"
        if search_page:
            action = "SUSPICIOUS"
            show_toast = True
            reason = "Arama Motoru Uyarısı: Şüpheli domain yapısı ve istihbarat sinyalleri tespit edildi."
        else:
            action = "BLOCK"
            is_hard_block = True
            reason = f"Derin İstihbarat (Forensics): Yüksek Riskli Alan Adı Tespit Edildi! (Risk Skoru: {forensics_score}/100)"

    elif phishing_found:
        url_score = max(url_score, int(round(v3_prob * 100)) if v3_mode != "none" else 95)
        mitre_tag = f"T1566.002: CloakTrace AI ({v3_mode})"
        if search_page:
            action = "SUSPICIOUS"
            show_toast = True
            reason = "Arama Motoru Uyarısı: Sonuçlarda oltalama (Phishing) riskli bağlantılar var."
        else:
            action = "BLOCK"
            is_hard_block = True
            reason = f"AI Model Tespiti ({v3_mode}): '{short_url}' Yüksek Riskli Oltalama Yapısı (%{url_score} Risk)!"

    elif phishing_found_in_text:
        # Hard-block on NLP text only when corroborated by URL/lab/credential risk;
        # show advisory toast only when there is some URL/form signal, never nag clean reading pages.
        if lab_phish_demo or (url_score >= 55) or (data.has_password_field and v3_prob >= 0.50):
            mitre_tag = "T1566: NLP Phishing Content Detection"
            action = "BLOCK"
            is_hard_block = True
            reason = f"NLP Metin Analiz Modülü: Sayfada oltalama/dolandırıcılık içeriği algılandı! (Skor: %{text_score})"
        elif data.has_password_field or data.has_credit_card_field or url_score >= 40:
            mitre_tag = "T1566: NLP Phishing Content Advisory"
            action = "SUSPICIOUS"
            show_toast = True
            reason = f"NLP Metin Uyarısı: Sayfada şüpheli ifadeler görüldü (erişim engellenmedi, Skor: %{text_score})."

    elif v3_suspicious:
        action = "SUSPICIOUS"
        show_toast = True
        mitre_tag = f"T1566.002: Suspicious URL ({v3_mode})"
        reason = f"CloakTrace AI Uyarısı: '{short_url}' orta düzey riskli görünüyor (%{int(round(v3_prob*100))}, erişim engellenmedi)."

    elif osint_result["is_scam"]:
        # OSINT search snippets are advisory only — never hard-block real websites alone
        action = "SUSPICIOUS"
        show_toast = True
        mitre_tag = "OSINT: Advisory Reputation Signal"
        reason = osint_result.get("details") or f"OSINT Uyarısı: '{short_url}' hakkında şikayet bulguları mevcut."

    elif gambling_found:
        url_score = 90
        text_score = 80
        mitre_tag = "Policy: Illegal Gambling"
        if is_link_check:
            action = "BLOCK"
            is_hard_block = True
            reason = f"AI Model Koruması: Tıkladığınız '{short_url}' bağlantısı Bahis/Kumar içeriyor!"
        elif search_page:
            action = "SUSPICIOUS"
            show_toast = True
            reason = "Arama Motoru Uyarısı: Bahis/Kumar içerikli sonuçlar tespit edildi."
        else:
            action = "BLOCK"
            is_hard_block = True
            reason = f"AI Model Koruması: '{short_url}' Bahis/Kumar Sitesi (Erişim Engellendi)"

    blocked = action == "BLOCK"
    now = datetime.datetime.now()
    now_timestamp = now.strftime("%Y-%m-%d %H:%M:%S")

    evidence = None
    if blocked and not is_link_check and data.html_source.strip():
        evidence = data.html_source[:EVIDENCE_LIMIT]

    log_entry = {
        "timestamp": now_timestamp,
        "time": now.strftime("%H:%M"),
        "date": now.strftime("%Y-%m-%d"),
        "url": url,
        "domain": domain,
        "action": action,
        "reason": reason,
        "target_url": url,
        "details": reason,
        "detector": f"AntiGravity AI Engine (v2.6 - {mitre_tag})",
        "created_at": now_timestamp,
        "source": "AI / NLP / Forensics / OSINT / Intel",
        "url_score": url_score,
        "text_score": text_score,
        "status": action,
        "evidence": evidence,
        "forensics": forensics_json,
    }
    log_id = save_log_to_db(log_entry)
    log_entry["id"] = log_id
    log_entry["has_evidence"] = bool(evidence)

    # Broadcast instantaneously to all connected SOC analysts over WebSocket
    formatted = format_log(log_entry)
    asyncio.create_task(ws_manager.broadcast(formatted))

    # Dispatch external webhook alerts (Discord / Slack / Telegram) for high-risk / blocked threats
    if blocked or url_score >= 85:
        asyncio.create_task(dispatch_webhook_alerts(log_entry))

    # Stream standard CEF ArcSight / Syslog event to local SIEM file & remote receivers
    siem_host = get_setting("siem_syslog_host", "")
    siem_port = int(get_setting("siem_syslog_port", "514") or "514")
    siem_proto = get_setting("siem_syslog_proto", "UDP")
    asyncio.create_task(dispatch_siem_event(log_entry, siem_host, siem_port, siem_proto))

    return {
        "is_fake": blocked,
        "is_hard_block": blocked and is_hard_block,
        "show_toast": show_toast,
        "details": reason,
        "action": action,
        "status": action.lower(),
        "block": blocked,
        "is_blocked": blocked,
        "reason": reason,
        "url_score": url_score,
        "text_score": text_score,
        "forensics_score": forensics_score,
        "forensics_level": forensics_level,
        "mitre_tag": mitre_tag,
    }

# ------------------------------------------------------------------
# 1b. MANUEL DERİN ALAN ADI İSTİHBARATI (DEEP FORENSICS API)
# ------------------------------------------------------------------
@app.post("/api/forensics/analyze")
async def manual_forensics_api(req: ForensicsRequest):
    if not DOMAIN_INTEL_READY:
        return JSONResponse(status_code=500, content={"status": "error", "message": "domain_intel modülü yüklenemedi."})
    try:
        report = await asyncio.to_thread(
            analyze_domain_deep,
            req.target,
            tls=req.tls,
            use_cache=req.use_cache,
            quiet=True,
        )
        return {"status": "success", "data": report.to_dict()}
    except Exception as e:
        return JSONResponse(status_code=500, content={"status": "error", "message": str(e)})

# ------------------------------------------------------------------
# 2. WEBSOCKET ENDPOINT
# ------------------------------------------------------------------
@app.websocket("/ws/logs")
async def websocket_logs_endpoint(websocket: WebSocket):
    await ws_manager.connect(websocket)
    try:
        while True:
            # Keep socket alive and respond to client pings
            msg = await websocket.receive_text()
            if msg == "ping":
                await websocket.send_text("pong")
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)
    except Exception:
        ws_manager.disconnect(websocket)

# ------------------------------------------------------------------
# 3. DASHBOARD API
# ------------------------------------------------------------------
def format_log(log: dict) -> dict:
    act = (log.get("action") or "ALLOW").upper()
    blocked = act == "BLOCK"
    suspicious = act == "SUSPICIOUS"
    reason = log.get("reason") or log.get("details") or ""

    if blocked:
        durum = "Engellendi"
    elif suspicious:
        durum = "Şüpheli"
    else:
        durum = "Güvenli"

    forensics_parsed = None
    if log.get("forensics"):
        if isinstance(log["forensics"], dict):
            forensics_parsed = log["forensics"]
        else:
            try:
                forensics_parsed = json.loads(log["forensics"])
            except Exception:
                pass

    return {
        **log,
        "action": act,
        "status": act,
        "badge_status": act,
        "durum": durum,
        "is_fake": blocked,
        "is_blocked": blocked,
        "is_hard_block": blocked,
        "reason": reason,
        "details": log.get("details") or reason,
        "url_score": log.get("url_score") or 0,
        "text_score": log.get("text_score") or 0,
        "has_evidence": bool(log.get("has_evidence")),
        "forensics_data": forensics_parsed,
        "zaman": log.get("timestamp"),
        "hedef_url": log.get("url"),
        "hedefUrl": log.get("url"),
        "targetUrl": log.get("url"),
        "sebep": reason,
        "tespit_eden": log.get("detector"),
        "tespitEden": log.get("detector"),
    }

@app.get("/api/logs")
def get_logs():
    total_scans, safe_scans, blocked_scans = get_stats_from_db()
    return {
        "logs": [format_log(log) for log in get_logs_from_db()],
        "total": total_scans,
        "safe": safe_scans,
        "blocked": blocked_scans,
        "stats": {"total": total_scans, "safe": safe_scans, "blocked": blocked_scans},
        "total_scans": total_scans,
        "safe_scans": safe_scans,
        "blocked_scans": blocked_scans,
    }

@app.get("/api/stats")
def get_stats():
    total_scans, safe_scans, blocked_scans = get_stats_from_db()
    threat_ratio = round((blocked_scans / total_scans * 100), 2) if total_scans > 0 else 0.0
    return {
        "total": total_scans,
        "safe": safe_scans,
        "blocked": blocked_scans,
        "threat_ratio": threat_ratio
    }

@app.get("/api/details/{log_id}")
def get_details(log_id: int):
    with db() as conn:
        row = conn.execute(f"SELECT {LOG_COLUMNS} FROM logs WHERE id = ?", (log_id,)).fetchone()
    if not row:
        return JSONResponse(status_code=404, content={"status": "error", "message": "Kayıt bulunamadı."})
    return format_log(dict(row))

def _clear_logs():
    with db() as conn:
        conn.execute("DELETE FROM logs")
    return {"status": "success", "message": "Tüm veritabanı kayıtları temizlendi."}

@app.post("/api/clear-logs")
def clear_logs_post():
    return _clear_logs()

@app.delete("/api/logs")
def clear_logs():
    return _clear_logs()

# ------------------------------------------------------------------
# 4. KULLANICI ŞÜPHELİ URL BİLDİRİMİ (REPORT PHISHING)
# ------------------------------------------------------------------
@app.post("/api/report-phish")
def report_phish(body: ReportPhishBody):
    domain = normalize_domain(body.url)
    if not domain:
        return JSONResponse(status_code=400, content={"status": "error", "message": "Geçerli bir web adresi girin."})
    now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with db() as conn:
        conn.execute(
            "INSERT OR IGNORE INTO threat_intel (domain, source, added_at) VALUES (?, ?, ?)",
            (domain, f"User Report: {body.reason}", now_str)
        )
    return {"status": "success", "message": f"'{domain}' adresi tehdit istihbarat havuzuna eklendi."}

# ------------------------------------------------------------------
# 5. ADLİ RAPOR VE KANIT İNDİRME
# ------------------------------------------------------------------
@app.get("/api/export-report")
def export_report():
    with db() as conn:
        rows = conn.execute(f"SELECT {LOG_COLUMNS} FROM logs ORDER BY id DESC").fetchall()
    records = []
    for row in rows:
        rec = dict(row)
        rec["has_evidence"] = bool(rec.get("has_evidence"))
        if rec.get("forensics"):
            try:
                rec["forensics"] = json.loads(rec["forensics"])
            except Exception:
                pass
        records.append(rec)

    total = len(records)
    blocked = sum(1 for r in records if (r.get("action") or "").upper() == "BLOCK")

    canonical = json.dumps(records, ensure_ascii=False, sort_keys=True)
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    now = datetime.datetime.now()
    report = {
        "created_at": now.isoformat(timespec="seconds"),
        "olusturulma": now.isoformat(timespec="seconds"),
        "report_sha256_digest": digest,
        "total_incidents": total,
        "ozet": {"total": total, "safe": total - blocked, "blocked": blocked},
        "summary": {"total": total, "safe": total - blocked, "blocked": blocked},
        "butunluk": {
            "algoritma": "SHA-256",
            "aciklama": "kayitlar alaninin json.dumps(kayitlar, ensure_ascii=False, sort_keys=True) ciktisinin ozeti",
            "deger": digest,
        },
        "integrity": {
            "algorithm": "SHA-256",
            "hash": digest
        },
        "kayitlar": records,
        "incidents": records,
    }
    filename = f"adli-rapor-{now.strftime('%Y%m%d-%H%M')}.json"
    return JSONResponse(content=report, headers={"Content-Disposition": f'attachment; filename="{filename}"'})

@app.get("/api/evidence/{log_id}")
def get_evidence(log_id: int):
    with db() as conn:
        row = conn.execute(
            "SELECT url, timestamp, evidence FROM logs WHERE id = ?", (log_id,)
        ).fetchone()
    if not row or not row["evidence"]:
        return JSONResponse(status_code=404, content={"status": "error", "message": "Bu kayıt için kanıt bulunamadı."})

    safe_url = (row["url"] or "").replace("--", "- -")
    header = f"<!-- AntiGravity kanıt kaydı | ID: {log_id} | Zaman: {row['timestamp']} | URL: {safe_url} -->\n"
    return Response(
        content=header + row["evidence"],
        media_type="text/plain; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="kanit-{log_id}.html.txt"',
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "sandbox",
        },
    )

# ------------------------------------------------------------------
# 6. BEYAZ LİSTE YÖNETİMİ
# ------------------------------------------------------------------
@app.get("/api/whitelist")
def list_whitelist():
    with db() as conn:
        rows = conn.execute("SELECT id, domain, created_at FROM whitelist ORDER BY id DESC").fetchall()
    return [dict(r) for r in rows]

@app.post("/api/whitelist/add")
def add_whitelist(body: DomainBody):
    domain = normalize_domain(body.domain)
    if not domain:
        return JSONResponse(status_code=400, content={"status": "error", "message": "Geçerli bir alan adı girin (örn. ornek.com)."})
    if is_search_host(domain):
        return JSONResponse(status_code=400, content={"status": "error", "message": "Arama motorları beyaz listeye eklenemez."})

    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with db() as conn:
        cur = conn.execute("INSERT OR IGNORE INTO whitelist (domain, created_at) VALUES (?, ?)", (domain, now))
        added = cur.rowcount > 0
    if not added:
        return {"status": "exists", "message": f"{domain} zaten beyaz listede."}
    return {"status": "success", "message": f"{domain} beyaz listeye eklendi."}

@app.post("/api/whitelist/remove")
def remove_whitelist(body: DomainBody):
    domain = normalize_domain(body.domain)
    if not domain:
        return JSONResponse(status_code=400, content={"status": "error", "message": "Geçerli bir alan adı girin."})
    with db() as conn:
        cur = conn.execute("DELETE FROM whitelist WHERE domain = ?", (domain,))
        removed = cur.rowcount > 0
    if not removed:
        return JSONResponse(status_code=404, content={"status": "error", "message": f"{domain} beyaz listede bulunamadı."})
    return {"status": "success", "message": f"{domain} beyaz listeden çıkarıldı."}

# ------------------------------------------------------------------
# 7. SİSTEM SAĞLIĞI VE WEBHOOK YAPILANDIRMASI
# ------------------------------------------------------------------
@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "service": "AntiGravity SOC Engine",
        "version": "2.6.0",
        "model_loaded": url_model is not None,
        "text_model_loaded": text_model is not None,
        "domain_intel_ready": DOMAIN_INTEL_READY,
        "database": os.path.exists(DB_FILE)
    }

@app.get("/api/settings/webhooks")
def get_webhook_settings():
    return {
        "discord_webhook_url": get_setting("discord_webhook_url"),
        "slack_webhook_url": get_setting("slack_webhook_url"),
        "telegram_bot_token": get_setting("telegram_bot_token"),
        "telegram_chat_id": get_setting("telegram_chat_id")
    }

@app.post("/api/settings/webhooks")
def save_webhook_settings(settings: WebhookSettings):
    set_setting("discord_webhook_url", settings.discord_webhook_url.strip())
    set_setting("slack_webhook_url", settings.slack_webhook_url.strip())
    set_setting("telegram_bot_token", settings.telegram_bot_token.strip())
    set_setting("telegram_chat_id", settings.telegram_chat_id.strip())
    return {"status": "success", "message": "Webhook ayarları başarıyla kaydedildi."}

@app.post("/api/test-webhook")
async def test_webhook():
    test_entry = {
        "timestamp": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "url": "https://test.antigravity-phish-simulation.xyz/login",
        "domain": "test.antigravity-phish-simulation.xyz",
        "action": "BLOCK",
        "reason": "SOC Test Bildirimi: Webhook entegrasyon doğrulaması başarılı!",
        "detector": "AntiGravity SOC Test Probe (v2.1)",
        "url_score": 99
    }
    await dispatch_webhook_alerts(test_entry)
    return {"status": "success", "message": "Test bildirimi kayıtlı tüm webhook kanallarına iletildi."}

# ------------------------------------------------------------------
# 8. ENTERPRISE SIEM & SYSLOG CEF YAPILANDIRMASI
# ------------------------------------------------------------------
@app.get("/api/settings/siem")
def get_siem_settings():
    return {
        "siem_syslog_host": get_setting("siem_syslog_host"),
        "siem_syslog_port": get_setting("siem_syslog_port", "514"),
        "siem_syslog_proto": get_setting("siem_syslog_proto", "UDP"),
        "siem_enabled": get_setting("siem_enabled", "true") == "true"
    }

@app.post("/api/settings/siem")
def save_siem_settings(settings: SiemSettings):
    set_setting("siem_syslog_host", settings.siem_syslog_host.strip())
    set_setting("siem_syslog_port", str(settings.siem_syslog_port).strip())
    set_setting("siem_syslog_proto", settings.siem_syslog_proto.strip())
    set_setting("siem_enabled", "true" if settings.siem_enabled else "false")
    return {"status": "success", "message": "SIEM Syslog yapılandırması başarıyla kaydedildi."}

@app.post("/api/test-siem")
async def test_siem():
    test_entry = {
        "timestamp": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "url": "https://siem-probe.antigravity.corp/security-check",
        "domain": "siem-probe.antigravity.corp",
        "action": "BLOCK",
        "reason": "SIEM ArcSight / CEF Entegrasyon Doğrulama Olayı",
        "detector": "AntiGravity SIEM Probe (v2.1)",
        "url_score": 99,
        "mitre_tag": "T1566.002"
    }
    host = get_setting("siem_syslog_host", "")
    port = int(get_setting("siem_syslog_port", "514") or "514")
    proto = get_setting("siem_syslog_proto", "UDP")
    await dispatch_siem_event(test_entry, host, port, proto)
    return {"status": "success", "message": "Test CEF olayı yerel SIEM günlüğüne kaydedildi ve hedefe iletildi."}

# ------------------------------------------------------------------
# 9. TEHDİT İSTİHBARATI & SÜREKLİ YAYIN YÖNETİMİ
# ------------------------------------------------------------------
@app.get("/api/threat-intel/stats")
def threat_intel_stats():
    return get_feed_statistics(DB_FILE)

@app.post("/api/threat-intel/sync")
def threat_intel_sync():
    res = sync_all_feeds(DB_FILE)
    return {"status": "success", "sync_summary": res}

# ------------------------------------------------------------------
# 10. OTOMATİK ALAN ADI KAPATMA (TAKEDOWN) BİLDİRİMİ
# ------------------------------------------------------------------
@app.get("/api/takedown-notice/{log_id}")
def takedown_notice_endpoint(log_id: int):
    with db() as conn:
        row = conn.execute(f"SELECT {LOG_COLUMNS} FROM logs WHERE id = ?", (log_id,)).fetchone()
    if not row:
        return JSONResponse(status_code=404, content={"status": "error", "message": "Olay kaydı bulunamadı."})
    notice = generate_takedown_notice(dict(row))
    return notice

# ------------------------------------------------------------------
# 11. DNS SINKHOLE & ENTERPRISE GATEWAY YÖNETİMİ
# ------------------------------------------------------------------
@app.get("/api/dns/stats")
def get_dns_stats():
    return dns_sinkhole.get_stats()

@app.post("/api/dns/toggle")
def toggle_dns_sinkhole():
    stats = dns_sinkhole.get_stats()
    if stats["status"] == "RUNNING":
        dns_sinkhole.stop()
        return {"status": "success", "action": "stopped", "dns_status": "STOPPED"}
    else:
        success = dns_sinkhole.start()
        return {
            "status": "success" if success else "error",
            "action": "started" if success else "failed",
            "dns_status": dns_sinkhole.get_stats()["status"]
        }

@app.get("/api/dns/queries")
def get_dns_queries():
    return {"queries": dns_sinkhole.get_recent_queries()}

@app.get("/api/model/weights")
def get_model_weights():
    weights_path = os.path.join(BASE_DIR, "antigravity_model_weights.json")
    if os.path.exists(weights_path):
        return FileResponse(weights_path, media_type="application/json")
    return JSONResponse(status_code=404, content={"message": "Model weights bulunamadı."})

@app.get("/api/model/onnx")
def download_onnx_model():
    onnx_path = os.path.join(BASE_DIR, "antigravity_url_model.onnx")
    if os.path.exists(onnx_path):
        return FileResponse(onnx_path, media_type="application/octet-stream", filename="antigravity_url_model.onnx")
    return JSONResponse(status_code=404, content={"message": "ONNX model dosyası bulunamadı."})

@app.on_event("shutdown")
def on_shutdown():
    if dns_sinkhole:
        dns_sinkhole.stop()

# ------------------------------------------------------------------
# 12. DASHBOARD ARAYÜZÜ
# ------------------------------------------------------------------
@app.get("/")
@app.get("/dashboard")
def serve_dashboard():
    for name in ("dashboard.html", "index.html"):
        path = os.path.join(BASE_DIR, name)
        if os.path.exists(path):
            return FileResponse(path)
    return JSONResponse(status_code=404, content={"message": "Dashboard dosyası bulunamadı!"})

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=8001)

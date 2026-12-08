"""
AntiGravity - Derin Alan Adı İstihbaratı (Deep Forensics)

Bir alan adı hakkında kayıt yaşı, DNS, kayıt kuruluşu, (isteğe bağlı) TLS sertifikası ve
sahte site belirtilerini toplayıp 0-100 arası bir risk skoru üretir.

Kullanım:
    python domain_intel.py trendyol.com
    python domain_intel.py https://bedava-netflix-hediyesi-2026.com/giris --tls
    python domain_intel.py ornek.com --json
    python domain_intel.py                       # iki örnek test çalıştırır

Başka koddan:
    from domain_intel import analyze_domain_deep
    rapor = analyze_domain_deep("ornek.com", quiet=True)
    rapor.risk_score, rapor.age_days, rapor.to_dict()

Bağımlılıklar:  pip install requests
İsteğe bağlı:   pip install python-whois tldextract
"""
from __future__ import annotations

import argparse
import datetime as dt
import ipaddress
import json
import os
import re
import socket
import ssl
import sys
import threading
import time
import unicodedata
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, asdict
from typing import Optional
from urllib.parse import urlparse

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

try:
    import certifi
except ImportError:
    certifi = None

try:                                    # RDAP bulunamazsa yedek (Port 43)
    import whois                        # pip install python-whois
except ImportError:
    whois = None

try:                                    # Doğru "kayıtlı alan adı" ayrımı için (com.tr, co.uk ...)
    import tldextract                   # pip install tldextract
    _TLD = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)   # internetsiz, paket içi liste
except Exception:
    _TLD = None

__all__ = ["analyze_domain_deep", "print_report", "DomainReport", "Signal", "extract_host", "registrable_domain"]

UTC = dt.timezone.utc
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
USER_AGENT = "AntiGravity-DomainIntel/2.0 (local forensic analysis tool)"
HTTP_TIMEOUT = 6
WHOIS_TIMEOUT = 8

BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"      # TLD -> RDAP sunucusu resmi listesi
BOOTSTRAP_FILE = os.path.join(BASE_DIR, "rdap_bootstrap.json")
BOOTSTRAP_TTL = 7 * 24 * 3600
CACHE_FILE = os.path.join(BASE_DIR, "domain_intel_cache.json")
CACHE_TTL = 24 * 3600            # kayıtlı alan adı bilgisi (yaş değişmez)
CACHE_TTL_NEGATIVE = 3600        # "kayıtlı değil" sonucu daha kısa tutulur
RDAP_AGGREGATOR = "https://rdap.org/"

# Bootstrap listesine ulaşılamazsa kullanılacak bilinen sunucular
FALLBACK_RDAP = {
    "com": ["https://rdap.verisign.com/com/v1/"],
    "net": ["https://rdap.verisign.com/net/v1/"],
    "org": ["https://rdap.publicinterestregistry.org/rdap/"],
}

SECOND_LEVEL = {
    "com.tr", "net.tr", "org.tr", "gov.tr", "edu.tr", "k12.tr", "gen.tr", "web.tr", "bel.tr",
    "biz.tr", "info.tr", "av.tr", "dr.tr", "tv.tr", "co.uk", "org.uk", "ac.uk", "gov.uk",
    "com.au", "net.au", "org.au", "co.jp", "co.nz", "com.br", "com.mx", "com.cn", "co.in", "co.za",
}

SUSPICIOUS_TLDS = {
    "xyz", "top", "tk", "ml", "cf", "gq", "ga", "site", "online", "club", "icu", "click",
    "link", "work", "rest", "buzz", "cyou", "sbs", "monster",
}

# Not: Bunlar tek başına karar için değil, düşük puanlı ipuçları için kullanılır (ör. "giris" -> "girisim" de eşleşir).
SUSPICIOUS_WORDS = (
    "login", "signin", "giris", "giriş", "verify", "dogrula", "doğrula", "secure", "guvenli",
    "account", "hesap", "update", "guncelle", "güncelle", "odeme", "ödeme", "payment", "wallet",
    "bonus", "bedava", "hediye", "kampanya", "gift", "promo", "fatura", "kargo", "kupon", "cekilis", "çekiliş",
)

# Marka -> resmi alan adları. Kendi hedef markalarınla genişlet.
BRAND_DOMAINS = {
    "trendyol": {"trendyol.com"},
    "hepsiburada": {"hepsiburada.com"},
    "netflix": {"netflix.com", "nflxext.com", "nflximg.net"},
    "spotify": {"spotify.com", "scdn.co"},
    "paypal": {"paypal.com", "paypal.me", "paypal-communication.com", "paypalobjects.com"},
    "binance": {"binance.com"},
    "papara": {"papara.com"},
    "enpara": {"enpara.com"},
    "isbank": {"isbank.com.tr"},
    "akbank": {"akbank.com"},
    "ziraat": {"ziraatbank.com.tr", "ziraat.com.tr"},
    "yapikredi": {"yapikredi.com.tr"},
    "vakifbank": {"vakifbank.com.tr"},
    "halkbank": {"halkbank.com.tr"},
    "garantibbva": {"garantibbva.com.tr"},
    "turkcell": {"turkcell.com.tr"},
    "vodafone": {"vodafone.com.tr", "vodafone.com"},
    "edevlet": {"turkiye.gov.tr"},
    "instagram": {"instagram.com"},
    "facebook": {"facebook.com", "fb.com"},
    "whatsapp": {"whatsapp.com", "whatsapp.net"},
    "google": {"google.com", "google.co.uk", "google.de", "google.fr", "google.com.tr", "gstatic.com", "googleapis.com"},
    "apple": {"apple.com", "icloud.com"},
    "microsoft": {"microsoft.com", "live.com", "office.com", "outlook.com", "office365.com", "azure.com"},
    "amazon": {"amazon.com", "amazon.co.uk", "amazon.de", "amazon.com.tr"},
    "chase": {"chase.com"},
    "coinbase": {"coinbase.com"},
    "metamask": {"metamask.io"},
    "wellsfargo": {"wellsfargo.com"},
    "bankofamerica": {"bankofamerica.com", "bofa.com"},
    "steam": {"steampowered.com", "steamcommunity.com"},
    "dropbox": {"dropbox.com"},
    "linkedin": {"linkedin.com"},
    "tiktok": {"tiktok.com"},
    "adobe": {"adobe.com"},
    "telegram": {"telegram.org", "t.me"},
}

HOST_RE = re.compile(r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))*$")


# ------------------------------------------------------------------
# VERİ YAPILARI
# ------------------------------------------------------------------
@dataclass
class Signal:
    severity: str        # high | medium | low | info
    text: str
    points: int = 0


@dataclass
class DomainReport:
    input: str
    host: str = ""
    registrable: str = ""
    ips: list = field(default_factory=list)
    dns_error: Optional[str] = None
    registration_status: str = "unknown"      # registered | not_registered | unknown
    source: str = ""                          # RDAP | WHOIS
    created: Optional[str] = None             # ISO tarih
    expires: Optional[str] = None
    age_days: Optional[int] = None
    registrar: Optional[str] = None
    nameservers: list = field(default_factory=list)
    statuses: list = field(default_factory=list)
    tls: dict = field(default_factory=dict)
    signals: list = field(default_factory=list)
    risk_score: int = 0
    risk_level: str = "UNKNOWN"               # LOW | MEDIUM | HIGH | UNKNOWN | NOT_REGISTERED
    error: Optional[str] = None
    cached: bool = False
    elapsed_ms: int = 0

    def to_dict(self) -> dict:
        return asdict(self)


# ------------------------------------------------------------------
# YARDIMCI FONKSİYONLAR
# ------------------------------------------------------------------
def _load_json(path: str):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


_file_lock = threading.Lock()


def _save_json_atomic(path: str, obj) -> None:
    tmp = f"{path}.{os.getpid()}.tmp"
    try:
        with _file_lock:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(obj, f, ensure_ascii=False)
            os.replace(tmp, path)
    except OSError:
        pass


def _run_with_timeout(fn, timeout: float):
    """Süresiz takılabilen çağrıları (WHOIS, DNS) zaman aşımıyla çalıştırır."""
    box: dict = {}

    def runner():
        try:
            box["v"] = fn()
        except BaseException as e:      # noqa: BLE001 - üst katmana aynen iletilir
            box["e"] = e

    t = threading.Thread(target=runner, daemon=True)
    t.start()
    t.join(timeout)
    if t.is_alive():
        raise TimeoutError("zaman aşımı")
    if "e" in box:
        raise box["e"]
    return box.get("v")


def _to_utc(value) -> Optional[dt.datetime]:
    """Her türlü tarih değerini (liste, str, naive/aware datetime) UTC'ye çevirir."""
    if value is None:
        return None
    if isinstance(value, (list, tuple, set)):
        dates = [d for d in (_to_utc(v) for v in value) if d]
        return min(dates) if dates else None
    if isinstance(value, dt.datetime):
        return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)
    if isinstance(value, dt.date):
        return dt.datetime(value.year, value.month, value.day, tzinfo=UTC)
    if isinstance(value, str):
        s = value.strip()
        if not s:
            return None
        try:
            return _to_utc(dt.datetime.fromisoformat(s.replace("Z", "+00:00")))
        except ValueError:
            pass
        for fmt in ("%Y-%m-%d", "%d-%b-%Y", "%Y.%m.%d", "%d.%m.%Y", "%Y/%m/%d", "%Y-%m-%d %H:%M:%S"):
            try:
                return dt.datetime.strptime(s, fmt).replace(tzinfo=UTC)
            except ValueError:
                continue
    return None


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def extract_host(value: str) -> str:
    """'https://Kullanici@WWW.Ornek.com:8080/yol?x=1' -> 'www.ornek.com'. Geçersizse ValueError."""
    v = (value or "").strip().lower()
    if not v:
        raise ValueError("Boş alan adı girildi.")
    if "://" not in v:
        v = "//" + v
    try:
        host = urlparse(v).hostname
    except ValueError:
        raise ValueError("Adres ayrıştırılamadı.")
    if not host:
        raise ValueError("Adreste alan adı bulunamadı.")
    host = host.rstrip(".")
    if _is_ip(host):
        return host
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        raise ValueError("Geçersiz alan adı (IDNA).")
    if "." not in host or not HOST_RE.match(host):
        raise ValueError(f"Geçersiz alan adı: {host!r}")
    return host


def registrable_domain(host: str) -> str:
    """'login.ornek.com.tr' -> 'ornek.com.tr' (WHOIS/RDAP sorgusu bu isim üzerinden yapılır)."""
    if _TLD:
        try:
            ext = _TLD(host)
            if ext.domain and ext.suffix:
                return f"{ext.domain}.{ext.suffix}"
        except Exception:
            pass
    labels = host.split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in SECOND_LEVEL:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _lev(a: str, b: str) -> int:
    """Düzenleme mesafesi (3 = 'çok uzak')."""
    if a == b:
        return 0
    if abs(len(a) - len(b)) > 2:
        return 3
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _session() -> requests.Session:
    s = requests.Session()
    retry = Retry(total=2, backoff_factor=0.4, status_forcelist=(429, 500, 502, 503, 504),
                  allowed_methods=("GET",), raise_on_status=False)
    s.mount("https://", HTTPAdapter(max_retries=retry))
    s.headers.update({"User-Agent": USER_AGENT, "Accept": "application/rdap+json, application/json"})
    return s


# ------------------------------------------------------------------
# 1. KAYIT BİLGİSİ: RDAP (443) -> yedek: WHOIS (43)
# ------------------------------------------------------------------
def _load_bootstrap(session: requests.Session) -> dict:
    """IANA'nın resmi 'TLD -> RDAP sunucusu' listesi (haftalık önbelleklenir)."""
    cached = _load_json(BOOTSTRAP_FILE) or {}
    if cached.get("map") and cached.get("ts", 0) > time.time() - BOOTSTRAP_TTL:
        return cached["map"]
    try:
        r = session.get(BOOTSTRAP_URL, timeout=HTTP_TIMEOUT)
        if r.status_code == 200:
            mapping = {}
            for tlds, urls in r.json().get("services", []):
                for t in tlds:
                    mapping[t.lower()] = urls
            if mapping:
                _save_json_atomic(BOOTSTRAP_FILE, {"ts": time.time(), "map": mapping})
                return mapping
    except (requests.RequestException, ValueError):
        pass
    return cached.get("map") or {}      # ulaşılamazsa eski kopya


def _parse_rdap(data: dict) -> dict:
    created = expires = None
    for ev in data.get("events") or []:
        action = (ev.get("eventAction") or "").lower()
        d = _to_utc(ev.get("eventDate"))
        if not d:
            continue
        if action == "registration":
            created = d if created is None or d < created else created
        elif action == "expiration":
            expires = d

    registrar = None
    for ent in data.get("entities") or []:
        if "registrar" in (ent.get("roles") or []):
            vcard = (ent.get("vcardArray") or [None, []])[1] or []
            for item in vcard:
                if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                    registrar = str(item[3])
                    break
            if registrar:
                break

    nameservers = sorted({(ns.get("ldhName") or "").lower() for ns in data.get("nameservers") or [] if ns.get("ldhName")})
    return {
        "status": "registered", "source": "RDAP",
        "created": created.isoformat() if created else None,
        "expires": expires.isoformat() if expires else None,
        "registrar": registrar, "nameservers": nameservers,
        "statuses": list(data.get("status") or []),
    }


def rdap_lookup(registrable: str, session: requests.Session) -> dict:
    tld = registrable.rsplit(".", 1)[-1]
    bases = list(_load_bootstrap(session).get(tld) or FALLBACK_RDAP.get(tld, []))
    authoritative = set(bases)
    bases.append(RDAP_AGGREGATOR)
    last_err = None
    for base in bases:
        url = f"{base.rstrip('/')}/domain/{registrable}"
        try:
            r = session.get(url, timeout=HTTP_TIMEOUT)
        except requests.RequestException as e:
            last_err = f"RDAP bağlantı hatası: {e.__class__.__name__}"
            continue
        if r.status_code == 404:
            # Sadece alanın kendi kayıt otoritesinin 404'ü "kayıtlı değil" anlamına gelir.
            # (rdap.org 404'ü, o uzantı için RDAP olmaması da olabilir.)
            if base in authoritative:
                return {"status": "not_registered", "source": "RDAP"}
            last_err = "Bu uzantı için RDAP sunucusu bulunamadı"
            continue
        if r.status_code == 200:
            try:
                return _parse_rdap(r.json())
            except ValueError:
                last_err = "RDAP yanıtı okunamadı"
                continue
        last_err = f"RDAP HTTP {r.status_code}"
    return {"status": "unknown", "error": last_err}


def whois_lookup(registrable: str) -> dict:
    if whois is None:
        return {"status": "unknown", "error": "python-whois yüklü değil"}

    def _call():
        try:
            return whois.whois(registrable, timeout=WHOIS_TIMEOUT)
        except TypeError:               # eski sürümlerde timeout parametresi yok
            return whois.whois(registrable)

    try:
        info = _run_with_timeout(_call, WHOIS_TIMEOUT + 2)
    except TimeoutError:
        return {"status": "unknown", "error": "WHOIS zaman aşımı (Port 43 engelli olabilir)"}
    except Exception as e:              # noqa: BLE001
        msg = str(e).lower()
        if any(k in msg for k in ("no match", "not found", "no entries", "no data found", "available")):
            return {"status": "not_registered", "source": "WHOIS"}
        return {"status": "unknown", "error": f"WHOIS hatası: {e.__class__.__name__}"}

    created = _to_utc(getattr(info, "creation_date", None))
    expires = _to_utc(getattr(info, "expiration_date", None))
    if not created and not getattr(info, "domain_name", None):
        return {"status": "unknown", "error": "WHOIS boş yanıt döndü"}

    ns = getattr(info, "name_servers", None) or []
    if isinstance(ns, str):
        ns = [ns]
    statuses = getattr(info, "status", None) or []
    if isinstance(statuses, str):
        statuses = [statuses]
    registrar = getattr(info, "registrar", None)
    return {
        "status": "registered", "source": "WHOIS",
        "created": created.isoformat() if created else None,
        "expires": expires.isoformat() if expires else None,
        "registrar": str(registrar) if registrar else None,
        "nameservers": sorted({str(n).lower() for n in ns}),
        "statuses": [str(s) for s in statuses],
    }


def registration_lookup(registrable: str, use_cache: bool = True) -> dict:
    cache = (_load_json(CACHE_FILE) or {}) if use_cache else {}
    entry = cache.get(registrable)
    if entry:
        ttl = CACHE_TTL if entry["data"].get("status") == "registered" else CACHE_TTL_NEGATIVE
        if entry.get("ts", 0) > time.time() - ttl:
            return {**entry["data"], "cached": True}

    session = _session()
    result = rdap_lookup(registrable, session)
    if result["status"] == "unknown" or (result["status"] == "registered" and not result.get("created")):
        fallback = whois_lookup(registrable)
        if fallback["status"] != "unknown":
            result = fallback
        elif result["status"] == "unknown":
            result["error"] = "; ".join(e for e in (result.get("error"), fallback.get("error")) if e) or None

    if use_cache and result["status"] in ("registered", "not_registered"):
        cache[registrable] = {"ts": time.time(), "data": result}
        _save_json_atomic(CACHE_FILE, cache)
    return {**result, "cached": False}


# ------------------------------------------------------------------
# 2. DNS VE TLS
# ------------------------------------------------------------------
def dns_lookup(host: str) -> dict:
    if _is_ip(host):
        return {"ips": [host], "error": None}
    try:
        infos = _run_with_timeout(lambda: socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP), 5)
        return {"ips": sorted({i[4][0] for i in infos}), "error": None}
    except socket.gaierror:
        return {"ips": [], "error": "Çözümlenemedi (kayıt yok)"}
    except TimeoutError:
        return {"ips": [], "error": "DNS zaman aşımı"}
    except Exception as e:              # noqa: BLE001
        return {"ips": [], "error": f"DNS hatası: {e.__class__.__name__}"}


def tls_probe(host: str, timeout: float = 5) -> dict:
    """
    Sadece TLS el sıkışması yapar (HTTP isteği göndermez). Dikkat: hedef siteye bağlanır,
    IP adresiniz sitenin sahibi tarafından görülebilir. Bu yüzden varsayılan olarak kapalıdır.
    """
    info: dict = {"checked": True, "ok": False}
    ctx = ssl.create_default_context(cafile=certifi.where()) if certifi else ssl.create_default_context()
    try:
        with socket.create_connection((host, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as s:
                cert = s.getpeercert() or {}
                issuer = dict(x[0] for x in cert.get("issuer", ()))
                not_before = ssl.cert_time_to_seconds(cert["notBefore"]) if cert.get("notBefore") else None
                not_after = ssl.cert_time_to_seconds(cert["notAfter"]) if cert.get("notAfter") else None
                info.update(
                    ok=True,
                    issuer=issuer.get("organizationName") or issuer.get("commonName"),
                    version=s.version(),
                    not_before=dt.datetime.fromtimestamp(not_before, UTC).isoformat() if not_before else None,
                    not_after=dt.datetime.fromtimestamp(not_after, UTC).isoformat() if not_after else None,
                    cert_age_days=int((time.time() - not_before) // 86400) if not_before else None,
                )
    except ssl.SSLCertVerificationError as e:
        info.update(error_type="cert", error=getattr(e, "verify_message", None) or str(e))
    except ssl.SSLError as e:
        info.update(error_type="tls", error=f"TLS hatası: {e.__class__.__name__}")
    except (OSError, TimeoutError) as e:
        info.update(error_type="unreachable", error=f"443 portuna bağlanılamadı ({e.__class__.__name__})")
    return info


# ------------------------------------------------------------------
# 3. RİSK DEĞERLENDİRMESİ
# ------------------------------------------------------------------
def _unicode_scripts(ascii_host: str) -> set:
    try:
        text = ascii_host.encode("ascii").decode("idna")
    except UnicodeError:
        return set()
    return {unicodedata.name(ch, "").split(" ")[0] for ch in text if ch.isalpha()} - {""}


def lexical_signals(host: str, registrable: str) -> list:
    sigs: list = []
    label = registrable.split(".")[0]
    tld = registrable.rsplit(".", 1)[-1]
    flat = host.replace("-", "")
    brand_hit = set()

    # Marka taklidi (resmi alan adı değilse)
    for brand, officials in BRAND_DOMAINS.items():
        if registrable in officials or any(host == d or host.endswith("." + d) for d in officials):
            continue
        if brand in flat:
            brand_hit.add(brand)
            sigs.append(Signal("high", f"'{brand}' markasını içeriyor ama resmi alan adı değil (marka taklidi)", 35))

    # Yazım hatası taklidi (trendyol -> trendyoI, trendyool)
    label_flat = label.replace("-", "")
    for brand, officials in BRAND_DOMAINS.items():
        if brand in brand_hit or registrable in officials or len(brand) < 6:
            continue
        limit = 2 if len(brand) >= 9 else 1
        if label_flat != brand and 0 < _lev(label_flat, brand) <= limit:
            sigs.append(Signal("high", f"'{brand}' markasına çok benzer yazılış (typosquatting)", 35))

    # IDN / homograf
    if host.startswith("xn--") or ".xn--" in host:
        scripts = _unicode_scripts(host)
        if "LATIN" in scripts and len(scripts) > 1:
            sigs.append(Signal("high", f"Karışık alfabe (homograf saldırısı): {', '.join(sorted(scripts))}", 25))
        else:
            sigs.append(Signal("medium", "Uluslararası (punycode / IDN) alan adı", 10))

    words = sorted({w for w in SUSPICIOUS_WORDS if w in flat})
    if words:
        sigs.append(Signal("medium", f"Şüpheli kelimeler: {', '.join(words)}", min(8 * len(words), 24)))

    hyphens = label.count("-")
    if hyphens >= 3:
        sigs.append(Signal("medium", f"Çok sayıda tire ({hyphens})", 10))
    elif hyphens == 2:
        sigs.append(Signal("low", "Alan adında 2 tire var", 5))

    if sum(c.isdigit() for c in label) >= 4:
        sigs.append(Signal("low", "Alan adında çok sayıda rakam", 8))
    if len(label) >= 25:
        sigs.append(Signal("low", f"Alan adı çok uzun ({len(label)} karakter)", 8))
    if host.count(".") - registrable.count(".") >= 3:
        sigs.append(Signal("low", "Çok katmanlı alt alan adı", 8))
    if tld in SUSPICIOUS_TLDS:
        sigs.append(Signal("medium", f"Sahte sitelerde sık kullanılan uzantı (.{tld})", 10))
    return sigs


def _age_signal(age_days: int) -> Optional[Signal]:
    if age_days < 7:
        return Signal("high", f"Alan adı {age_days} günlük: son 1 hafta içinde kaydedilmiş", 45)
    if age_days < 30:
        return Signal("high", f"Alan adı {age_days} günlük (1 aydan yeni)", 35)
    if age_days < 90:
        return Signal("medium", f"Alan adı {age_days} günlük (3 aydan yeni)", 20)
    if age_days < 180:
        return Signal("medium", f"Alan adı {age_days} günlük (6 aydan yeni)", 10)
    return None


def _evaluate(report: DomainReport, host: str, is_ip: bool) -> None:
    sigs: list = []

    if is_ip:
        sigs.append(Signal("high", "Doğrudan IP adresiyle erişim (alan adı yok)", 30))
    else:
        sigs.extend(lexical_signals(host, report.registrable))

    if report.registration_status == "registered" and report.age_days is not None:
        s = _age_signal(report.age_days)
        if s:
            sigs.append(s)
        else:
            sigs.append(Signal("info", f"Alan adı {report.age_days} gündür kayıtlı", 0))
    elif report.registration_status == "registered":
        sigs.append(Signal("low", "Kayıt tarihi öğrenilemedi (yaş hesaplanamadı)", 5))
    elif report.registration_status == "unknown" and not is_ip:
        sigs.append(Signal("low", f"Kayıt bilgisi alınamadı: {report.error or 'bilinmeyen sebep'}", 5))

    if report.dns_error and not is_ip:
        sigs.append(Signal("low", f"DNS: {report.dns_error}", 5))
    for ip in report.ips:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if not is_ip and (addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved or addr.is_unspecified):
            sigs.append(Signal("medium", f"Genel bir alan adı özel/ayrılmış IP'ye çözülüyor ({ip}); DNS filtresi (sinkhole) olabilir", 20))
            break

    tls = report.tls or {}
    if tls.get("checked"):
        if tls.get("ok"):
            age = tls.get("cert_age_days")
            if age is not None and age < 14:
                sigs.append(Signal("medium", f"TLS sertifikası çok yeni ({age} günlük)", 15))
            else:
                sigs.append(Signal("info", f"TLS sertifikası geçerli ({tls.get('issuer') or 'bilinmeyen kuruluş'})", 0))
        elif tls.get("error_type") == "cert":
            sigs.append(Signal("high", f"Geçersiz TLS sertifikası: {tls.get('error')}", 20))
        elif tls.get("error_type") == "unreachable":
            sigs.append(Signal("info", tls.get("error", "443 portu erişilemez"), 0))

    report.signals = sigs
    report.risk_score = min(100, sum(s.points for s in sigs))

    if report.registration_status == "not_registered":
        report.risk_level = "NOT_REGISTERED"
    elif report.risk_score >= 55:
        report.risk_level = "HIGH"
    elif report.risk_score >= 25:
        report.risk_level = "MEDIUM"
    elif report.age_days is None and not is_ip:
        report.risk_level = "UNKNOWN"      # veri yok: "güvenli" demek yanlış olur
    else:
        report.risk_level = "LOW"


# ------------------------------------------------------------------
# 4. ANA FONKSİYON
# ------------------------------------------------------------------
def analyze_domain_deep(domain_name: str, *, tls: bool = False, use_cache: bool = True, quiet: bool = False) -> DomainReport:
    """
    tls=True       : hedef siteye 443'ten TLS el sıkışması yapar (IP'niz görülebilir).
    use_cache=True : kayıt bilgisi 24 saat yerelde saklanır (RDAP'a gereksiz yük bindirmez).
    quiet=True     : ekrana yazmaz, sadece DomainReport döner.
    """
    started = time.perf_counter()
    report = DomainReport(input=str(domain_name))

    try:
        host = extract_host(domain_name)
    except ValueError as e:
        report.error = str(e)
        if not quiet:
            print(f"[!] Geçersiz giriş: {e}")
        return report

    report.host = host
    is_ip = _is_ip(host)
    report.registrable = host if is_ip else registrable_domain(host)

    if not quiet:
        print(f"[*] '{host}' için Derin İstihbarat (Deep Forensics) Başlatılıyor...")

    with ThreadPoolExecutor(max_workers=3) as pool:
        f_dns = pool.submit(dns_lookup, host)
        f_reg = None if is_ip else pool.submit(registration_lookup, report.registrable, use_cache)
        f_tls = pool.submit(tls_probe, host) if tls else None

        try:
            dns = f_dns.result()
        except Exception as e:
            dns = {"ips": [], "error": f"DNS hatası: {type(e).__name__}"}
        report.ips, report.dns_error = dns["ips"], dns["error"]
        if f_reg:
            try:
                reg = f_reg.result()
            except Exception as e:
                reg = {"status": "unknown", "error": f"Kayıt sorgusu hatası: {type(e).__name__}: {e}"}
            report.registration_status = reg.get("status", "unknown")
            report.source = reg.get("source", "")
            report.created, report.expires = reg.get("created"), reg.get("expires")
            report.registrar = reg.get("registrar")
            report.nameservers = reg.get("nameservers") or []
            report.statuses = reg.get("statuses") or []
            report.error = reg.get("error")
            report.cached = bool(reg.get("cached"))
        if f_tls:
            try:
                report.tls = f_tls.result()
            except Exception as e:
                report.tls = {"error": f"TLS hatası: {type(e).__name__}"}

    created = _to_utc(report.created)
    if created:
        report.age_days = max(0, (dt.datetime.now(UTC) - created).days)

    _evaluate(report, host, is_ip)
    report.elapsed_ms = int((time.perf_counter() - started) * 1000)

    if not quiet:
        print_report(report)
    return report


# ------------------------------------------------------------------
# 5. ÇIKTI
# ------------------------------------------------------------------
_SEV = {"high": "YÜKSEK", "medium": "ORTA", "low": "DÜŞÜK", "info": "BİLGİ"}
_VERDICT = {
    "HIGH": "[!] KIRMIZI ALARM: Yüksek risk! Sahte/oltalama sitesi olma ihtimali yüksek.",
    "MEDIUM": "[-] SARI ALARM: Şüpheli belirtiler var, dikkatli olunmalı.",
    "LOW": "[✓] DÜŞÜK RİSK: Belirgin bir tehdit işareti bulunamadı (bu, kesin güvenlik kanıtı değildir).",
    "UNKNOWN": "[?] BELİRSİZ: Yeterli veri alınamadı, sonuç verilemiyor.",
    "NOT_REGISTERED": "[?] KAYITLI DEĞİL: Alan adı şu an kayıtlı görünmüyor (kapatılmış ya da hiç alınmamış olabilir).",
}


def _human_age(days: int) -> str:
    years, rest = divmod(days, 365)
    months = rest // 30
    if years:
        return f"{days} gün (~{years} yıl {months} ay)"
    return f"{days} gün" + (f" (~{months} ay)" if months else "")


def print_report(r: DomainReport) -> None:
    lines = []
    lines.append(f"    ├─ Hedef IP Adresi: {', '.join(r.ips) if r.ips else '[!] ' + (r.dns_error or 'Bulunamadı')}")
    if r.registrable and r.registrable != r.host and not _is_ip(r.host):
        lines.append(f"    ├─ Kayıtlı Alan Adı: {r.registrable}")

    if r.registration_status == "registered":
        src = f"{r.source}{' / önbellek' if r.cached else ''}"
        lines.append(f"    ├─ Kayıt Durumu: Kayıtlı (kaynak: {src})")
        if r.created:
            lines.append(f"    ├─ Kayıt Tarihi: {r.created[:10]}")
        if r.age_days is not None:
            lines.append(f"    ├─ Domain Yaşı: {_human_age(r.age_days)}")
        if r.expires:
            lines.append(f"    ├─ Bitiş Tarihi: {r.expires[:10]}")
        if r.registrar:
            lines.append(f"    ├─ Kayıt Kuruluşu: {r.registrar}")
        if r.nameservers:
            lines.append(f"    ├─ Ad Sunucuları: {', '.join(r.nameservers[:4])}")
    elif r.registration_status == "not_registered":
        lines.append("    ├─ Kayıt Durumu: Kayıtlı değil")
    else:
        lines.append(f"    ├─ Kayıt Durumu: Öğrenilemedi ({r.error or 'bilinmeyen sebep'})")

    if r.tls.get("checked"):
        if r.tls.get("ok"):
            lines.append(f"    ├─ TLS: {r.tls.get('version')} · {r.tls.get('issuer')} · sertifika {r.tls.get('cert_age_days')} günlük")
        else:
            lines.append(f"    ├─ TLS: [!] {r.tls.get('error')}")

    visible = [s for s in r.signals if s.severity != "info" or s.points]
    if visible:
        lines.append("    ├─ Risk Sinyalleri:")
        for s in sorted(visible, key=lambda x: -x.points):
            lines.append(f"    │    • [{_SEV.get(s.severity, s.severity)}] {s.text} (+{s.points})")
    lines.append(f"    ├─ Risk Skoru: {r.risk_score}/100  ({r.elapsed_ms} ms)")
    lines.append(f"    └─ {_VERDICT.get(r.risk_level, r.risk_level)}\n")
    print("\n".join(lines))


def main(argv=None) -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8")      # Windows konsolunda Türkçe/çizgi karakterleri
    except Exception:
        pass

    ap = argparse.ArgumentParser(description="AntiGravity Derin Alan Adı İstihbaratı")
    ap.add_argument("hedefler", nargs="*", help="alan adı veya URL (boşsa örnek testler çalışır)")
    ap.add_argument("--tls", action="store_true", help="TLS sertifikasını da incele (hedef siteye bağlanır)")
    ap.add_argument("--no-cache", action="store_true", help="önbelleği kullanma")
    ap.add_argument("--json", action="store_true", help="sonucu JSON olarak yazdır")
    args = ap.parse_args(argv)

    targets = args.hedefler
    if not targets:
        print("--- 1. GERÇEK VE KÖKLÜ SİTE TESTİ ---")
        analyze_domain_deep("trendyol.com", tls=args.tls, use_cache=not args.no_cache)
        print("--- 2. ŞÜPHELİ (HAYALİ VEYA YENİ) SİTE TESTİ ---")
        analyze_domain_deep("bedava-netflix-hediyesi-2026.com", tls=args.tls, use_cache=not args.no_cache)
        return 0

    reports = [analyze_domain_deep(t, tls=args.tls, use_cache=not args.no_cache, quiet=args.json) for t in targets]
    if args.json:
        print(json.dumps([r.to_dict() for r in reports], ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
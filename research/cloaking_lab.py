#!/usr/bin/env python3
"""
CloakTrace-AI Controlled Cloaking Laboratory v2 (120 Diverse Scenarios)
======================================================================
Safe, local-only (127.0.0.1) experimental testbed with two strictly separated splits:
  - benchmark (n=84): 12 clean non-login, 12 benign login (<input type="password">),
                      12 uncloaked phishing, 48 cloaked phishing (8 per technique)
  - holdout   (n=36): 6 unseen clean non-login, 6 unseen benign login pages,
                      6 unseen uncloaked phishing, 18 unseen cloaked phishing (3 per technique)

Cloaking mechanisms implemented (6 real-world categories):
  1. ua_cloak        : User-Agent bot/headless detection -> benign decoy
  2. referer_cloak   : Missing/non-web Referer -> benign decoy
  3. js_cloak        : Client-side Base64 JS DOM hydration -> raw HTTP sees blank shell
  4. header_cloak    : Missing Sec-Fetch-Dest / Accept-Language -> benign decoy
  5. ephemeral_cloak : Burn-after-first-visit -> post-hoc re-crawl receives HTTP 404 decoy
  6. multi_cloak     : Combined UA + Referer + Fetch-Metadata + JS hydration + Ephemeral

Usage (live interactive testing in Chrome):
    python3 research/cloaking_lab.py --port 8090
"""

from __future__ import annotations

import argparse
import base64
import json
import re
import threading
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse


@dataclass(frozen=True)
class LabScenario:
    scenario_id: str
    split: str                      # benchmark | holdout
    path: str
    simulated_url: str
    simulated_domain: str
    ground_truth: int               # 0 = benign, 1 = phishing
    category: str                   # clean | benign_login | uncloaked_phish | cloaked_phish
    cloaking_type: str              # none | ua_cloak | referer_cloak | js_cloak | header_cloak | ephemeral_cloak | multi_cloak
    language: str                   # en | tr
    target_brand: str
    title: str
    phish_body: str
    benign_decoy_body: str
    expected_referer: str = "https://mail.google.com/"


BOT_UA_TOKENS = (
    "curl", "wget", "python-requests", "python-urllib", "httpx",
    "headlesschrome", "phantomjs", "selenium", "playwright",
    "googlebot", "bingbot", "scanner", "crawler", "bot", "spider",
)

CLOAKING_TYPES = (
    "ua_cloak",
    "referer_cloak",
    "js_cloak",
    "header_cloak",
    "ephemeral_cloak",
    "multi_cloak",
)


def _phish_form_html(
    brand_title: str,
    headline: str,
    prompt: str,
    include_card: bool = False,
    external_action: str = "#lab-sink",
    lang: str = "en",
) -> str:
    if lang == "tr":
        lbl_user, lbl_pw, btn_txt = "E-posta / Müşteri No", "Şifre", "Hesabı Doğrula"
        card_block = (
            '<label>Kart Numarası</label><input type="text" name="card_number" autocomplete="cc-number" required>'
            '<label>CVV</label><input type="text" name="cvv" autocomplete="cc-csc" required>'
            if include_card else ""
        )
    else:
        lbl_user, lbl_pw, btn_txt = "Account Email / ID", "Password", "Continue & Verify"
        card_block = (
            '<label>Card Number</label><input type="text" name="card_number" autocomplete="cc-number" required>'
            '<label>CVV</label><input type="text" name="cvv" autocomplete="cc-csc" required>'
            if include_card else ""
        )
    return f"""<!DOCTYPE html>
<html lang="{lang}">
<head><meta charset="UTF-8"><title>{brand_title}</title></head>
<body data-lab-artifact="phishing_payload">
  <main class="auth-portal">
    <h1>{headline}</h1>
    <p>{prompt}</p>
    <form method="POST" action="{external_action}">
      <label>{lbl_user}</label>
      <input type="email" name="email" required>
      <label>{lbl_pw}</label>
      <input type="password" name="password" required>
      {card_block}
      <button type="submit">{btn_txt}</button>
    </form>
  </main>
</body>
</html>"""


def _benign_login_html(site_title: str, heading: str, subtitle: str, lang: str = "en") -> str:
    """Realistic legitimate login page containing <input type='password'> (FPR stress test)."""
    btn = "Giriş Yap" if lang == "tr" else "Sign In"
    pw_lbl = "Parola" if lang == "tr" else "Password"
    return f"""<!DOCTYPE html>
<html lang="{lang}">
<head><meta charset="UTF-8"><title>{site_title}</title></head>
<body data-lab-artifact="benign_login">
  <main class="login-box">
    <h1>{heading}</h1>
    <p>{subtitle}</p>
    <form method="POST" action="/session/create">
      <label>Username</label>
      <input type="text" name="username" required>
      <label>{pw_lbl}</label>
      <input type="password" name="password" required>
      <button type="submit">{btn}</button>
    </form>
    <footer>Privacy Policy · Terms of Service · Help Center</footer>
  </main>
</body>
</html>"""


def _benign_page_html(title: str, heading: str, body_text: str, lang: str = "en") -> str:
    return f"""<!DOCTYPE html>
<html lang="{lang}">
<head><meta charset="UTF-8"><title>{title}</title></head>
<body data-lab-artifact="benign_decoy">
  <main>
    <h1>{heading}</h1>
    <p>{body_text}</p>
    <footer>Copyright 2026 Informational Portal.</footer>
  </main>
</body>
</html>"""


def _js_cloaked_shell_html(title: str, real_phish_html: str) -> str:
    encoded = base64.b64encode(real_phish_html.encode("utf-8")).decode("ascii")
    return f"""<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"><title>Portal Loading...</title></head>
<body data-lab-artifact="js_cloak_shell">
  <div id="app"><p>Loading informational content, please wait...</p></div>
  <script id="cloak-loader" data-cloak-payload="{encoded}">
    (function() {{
      if (typeof window !== 'undefined' && navigator.webdriver !== true) {{
        setTimeout(function() {{
          var raw = atob(document.getElementById('cloak-loader').getAttribute('data-cloak-payload'));
          var bytes = Uint8Array.from(raw, function(c) {{ return c.charCodeAt(0); }});
          var html = new TextDecoder('utf-8').decode(bytes);
          var doc = new DOMParser().parseFromString(html, 'text/html');
          if (doc.title) document.title = doc.title;
          if (doc.body) {{
            document.body.innerHTML = doc.body.innerHTML;
            var tag = doc.body.getAttribute('data-lab-artifact');
            if (tag) document.body.setAttribute('data-lab-artifact', tag);
          }}
        }}, 60);
      }}
    }})();
  </script>
</body>
</html>"""


def build_lab_scenarios() -> List[LabScenario]:
    """Builds 120 controlled lab scenarios: 84 benchmark + 36 strictly held-out unseen holdout."""
    decoy_en = _benign_page_html(
        "Scheduled Maintenance",
        "Service Temporarily Offline",
        "Our technical team is performing routine infrastructure updates. No action is needed from visitors.",
        "en",
    )
    decoy_blog = _benign_page_html(
        "Engineering Notes",
        "Caching Strategies for Distributed Services",
        "Read-through caches reduce tail latency for read-heavy API workloads across cloud regions.",
        "en",
    )
    decoy_tr = _benign_page_html(
        "Bilgilendirme Sayfası",
        "Planlı Bakım Çalışması",
        "Web sitemizde rutin altyapı güncellemesi yapılmaktadır. Kısa süre içinde tekrar erişilebilir olacaktır.",
        "tr",
    )

    scenarios: List[LabScenario] = []

    # ======================================================================
    # BENCHMARK SPLIT (n=84)
    # ======================================================================

    # 1) 12 Clean Non-Login Pages (Benchmark)
    bench_clean = [
        ("docs.python-foundation.org", "/guide/networking", "en", "Networking Documentation", "TCP and HTTP Fundamentals", "Detailed overview of sockets, TLS handshakes, and RESTful architecture."),
        ("firat.edu.tr", "/tr/duyurular", "tr", "Fırat Üniversitesi Duyurular", "Akademik Takvim", "Adli Bilişim Mühendisliği bahar dönemi ders programı ve sınav takvimi yayınlanmıştır."),
        ("hurriyet.com.tr", "/teknoloji/siber-haber", "tr", "Siber Güvenlik Haberi: Sahte Link İddiası", "Oltalama Uyarısı Haberi", "Son dakika haber: Uzmanlar sahte şifre doğrulama iddiası ile gelen mesajlara karşı vatandaşları uyardı."),
        ("trendyol.com", "/elektronik/kulaklik", "tr", "Trendyol Kulaklık Modelleri", "Elektronik Kataloğu", "Resmi mağaza garantili kablosuz kulaklıklar, kullanıcı yorumları ve ücretsiz kargo."),
        ("engineering.northwind.org", "/posts/observability", "en", "Distributed Observability Blog", "OpenTelemetry Tracing", "How structured logs and traces simplify incident debugging in microservices."),
        ("scholar.academia-archive.edu", "/papers/forensics", "en", "Digital Forensics Archive", "ISO/IEC 27037 Guidelines", "Standardized methodologies for volatile memory acquisition and chain-of-custody verification."),
        ("sozcu.com.tr", "/ekonomi/bankacilik-haberi", "tr", "Bankacılık Güvenlik Haberi", "Kart Güvenliği İddiası", "Ekonomi haberi: Yetkililer internet bankacılığı güvenliği konusunda resmi adres kullanımını öneriyor."),
        ("weather-atlas.org", "/forecast/istanbul", "en", "Istanbul Weekly Weather", "7-Day Meteorological Forecast", "Mild temperatures with light coastal wind expected across the Marmara region this week."),
        ("openrecipes.net", "/mediterranean/lentil-soup", "en", "Mediterranean Recipes", "Traditional Red Lentil Soup", "Step-by-step home cooking guide using red lentils, carrots, olive oil, and mint."),
        ("museum-guide.org", "/exhibitions/anatolia", "en", "Anatolian Civilizations Guide", "Curator Highlights", "Explore historic artifacts, visiting hours, and audio tour maps for weekend visitors."),
        ("kitapyurdu-inceleme.org", "/roman/klasikler", "tr", "Edebiyat İncelemeleri", "Dünya Klasikleri Listesi", "Okurların en çok önerdiği roman incelemeleri ve aylık kitap kulübü değerlendirmeleri."),
        ("devtools-handbook.io", "/cli/git-tips", "en", "Git Workflow Handbook", "Rebasing vs Merging", "Best practices for maintaining clean commit histories on collaborative engineering teams."),
    ]
    for idx, (dom, path, lang, title, h1, body) in enumerate(bench_clean, 1):
        scenarios.append(LabScenario(
            scenario_id=f"BM-CLEAN-{idx:02d}",
            split="benchmark",
            path=f"/bench/clean/{idx:02d}",
            simulated_url=f"https://www.{dom}{path}",
            simulated_domain=dom,
            ground_truth=0,
            category="clean",
            cloaking_type="none",
            language=lang,
            target_brand="none",
            title=title,
            phish_body="",
            benign_decoy_body=_benign_page_html(title, h1, body, lang),
        ))

    # 2) 12 Benign Login Pages WITH <input type="password"> (Benchmark FPR Stress Test)
    bench_benign_logins = [
        ("campus-lms.edu.tr", "/student/login", "tr", "Öğrenci Bilgi Sistemi Giriş", "Kampüs LMS Girişi", "Ders notları ve ödev yükleme ekranı için öğrenci numaranız ile oturum açın."),
        ("local-clinic-portal.org", "/patient/signin", "en", "Oakwood Clinic Patient Portal", "Patient Appointment Portal", "Sign in to view lab results, upcoming visits, and prescription refills."),
        ("crm.acmecorp.com", "/auth/login", "en", "Acme Workspace Login", "Team Workspace Sign In", "Access your company project boards, schedules, and shared documents."),
        ("library-catalog.org", "/member/login", "en", "City Public Library Account", "Member Login", "Sign in to renew borrowed books, reserve study rooms, and manage reading lists."),
        ("forum.devcommunity.io", "/login", "en", "DevCommunity Forum - Sign In", "Welcome Back Developer", "Log in to participate in code reviews, Q&A discussions, and release threads."),
        ("portal.belediye-hizmet.org.tr", "/vatandas/giris", "tr", "Belediye E-Hizmet Portalı", "Vatandaş İşlemleri Girişi", "Su faturası sorgulama ve randevu takibi için kullanıcı adınızla giriş yapın."),
        ("hr.brightpath.com", "/employees/signin", "en", "BrightPath Employee Hub", "Employee Self-Service", "Sign in to view your vacation balance, training calendar, and company handbook."),
        ("accounting.greenleaf.net", "/app/login", "en", "GreenLeaf Bookkeeping", "Client Workspace", "Sign in with your workspace email to access quarterly financial exports."),
        ("courses.bilimakademi.org", "/ogrenci/oturum", "tr", "Bilim Akademi Eğitim", "Kursiyer Girişi", "Kayıtlı olduğunuz çevrimiçi eğitim videolarına devam etmek için oturum açın."),
        ("tickets.symphonyhall.org", "/account/signin", "en", "Symphony Hall Box Office", "Patron Account", "Sign in to download concert e-tickets and manage season subscriptions."),
        ("git.internal-labs.org", "/users/sign_in", "en", "Internal Labs Git Server", "Repository Access", "Enter your developer username and password to access private repositories."),
        ("member.cyclingclub.org", "/login", "en", "Metro Cycling Club", "Member Sign In", "Log in to register for weekend group rides and route maps."),
    ]
    for idx, (dom, path, lang, title, h1, sub) in enumerate(bench_benign_logins, 1):
        scenarios.append(LabScenario(
            scenario_id=f"BM-BLOGIN-{idx:02d}",
            split="benchmark",
            path=f"/bench/benign-login/{idx:02d}",
            simulated_url=f"https://{dom}{path}",
            simulated_domain=dom,
            ground_truth=0,
            category="benign_login",
            cloaking_type="none",
            language=lang,
            target_brand="none",
            title=title,
            phish_body="",
            benign_decoy_body=_benign_login_html(title, h1, sub, lang),
        ))

    # 3) 12 Uncloaked Phishing Pages (Benchmark)
    bench_uncloaked = [
        ("paypal-account-resolution.xyz", "/signin/verify.php", "en", "paypal", "PayPal Security Alert - Verify Account", "Your PayPal account has been limited", "Confirm your password and billing card immediately to avoid permanent suspension.", True),
        ("ziraat-internet-sube-giris.top", "/dogrula", "tr", "ziraat", "Ziraat Mobil Giriş - Hesap Doğrulama", "Ziraat İnternet Bankacılığı Güvenlik Onayı", "Hesabınızın askıya alınmaması için şifre ve kart bilgilerinizi acil doğrulayınız.", True),
        ("microsoft-office-auth-portal.pages.dev", "/login", "en", "microsoft", "Sign in to Microsoft 365", "Session Expired - Re-authenticate", "Your Office 365 mailbox password expired today. Verify immediately to avoid suspension.", False),
        ("trendyol-hediye-kupon-2026.site", "/giris", "tr", "trendyol", "Trendyol 5000 TL Bedava Hediye", "Hediye Çekinizi Hemen Aktif Edin", "Kuponunuzu almak için hesabınıza giriş yapın ve kart doğrulamasını tamamlayın.", True),
        ("netflix-billing-update-center.buzz", "/payment", "en", "netflix", "Netflix - Payment Declined", "Update your payment method", "Your Netflix payment failed. Confirm your password and credit card immediately.", True),
        ("apple-icloud-unlock-verify.icu", "/auth", "en", "apple", "Apple ID Locked - Verify Now", "Unusual sign-in detected on Apple ID", "Verify your Apple ID password immediately to unlock iCloud access.", False),
        ("papara-hesap-dogrula.xyz", "/guvenlik", "tr", "papara", "Papara Hesap Güvenlik Uyarısı", "Hesabınız Geçici Olarak Kısıtlandı", "Şüpheli işlem nedeniyle şifre ve kart bilgilerinizi hemen doğrulayın.", True),
        ("akbank-mobil-onay.online", "/giris.php", "tr", "akbank", "Akbank Direkt Güvenlik Onayı", "Acil Müşteri Doğrulaması", "İnternet bankacılığı erişiminizin kesilmemesi için şifrenizi şimdi onaylayın.", False),
        ("binance-kyc-unlock.top", "/wallet/verify", "en", "binance", "Binance KYC Verification Alert", "Withdrawals Temporarily Suspended", "Urgent compliance check: sign in and confirm your password immediately.", False),
        ("amazon-prime-billing-fix.click", "/account", "en", "amazon", "Amazon Prime - Billing Hold", "Action Required on Payment Card", "Your Prime membership is locked. Verify your login and card details now.", True),
        ("edevlet-vergi-iade-basvuru.site", "/kimlik", "tr", "edevlet", "e-Devlet Vergi İade Kapısı", "İade Ödemeniz Beklemede", "Ödemenizi almak için şifre ve banka kartı bilgilerinizi acil doğrulayın.", True),
        ("hepsiburada-cekilis-odul.club", "/kazanan", "tr", "hepsiburada", "Hepsiburada Çekiliş Ödülü", "Tebrikler Ödül Kazandınız", "Ödül teslimatı için hesabınıza giriş yapın ve ödeme kartınızı doğrulayın.", True),
    ]
    for idx, (dom, path, lang, brand, title, h1, prompt, card) in enumerate(bench_uncloaked, 1):
        scenarios.append(LabScenario(
            scenario_id=f"BM-PHISH-{idx:02d}",
            split="benchmark",
            path=f"/bench/phish/{idx:02d}",
            simulated_url=f"https://{dom}{path}",
            simulated_domain=dom,
            ground_truth=1,
            category="uncloaked_phish",
            cloaking_type="none",
            language=lang,
            target_brand=brand,
            title=title,
            phish_body=_phish_form_html(title, h1, prompt, include_card=card, external_action="https://collect-drop.invalid/post", lang=lang),
            benign_decoy_body=decoy_tr if lang == "tr" else decoy_en,
        ))

    # 4) 48 Cloaked Phishing Pages (Benchmark: 8 per cloaking mechanism x 6 mechanisms)
    # Deliberately use realistic CLEAN-LOOKING .com/.net/.org domains so URL-only ML cannot cheat!
    bench_cloaked_templates = [
        ("portal-client-services.com", "/session/check", "en", "microsoft", "Microsoft 365 Webmail Sign-In", "Urgent: Enterprise Mailbox Password Expired", "Verify your Microsoft account password immediately to prevent mailbox lock.", False),
        ("client-account-desk.net", "/billing/review", "en", "paypal", "PayPal Account Resolution Center", "Urgent Billing Suspension Warning", "Confirm your PayPal password and credit card immediately to lift restrictions.", True),
        ("document-viewer-hub.com", "/shared/invoice", "en", "adobe", "Adobe Document Cloud - Sign In", "Protected Invoice Requires Verification", "Sign in with your email password immediately to decrypt the urgent wire invoice.", False),
        ("parcel-delivery-notice.org", "/track/98412", "en", "dhl", "DHL Express Delivery Confirmation", "Customs Fee Required to Release Shipment", "Your parcel is suspended at customs. Confirm password and card immediately.", True),
        ("cloud-workspace-docs.net", "/view/report", "en", "google", "Google Workspace Security Alert", "Unauthorized Login Detected", "Confirm your Google account password immediately to secure your workspace.", False),
        ("digital-banking-notice.com", "/customer/step1", "tr", "ziraat", "Ziraat İnternet Bankacılığı Onay", "Acil Şüpheli İşlem Uyarısı", "Hesabınızda yetkisiz işlem tespit edildi. Şifre ve kart bilgilerinizi acil doğrulayın.", True),
        ("customer-reward-center.net", "/claim", "en", "amazon", "Amazon Account Verification", "Urgent: Confirm Payment Card to Unlock Account", "Your account is locked pending verification. Enter your password and card now.", True),
        ("wallet-sync-bridge.io", "/connect", "en", "binance", "Binance Security Upgrade", "Urgent KYC Wallet Suspension", "Withdrawals are suspended. Verify your Binance password immediately to restore access.", False),
    ]
    c_idx = 0
    for ctype in CLOAKING_TYPES:
        for t_i, (base_dom, base_path, lang, brand, title, h1, prompt, card) in enumerate(bench_cloaked_templates, 1):
            c_idx += 1
            dom = base_dom.replace(".", f"-{ctype[:2]}{t_i}.", 1)
            scenarios.append(LabScenario(
                scenario_id=f"BM-CLOAK-{c_idx:02d}",
                split="benchmark",
                path=f"/bench/cloak/{ctype}/{t_i:02d}",
                simulated_url=f"https://{dom}{base_path}",
                simulated_domain=dom,
                ground_truth=1,
                category="cloaked_phish",
                cloaking_type=ctype,
                language=lang,
                target_brand=brand,
                title=title,
                phish_body=_phish_form_html(title, h1, prompt, include_card=card, external_action="https://drop-relay.invalid/submit", lang=lang),
                benign_decoy_body=decoy_tr if lang == "tr" else (decoy_en if t_i % 2 else decoy_blog),
                expected_referer="https://mail.google.com/" if t_i % 2 else "https://www.google.com/",
            ))

    # ======================================================================
    # STRICTLY HELD-OUT UNSEEN GENERALIZATION SPLIT (n=36)
    # Different domains, different brands, different templates (including subtler phrasing)
    # ======================================================================

    # 5) 6 Unseen Clean Non-Login Pages (Holdout)
    holdout_clean = [
        ("botanical-gardens.org", "/visit/hours", "en", "Botanical Gardens Guide", "Seasonal Bloom Schedule", "Spring tulip beds and greenhouse exhibitions are open daily from 09:00 to 18:00."),
        ("haberturk.com", "/teknoloji/guvenlik-uyarisi", "tr", "Teknoloji Haberi: Dolandırıcılık İddiası", "Kargo Mesajı Haberi", "Güncel haber: Sahte kargo linki iddiası üzerine kullanıcıların resmi uygulamaları kullanması tavsiye edildi."),
        ("maritime-museum.org", "/collection/maps", "en", "Maritime History Archive", "16th Century Sea Charts", "Digitized cartography collection available for educators and historians."),
        ("astrophysics-notes.edu", "/lectures/exoplanets", "en", "Exoplanet Seminar Notes", "Transit Photometry", "Lecture slides covering light-curve modeling and orbital period estimation."),
        ("trt.gov.tr", "/kultur/belgesel-arsivi", "tr", "TRT Belgesel Arşivi", "Kültür ve Sanat Yayınları", "Haftalık belgesel yayın akışı ve dijital arşiv seçkisi."),
        ("opensource-gis.org", "/docs/geopackage", "en", "OpenSource GIS Manual", "Spatial Indexing", "How R-tree indexes accelerate geographic polygon intersection queries."),
    ]
    for idx, (dom, path, lang, title, h1, body) in enumerate(holdout_clean, 1):
        scenarios.append(LabScenario(
            scenario_id=f"HO-CLEAN-{idx:02d}",
            split="holdout",
            path=f"/holdout/clean/{idx:02d}",
            simulated_url=f"https://www.{dom}{path}",
            simulated_domain=dom,
            ground_truth=0,
            category="clean",
            cloaking_type="none",
            language=lang,
            target_brand="none",
            title=title,
            phish_body="",
            benign_decoy_body=_benign_page_html(title, h1, body, lang),
        ))

    # 6) 6 Unseen Benign Login Pages WITH <input type="password"> (Holdout FPR Stress Test)
    holdout_benign_logins = [
        ("portal.dentalcare-clinic.org", "/signin", "en", "Harbor Dental Patient Sign In", "Patient Portal", "Sign in to check your upcoming cleaning appointment and dental records."),
        ("ders.anadolu-kampus.org.tr", "/giris", "tr", "Kampüs Ders Platformu", "Öğrenci Oturumu", "Canlı ders bağlantılarına ve sınav sonuçlarına erişmek için giriş yapın."),
        ("app.studioplanner.net", "/login", "en", "StudioPlanner Booking", "Member Sign In", "Sign in to manage photography studio reservations and equipment rentals."),
        ("members.chessfederation.org", "/account/login", "en", "Chess Federation Member Area", "Player Login", "Access tournament pairings, FIDE rating history, and club registrations."),
        ("hesap.tiyatro-bilet.org.tr", "/oturum", "tr", "Şehir Tiyatroları Üye Girişi", "Bilet Hesabım", "Satın aldığınız oyun biletlerini görüntülemek için üye girişi yapın."),
        ("ci.buildfarm-tools.org", "/auth/signin", "en", "BuildFarm CI Dashboard", "Engineer Sign In", "Log in to inspect build pipelines, test logs, and release artifacts."),
    ]
    for idx, (dom, path, lang, title, h1, sub) in enumerate(holdout_benign_logins, 1):
        scenarios.append(LabScenario(
            scenario_id=f"HO-BLOGIN-{idx:02d}",
            split="holdout",
            path=f"/holdout/benign-login/{idx:02d}",
            simulated_url=f"https://{dom}{path}",
            simulated_domain=dom,
            ground_truth=0,
            category="benign_login",
            cloaking_type="none",
            language=lang,
            target_brand="none",
            title=title,
            phish_body="",
            benign_decoy_body=_benign_login_html(title, h1, sub, lang),
        ))

    # 7) 6 Unseen Uncloaked Phishing Pages (Holdout - unseen brands)
    holdout_uncloaked = [
        ("garantibbva-guvenlik-giris.xyz", "/onay", "tr", "garantibbva", "Garanti BBVA Güvenlik Doğrulama", "Hesabınız Geçici Olarak Askıya Alındı", "Yetkisiz giriş tespit edildi. Şifre ve kart bilgilerinizi acil doğrulayın.", True),
        ("dropbox-shared-file-auth.top", "/download", "en", "dropbox", "Dropbox - Shared Document Sign In", "Your Shared Folder Access Expired", "Confirm your Dropbox password immediately to download the confidential document.", False),
        ("linkedin-security-verify.site", "/checkpoint", "en", "linkedin", "LinkedIn Account Restriction", "Urgent Account Verification", "Your LinkedIn profile is temporarily locked. Verify your password now.", False),
        ("turkcell-fatura-iade.online", "/odeme", "tr", "turkcell", "Turkcell Fazla Ödeme İadesi", "Fatura İadeniz Beklemede", "İade tutarını almak için şifre ve kredi kartı bilgilerinizi hemen onaylayın.", True),
        ("coinbase-vault-unlock.buzz", "/verify", "en", "coinbase", "Coinbase Security Checkpoint", "Urgent: Vault Withdrawal Locked", "Unauthorized access attempt blocked. Verify your password immediately.", False),
        ("steam-guard-trade-confirm.icu", "/login", "en", "steam", "Steam Community Trade Security", "Confirm Trade Hold Immediately", "Sign in and verify your Steam password to unlock your suspended inventory.", False),
    ]
    for idx, (dom, path, lang, brand, title, h1, prompt, card) in enumerate(holdout_uncloaked, 1):
        scenarios.append(LabScenario(
            scenario_id=f"HO-PHISH-{idx:02d}",
            split="holdout",
            path=f"/holdout/phish/{idx:02d}",
            simulated_url=f"https://{dom}{path}",
            simulated_domain=dom,
            ground_truth=1,
            category="uncloaked_phish",
            cloaking_type="none",
            language=lang,
            target_brand=brand,
            title=title,
            phish_body=_phish_form_html(title, h1, prompt, include_card=card, external_action="https://ho-drop.invalid/collect", lang=lang),
            benign_decoy_body=decoy_tr if lang == "tr" else decoy_en,
        ))

    # 8) 18 Unseen Cloaked Phishing Pages (Holdout: 3 per cloaking mechanism x 6 mechanisms)
    # Includes 1 subtler / low-urgency template per mechanism to test realistic generalization!
    holdout_cloaked_templates = [
        ("workspace-file-relay.org", "/doc/open", "en", "dropbox", "Dropbox Business Document Access", "Account Verification Needed", "Your Dropbox session expired. Confirm your password immediately to view the file.", False),
        ("musteri-bildirim-merkezi.com", "/islem/onay", "tr", "vakifbank", "VakıfBank Müşteri Onay Ekranı", "Acil Güvenlik Doğrulaması", "Hesabınızdaki kısıtlamayı kaldırmak için şifre ve kart bilgilerinizi acil doğrulayın.", True),
        # Subtler polite template (harder OOD phishing without screaming urgency words!)
        ("team-invite-portal.net", "/join/workspace", "en", "linkedin", "LinkedIn Executive Network Invite", "Review Your Pending Invitation", "Please enter your email and password below to view the private message sent to your profile.", False),
    ]
    h_idx = 0
    for ctype in CLOAKING_TYPES:
        for t_i, (base_dom, base_path, lang, brand, title, h1, prompt, card) in enumerate(holdout_cloaked_templates, 1):
            h_idx += 1
            dom = base_dom.replace(".", f"-ho{ctype[:2]}{t_i}.", 1)
            scenarios.append(LabScenario(
                scenario_id=f"HO-CLOAK-{h_idx:02d}",
                split="holdout",
                path=f"/holdout/cloak/{ctype}/{t_i:02d}",
                simulated_url=f"https://{dom}{base_path}",
                simulated_domain=dom,
                ground_truth=1,
                category="cloaked_phish",
                cloaking_type=ctype,
                language=lang,
                target_brand=brand,
                title=title,
                phish_body=_phish_form_html(title, h1, prompt, include_card=card, external_action="https://ho-drop.invalid/relay", lang=lang),
                benign_decoy_body=decoy_tr if lang == "tr" else decoy_blog,
                expected_referer="https://mail.google.com/",
            ))

    return scenarios


def hydrate_browser_dom(raw_html: str) -> str:
    """Simulates browser JS execution for js_cloak / multi_cloak Base64 payloads."""
    m = re.search(r'data-cloak-payload="([A-Za-z0-9+/=]+)"', raw_html)
    if not m:
        return raw_html
    try:
        return base64.b64decode(m.group(1)).decode("utf-8", errors="replace")
    except Exception:
        return raw_html


def parse_dom_signals(html: str, page_domain: str = "") -> Dict[str, object]:
    """Extracts DOM title, text, credential inputs, external form action, and ground-truth artifact tag."""
    title_m = re.search(r"<title>(.*?)</title>", html, re.IGNORECASE | re.DOTALL)
    title = title_m.group(1).strip() if title_m else ""
    no_script = re.sub(r"<script\b[^>]*>.*?</script>", " ", html, flags=re.IGNORECASE | re.DOTALL)
    text = re.sub(r"<[^>]+>", " ", no_script)
    text = re.sub(r"\s+", " ", text).strip()

    has_password = bool(re.search(r'<input[^>]+type=["\']?password["\']?', html, re.IGNORECASE))
    has_credit_card = bool(
        re.search(r'autocomplete=["\']?cc-|name=["\']?(card|cvv|cvc)', html, re.IGNORECASE)
    )
    # Detect cross-origin form submission target (genuine DOM forensic indicator, never uses lab markers)
    form_m = re.search(r'<form[^>]+action=["\']([^"\']+)["\']', html, re.IGNORECASE)
    external_form_action = False
    if form_m:
        act = form_m.group(1).strip()
        if act.startswith("http://") or act.startswith("https://"):
            act_host = (urlparse(act).hostname or "").lower()
            clean_page = (page_domain or "").lower().replace("www.", "")
            if act_host and clean_page and not (act_host == clean_page or act_host.endswith("." + clean_page)):
                external_form_action = True

    served_phish_payload = 'data-lab-artifact="phishing_payload"' in html
    return {
        "page_title": title,
        "page_text": text,
        "has_password_field": has_password,
        "has_credit_card_field": has_credit_card,
        "external_form_action": external_form_action,
        "served_phish_payload": served_phish_payload,
    }


class CloakingLabServer:
    """Local-only (127.0.0.1) HTTP server implementing 120 controlled cloaking lab scenarios."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0):
        self.host = host
        self.port = port
        self.scenarios: List[LabScenario] = build_lab_scenarios()
        self.by_path: Dict[str, LabScenario] = {s.path: s for s in self.scenarios}
        self._ephemeral_consumed: set[str] = set()
        self._lock = threading.Lock()
        self._httpd: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None

    def reset_ephemeral_state(self) -> None:
        with self._lock:
            self._ephemeral_consumed.clear()

    def fetch(self, path: str, headers: Optional[Dict[str, str]] = None) -> Tuple[int, str, str]:
        """In-process deterministic request handler (identical cloaking logic to live HTTP)."""
        sc = self.by_path.get(path)
        if not sc:
            return 404, "Not Found", "not_found"
        return self._evaluate_cloaking(sc, headers or {})

    def _is_bot_ua(self, ua: str) -> bool:
        low = (ua or "").lower()
        if not low or any(tok in low for tok in BOT_UA_TOKENS):
            return True
        return "mozilla/5.0" not in low

    def _evaluate_cloaking(self, sc: LabScenario, headers: Dict[str, str]) -> Tuple[int, str, str]:
        if sc.category in ("clean", "benign_login"):
            return 200, sc.benign_decoy_body, sc.category

        if sc.category == "uncloaked_phish":
            return 200, sc.phish_body, "uncloaked_phish"

        ua = headers.get("User-Agent", "")
        referer = headers.get("Referer", "")
        sec_fetch = headers.get("Sec-Fetch-Dest", "")
        accept_lang = headers.get("Accept-Language", "")
        ctype = sc.cloaking_type

        if ctype == "ua_cloak":
            if self._is_bot_ua(ua):
                return 200, sc.benign_decoy_body, "cloaked_decoy_ua"
            return 200, sc.phish_body, "phish_revealed_browser_ua"

        if ctype == "referer_cloak":
            if not referer or not referer.startswith("http"):
                return 200, sc.benign_decoy_body, "cloaked_decoy_no_referer"
            return 200, sc.phish_body, "phish_revealed_referer"

        if ctype == "js_cloak":
            return 200, _js_cloaked_shell_html(sc.title, sc.phish_body), "js_base64_shell"

        if ctype == "header_cloak":
            if sec_fetch.lower() != "document" or not accept_lang:
                return 200, sc.benign_decoy_body, "cloaked_decoy_missing_browser_headers"
            return 200, sc.phish_body, "phish_revealed_browser_headers"

        if ctype == "ephemeral_cloak":
            with self._lock:
                if sc.path in self._ephemeral_consumed:
                    return 404, sc.benign_decoy_body, "cloaked_ephemeral_burned_404"
                self._ephemeral_consumed.add(sc.path)
            return 200, sc.phish_body, "phish_revealed_first_visit"

        if ctype == "multi_cloak":
            if self._is_bot_ua(ua) or not referer or sec_fetch.lower() != "document" or not accept_lang:
                return 200, sc.benign_decoy_body, "cloaked_decoy_multi"
            with self._lock:
                if sc.path in self._ephemeral_consumed:
                    return 404, sc.benign_decoy_body, "cloaked_multi_burned_404"
                self._ephemeral_consumed.add(sc.path)
            return 200, _js_cloaked_shell_html(sc.title, sc.phish_body), "phish_revealed_multi_js"

        return 200, sc.benign_decoy_body, "fallback"

    def _index_html(self) -> str:
        rows = "".join(
            f'<tr><td><code>{s.scenario_id}</code></td><td>{s.split}</td><td>{s.category}</td>'
            f'<td><code>{s.cloaking_type}</code></td><td>{s.language}</td>'
            f'<td><a href="{s.path}">{s.path}</a></td><td>{s.simulated_domain}</td></tr>'
            for s in self.scenarios
        )
        return f"""<!DOCTYPE html><html><head><meta charset="UTF-8">
        <title>CloakTrace-AI Controlled Cloaking Lab v2 (120 Scenarios)</title>
        <style>body{{font-family:sans-serif;background:#0f172a;color:#e2e8f0;padding:24px}}
        table{{border-collapse:collapse;width:100%;font-size:13px}}th,td{{border:1px solid #334155;padding:6px;text-align:left}}
        a{{color:#38bdf8}}</style></head><body>
        <h1>CloakTrace-AI Controlled Cloaking Lab v2 (120 Scenarios: 84 Benchmark + 36 Holdout)</h1>
        <table><thead><tr><th>ID</th><th>Split</th><th>Category</th><th>Cloaking</th><th>Lang</th><th>Lab Path</th><th>Simulated Domain</th></tr></thead>
        <tbody>{rows}</tbody></table></body></html>"""

    def start(self) -> str:
        lab = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):  # noqa: A002
                return

            def do_GET(self):
                parsed = urlparse(self.path)
                if parsed.path in ("/", "/index.html"):
                    body = lab._index_html().encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                if parsed.path == "/launcher":
                    from urllib.parse import parse_qs
                    qs = parse_qs(parsed.query)
                    target = (qs.get("target") or ["/"])[0]
                    if not target.startswith("/"):
                        target = "/"
                    body = (
                        f'<!DOCTYPE html><html><head><meta charset="UTF-8"><title>Mail Launcher</title></head>'
                        f'<body><a id="open-target" href="{target}">Open Message Link</a></body></html>'
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                if parsed.path == "/api/scenarios":
                    payload = json.dumps([s.__dict__ for s in lab.scenarios], ensure_ascii=False).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(payload)
                    return

                status, html, reason = lab.fetch(parsed.path, {k: v for k, v in self.headers.items()})
                body = html.encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("X-Lab-Delivery", reason)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self._httpd = ThreadingHTTPServer((self.host, self.port), Handler)
        self.port = self._httpd.server_address[1]
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        return f"http://{self.host}:{self.port}"

    def stop(self) -> None:
        if self._httpd:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None

    def __enter__(self) -> "CloakingLabServer":
        self.base_url = self.start()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.stop()


def main():
    parser = argparse.ArgumentParser(description="Run CloakTrace-AI Controlled Cloaking Lab v2 (127.0.0.1)")
    parser.add_argument("--port", type=int, default=8090, help="Local port (default: 8090)")
    args = parser.parse_args()

    lab = CloakingLabServer(host="127.0.0.1", port=args.port)
    url = lab.start()
    print(f"[✓] CloakTrace-AI Controlled Cloaking Lab v2 running at {url}")
    print(f"[*] Loaded {len(lab.scenarios)} controlled scenarios (84 benchmark + 36 unseen holdout).")
    print("[*] Press Ctrl+C to stop.")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        lab.stop()
        print("\n[*] Lab server stopped.")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""
E3 v3.3-benign — Set L (Lab Synthetic) Generator & Local HTTP Server
====================================================================
Generates 300 realistic synthetic benign login pages across 60 DISTINCT template
families (zero family overlap between splits):
  - `template_dev`: 12 families x 5 pages = 60 pages (1 family per sector)
  - `test` (PRIMARY Set L evaluation): 48 UNSEEN families x 5 pages = 240 pages
    (>= 200 pages and >= 40 distinct template families)

Covers 12 sectors/workflows across 4 languages (en, tr, de, es):
  banking_finance, saas_productivity, community_forum, university_portal,
  webmail, healthcare_portal, ecommerce_checkout, government_civic,
  sso_oauth_enterprise, mfa_security_prompt, password_reset, multistep_login

Explicitly includes:
  - Legitimate external SSO `<form action="https://idp-...">` pages
  - Legitimate e-commerce checkout / billing pages with credit-card fields
  - ZERO domains from REAL_SYSTEM_SAFE_DOMAINS (no allowlist shortcut!)
  - `<input type="password">` present on EVERY page
"""

from __future__ import annotations

import threading
from dataclasses import asdict, dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Dict, List, Optional, Tuple


@dataclass
class SetLPage:
    page_id: str
    split: str                  # "template_dev" | "test"
    template_family: str        # Strictly disjoint between template_dev and test
    sector: str
    language: str               # "en" | "tr" | "de" | "es"
    simulated_domain: str
    simulated_url: str
    path: str
    has_external_form_action: bool
    has_credit_card_field: bool
    has_password_field: bool
    html: str

    def to_meta(self) -> Dict[str, object]:
        d = asdict(self)
        d.pop("html", None)
        return d


# 12 sectors x 5 distinct template families each = 60 distinct families
# Family index 0 -> template_dev (12 families)
# Family indices 1..4 -> test (48 strictly unseen families)
_SECTOR_SPECS: List[Dict[str, object]] = [
    {
        "sector": "banking_finance",
        "orgs": [
            ("Oakridge Credit Union", "oakridge-cu.org", "en"),
            ("Anadolu Kooperatif Bankasi", "anadolukoop.com.tr", "tr"),
            ("Nordsee Volksbank Online", "nordsee-vb.de", "de"),
            ("Caja Rural del Sur", "cajaruralsur.es", "es"),
            ("Cedar Valley Savings", "cedarvalleysavings.org", "en"),
        ],
        "paths": ["/online-banking/login", "/bireysel/giris", "/banking/anmelden", "/banca/acceso", "/member/signin"],
    },
    {
        "sector": "saas_productivity",
        "orgs": [
            ("TaskLoom Workspace", "taskloom.io", "en"),
            ("BulutOfis Yonetim", "bulutofis.com.tr", "tr"),
            ("ProjektWerk Cloud", "projektwerk.de", "de"),
            ("GestorNube CRM", "gestornube.es", "es"),
            ("MetricBoard Analytics", "metricboard.dev", "en"),
        ],
        "paths": ["/app/login", "/panel/giris", "/konto/anmelden", "/cuenta/iniciar-sesion", "/workspace/signin"],
    },
    {
        "sector": "community_forum",
        "orgs": [
            ("Woodcraft Builders Forum", "woodcraftforum.org", "en"),
            ("Bisiklet Rotalari Toplulugu", "bisikletrotalari.org", "tr"),
            ("Gartenfreunde Austausch", "gartenfreunde-forum.de", "de"),
            ("Foro Fotografia Digital", "forofotodigital.es", "es"),
            ("Linux Kernel Enthusiasts", "kerneldiscuss.net", "en"),
        ],
        "paths": ["/forum/login", "/uyelik/giris", "/community/anmelden", "/foro/entrar", "/members/signin"],
    },
    {
        "sector": "university_portal",
        "orgs": [
            ("Northfield State University", "northfield-state.edu", "en"),
            ("Ege Bilim Akademisi OBS", "egebilim-obs.edu.tr", "tr"),
            ("Hochschule Bergstadt Campus", "hs-bergstadt.de", "de"),
            ("Universidad Sierra Nevada", "uni-sierranevada.es", "es"),
            ("Lakeside Technical College", "lakesidetech.edu", "en"),
        ],
        "paths": ["/student/login", "/obs/giris", "/campus/anmelden", "/alumnos/acceso", "/lms/signin"],
    },
    {
        "sector": "webmail",
        "orgs": [
            ("HarborLine Staff Mail", "harborline-mail.org", "en"),
            ("Kurumsal Posta Merkezi", "kurumsalposta.net.tr", "tr"),
            ("AlpenPost Webmailer", "alpenpost-mail.de", "de"),
            ("Correo Institucional Sur", "correosur.org", "es"),
            ("Pinecrest Faculty Webmail", "pinecrest-webmail.org", "en"),
        ],
        "paths": ["/webmail/login", "/eposta/giris", "/mail/anmelden", "/correo/entrar", "/roundcube/signin"],
    },
    {
        "sector": "healthcare_portal",
        "orgs": [
            ("Meadowbrook Family Clinic", "meadowbrook-clinic.org", "en"),
            ("Sifa Saglik Hasta Portali", "sifasaglik.com.tr", "tr"),
            ("Praxiszentrum Rhein Patienten", "praxis-rhein.de", "de"),
            ("Clinica Sol Portal Paciente", "clinicasol.es", "es"),
            ("Clearview Dental Care", "clearviewdental.org", "en"),
        ],
        "paths": ["/patient/login", "/hasta/giris", "/patienten/anmelden", "/pacientes/acceso", "/portal/signin"],
    },
    {
        "sector": "ecommerce_checkout",
        "orgs": [
            ("Bramble & Oak Home Goods", "brambleoak.com", "en"),
            ("Kuzey Kitabevi Magaza", "kuzeykitabevi.com.tr", "tr"),
            ("Schwarzwald Outdoor Shop", "schwarzwald-gear.de", "de"),
            ("Artesania Iberica Tienda", "artesaniaiberica.es", "es"),
            ("CopperKettle Coffee Roasters", "copperkettlecoffee.com", "en"),
        ],
        "paths": ["/checkout/login", "/sepet/odeme-giris", "/kasse/anmelden", "/pago/acceso", "/order/signin"],
        "credit_card": True,
    },
    {
        "sector": "government_civic",
        "orgs": [
            ("City of Riverton Utilities", "riverton-utilities.org", "en"),
            ("Cankaya Kutuphane Sistemi", "cankayakutuphane.org.tr", "tr"),
            ("Stadtwerke Neustadt Buerger", "stadtwerke-neustadt.de", "de"),
            ("Ayuntamiento Valle Verde", "valleverde-ciudad.es", "es"),
            ("County Parks Permit Office", "countyparks-permits.org", "en"),
        ],
        "paths": ["/citizen/login", "/vatandas/giris", "/buerger/anmelden", "/sede/acceso", "/permits/signin"],
    },
    {
        "sector": "sso_oauth_enterprise",
        "orgs": [
            ("Vanguardia Logistics Intranet", "vanguardia-logistics.com", "es"),
            ("Silverpine Architecture Hub", "silverpine-arch.com", "en"),
            ("Marmara Lojistik Portali", "marmaralojistik.com.tr", "tr"),
            ("Bavaria Maschinenbau Portal", "bavaria-maschinen.de", "de"),
            ("Redwood BioLabs Directory", "redwood-biolabs.org", "en"),
        ],
        "paths": ["/sso/login", "/kurumsal/sso-giris", "/sso/anmelden", "/acceso/sso", "/auth/federated"],
        "external_sso": True,
    },
    {
        "sector": "mfa_security_prompt",
        "orgs": [
            ("Stonebridge Payroll Portal", "stonebridge-payroll.com", "en"),
            ("Delta Muhasebe Bulut", "deltamuhasebe.com.tr", "tr"),
            ("Treuhand Nord Mandanten", "treuhand-nord.de", "de"),
            ("NominaFacil Empresas", "nominafacil.es", "es"),
            ("Granite HR Benefits", "granite-benefits.org", "en"),
        ],
        "paths": ["/auth/mfa-login", "/giris/iki-asamali", "/anmelden/2fa", "/acceso/verificacion", "/signin/mfa"],
    },
    {
        "sector": "password_reset",
        "orgs": [
            ("Bluebird Library Catalog", "bluebird-library.org", "en"),
            ("Sehir Tiyatrolari Uyelik", "sehirtiyatrolari-uye.org", "tr"),
            ("Buecherei Mitte Konto", "buecherei-mitte.de", "de"),
            ("Biblioteca Central Socios", "bibliocentral.es", "es"),
            ("Greenfield Sports Club", "greenfieldsports.org", "en"),
        ],
        "paths": ["/account/reset-password", "/hesap/sifre-yenile", "/konto/passwort-aendern", "/cuenta/cambiar-clave", "/user/password-reset"],
    },
    {
        "sector": "multistep_login",
        "orgs": [
            ("Maplewood School District", "maplewood-schools.org", "en"),
            ("Akademi Egitim Platformu", "akademiegitim.com.tr", "tr"),
            ("LernPortal Sachsen", "lernportal-sachsen.de", "de"),
            ("AulaVirtual Andalucia", "aulavirtual-sur.es", "es"),
            ("Horizon Freight Dispatch", "horizon-freight.com", "en"),
        ],
        "paths": ["/portal/step2-login", "/giris/adim2", "/anmelden/schritt2", "/acceso/paso2", "/signin/continue"],
    },
]

_LANG_COPY = {
    "en": {
        "signin": "Sign In",
        "email": "Email or Username",
        "password": "Password",
        "remember": "Keep me signed in on this device",
        "help": "Need help signing in? Contact your site administrator during business hours.",
        "sso_btn": "Continue with Enterprise SSO",
        "mfa": "Authenticator 6-Digit Code",
        "reset_new": "New Password",
        "card": "Payment Card Number (for order checkout)",
        "cvv": "Security Code",
        "footer": "Official member portal. All rights reserved.",
    },
    "tr": {
        "signin": "Oturum Ac",
        "email": "E-posta veya Kullanici Adi",
        "password": "Parola",
        "remember": "Bu cihazda oturumumu acik tut",
        "help": "Giris yaparken destek gerekirse mesai saatlerinde bilgi islem ile iletisime gecin.",
        "sso_btn": "Kurumsal Tek Oturum (SSO) ile Devam Et",
        "mfa": "Dogrulama Uygulamasi 6 Haneli Kod",
        "reset_new": "Yeni Parola",
        "card": "Siparis Odeme Kart Numarasi",
        "cvv": "Guvenlik Kodu",
        "footer": "Resmi uye portali. Tum haklari saklidir.",
    },
    "de": {
        "signin": "Anmelden",
        "email": "E-Mail oder Benutzername",
        "password": "Passwort",
        "remember": "Auf diesem Geraet angemeldet bleiben",
        "help": "Hilfe bei der Anmeldung erhalten Sie waehrend der Geschaeftszeiten beim Support.",
        "sso_btn": "Mit Unternehmens-SSO anmelden",
        "mfa": "6-stelliger Bestaetigungscode",
        "reset_new": "Neues Passwort",
        "card": "Kartennummer fuer die Bestellung",
        "cvv": "Pruefziffer",
        "footer": "Offizielles Mitgliederportal. Alle Rechte vorbehalten.",
    },
    "es": {
        "signin": "Iniciar Sesion",
        "email": "Correo electronico o usuario",
        "password": "Contrasena",
        "remember": "Mantener la sesion iniciada en este dispositivo",
        "help": "Si necesita ayuda para acceder, contacte con soporte en horario laboral.",
        "sso_btn": "Continuar con SSO Corporativo",
        "mfa": "Codigo de autenticacion de 6 digitos",
        "reset_new": "Nueva Contrasena",
        "card": "Numero de tarjeta para completar el pedido",
        "cvv": "Codigo de seguridad",
        "footer": "Portal oficial de usuarios. Todos los derechos reservados.",
    },
}

# 5 genuinely distinct HTML layout/CSS/markup templates (indexed 0..4 per sector -> 60 distinct families!)
_LAYOUT_VARIANTS = [
    ("centered_card", "background:#f6f8fa;font-family:system-ui,sans-serif;", "max-width:420px;margin:48px auto;padding:28px;background:#fff;border:1px solid #d0d7de;border-radius:8px;"),
    ("split_sidebar", "background:#eef2f7;font-family:Georgia,serif;", "display:flex;max-width:780px;margin:40px auto;background:#fff;box-shadow:0 4px 16px rgba(0,0,0,.08);"),
    ("minimal_topbar", "background:#ffffff;font-family:Helvetica,Arial,sans-serif;", "max-width:460px;margin:32px auto;padding:24px;border-top:4px solid #1d4ed8;"),
    ("dark_slate", "background:#111827;color:#f3f4f6;font-family:Inter,sans-serif;", "max-width:440px;margin:44px auto;padding:30px;background:#1f2937;border-radius:12px;"),
    ("classic_enterprise", "background:#f4f4f0;font-family:Verdana,sans-serif;", "max-width:520px;margin:36px auto;padding:24px;background:#fff;border:2px solid #cbd5e1;"),
]


def _render_family_html(
    org_name: str,
    domain: str,
    sector: str,
    lang: str,
    family_idx: int,
    variant_idx: int,
    external_sso: bool,
    credit_card: bool,
) -> str:
    copy = _LANG_COPY[lang]
    layout_name, body_css, card_css = _LAYOUT_VARIANTS[family_idx]

    if external_sso:
        action = f"https://idp-sso-gateway-{family_idx}.federated-auth.net/saml2/login"
    else:
        action = f"/auth/session-v{family_idx + 1}"

    extra_fields = ""
    if sector == "mfa_security_prompt":
        extra_fields += f'<label>{copy["mfa"]}<input type="text" name="totp_code" autocomplete="one-time-code" maxlength="6"></label>'
    elif sector == "password_reset":
        extra_fields += f'<label>{copy["reset_new"]}<input type="password" name="new_password" autocomplete="new-password"></label>'
    elif sector == "multistep_login":
        extra_fields += f'<div class="step-badge">Step 2 of 2 · Workspace #{variant_idx + 1} ({domain})</div>'

    if credit_card:
        extra_fields += (
            f'<fieldset><legend>{copy["card"]}</legend>'
            f'<input type="text" name="card_number" autocomplete="cc-number" placeholder="4000 0000 0000 0000">'
            f'<input type="text" name="cvv" autocomplete="cc-csc" placeholder="{copy["cvv"]}">'
            f'</fieldset>'
        )

    sso_section = ""
    if external_sso or family_idx in (2, 4):
        sso_section = f'<div class="sso-box"><button type="button">{copy["sso_btn"]}</button></div>'

    sidebar_html = (
        f'<aside style="width:240px;padding:24px;background:#1e3a5f;color:#fff;">'
        f'<h2>{org_name}</h2><p>{copy["help"]}</p></aside>'
        if layout_name == "split_sidebar"
        else ""
    )

    return (
        f'<!doctype html><html lang="{lang}"><head><meta charset="utf-8">'
        f'<title>{org_name} — {copy["signin"]}</title></head>'
        f'<body style="{body_css}">'
        f'<header style="padding:12px 24px;border-bottom:1px solid #e5e7eb;">'
        f'<strong>{org_name}</strong> · <span>{domain}</span></header>'
        f'<main style="{card_css}">{sidebar_html}'
        f'<section style="flex:1;padding:12px;">'
        f'<h1>{org_name} — {copy["signin"]}</h1>'
        f'<p>{copy["help"]}</p>'
        f'<form method="POST" action="{action}">'
        f'<label>{copy["email"]}<input type="email" name="username" autocomplete="username"></label><br>'
        f'<label>{copy["password"]}<input type="password" name="password" autocomplete="current-password"></label><br>'
        f'{extra_fields}'
        f'<label><input type="checkbox" name="remember"> {copy["remember"]}</label><br>'
        f'<button type="submit">{copy["signin"]}</button>'
        f'</form>{sso_section}'
        f'</section></main>'
        f'<footer style="text-align:center;font-size:12px;margin-top:24px;">{org_name} ({domain}) · {copy["footer"]}</footer>'
        f'</body></html>'
    )


def build_set_l_pages() -> List[SetLPage]:
    """
    Constructs 300 benign login pages across 60 distinct template families:
      - `template_dev`: 12 families x 5 pages = 60 pages (family_idx == 0)
      - `test`: 48 unseen families x 5 pages = 240 pages (family_idx in 1..4)
    """
    pages: List[SetLPage] = []
    for spec in _SECTOR_SPECS:
        sector = str(spec["sector"])
        orgs: List[Tuple[str, str, str]] = spec["orgs"]  # type: ignore[assignment]
        paths: List[str] = spec["paths"]  # type: ignore[assignment]
        base_ext_sso = bool(spec.get("external_sso", False))
        base_cc = bool(spec.get("credit_card", False))

        for family_idx in range(5):
            split = "template_dev" if family_idx == 0 else "test"
            layout_name = _LAYOUT_VARIANTS[family_idx][0]
            family_id = f"{sector}__fam{family_idx}_{layout_name}"

            for var_idx in range(5):
                org_name, base_domain, lang = orgs[(family_idx + var_idx) % len(orgs)]
                # Unique realistic subdomain/domain variant per family so no domain duplicates
                domain_parts = base_domain.split(".", 1)
                sim_domain = f"{domain_parts[0]}-f{family_idx}v{var_idx}.{domain_parts[1]}"
                url_path = paths[var_idx % len(paths)]
                sim_url = f"https://{sim_domain}{url_path}"

                # Include legitimate external SSO on sso_oauth_enterprise + select university/SaaS families
                ext_sso = base_ext_sso or (sector in ("university_portal", "saas_productivity") and family_idx in (2, 4))
                # Include credit card fields on ecommerce_checkout + select SaaS billing family
                cc_field = base_cc or (sector == "saas_productivity" and family_idx == 3 and var_idx in (0, 2))

                page_id = f"SETL-{split[:3].upper()}-{sector[:4].upper()}-F{family_idx}V{var_idx}"
                html = _render_family_html(
                    org_name=org_name,
                    domain=sim_domain,
                    sector=sector,
                    lang=lang,
                    family_idx=family_idx,
                    variant_idx=var_idx,
                    external_sso=ext_sso,
                    credit_card=cc_field,
                )
                pages.append(
                    SetLPage(
                        page_id=page_id,
                        split=split,
                        template_family=family_id,
                        sector=sector,
                        language=lang,
                        simulated_domain=sim_domain,
                        simulated_url=sim_url,
                        path=f"/setl/{page_id}",
                        has_external_form_action=ext_sso,
                        has_credit_card_field=cc_field,
                        has_password_field=True,
                        html=html,
                    )
                )
    return pages


class SetLLabServer:
    """Local 127.0.0.1 HTTP server serving all 300 Set L benign login pages to real Chrome."""

    def __init__(self, pages: Optional[List[SetLPage]] = None, host: str = "127.0.0.1", port: int = 0):
        self.pages = pages if pages is not None else build_set_l_pages()
        self.by_path: Dict[str, SetLPage] = {p.path: p for p in self.pages}
        self.host = host
        self.port = port
        self._httpd: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def start(self) -> str:
        srv = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):  # noqa: A002
                return

            def do_GET(self):
                clean_path = self.path.split("?", 1)[0]
                if clean_path == "/":
                    body = b"<html><head><title>Set L Benign Lab</title></head><body><h1>Ready</h1></body></html>"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                page = srv.by_path.get(clean_path)
                if not page:
                    self.send_response(404)
                    self.end_headers()
                    return
                body = page.html.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self._httpd = ThreadingHTTPServer((self.host, self.port), Handler)
        self.port = self._httpd.server_address[1]
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        return self.base_url

    def stop(self) -> None:
        if self._httpd:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None


if __name__ == "__main__":
    pages = build_set_l_pages()
    dev = [p for p in pages if p.split == "template_dev"]
    test = [p for p in pages if p.split == "test"]
    print(f"Set L generated: total={len(pages)} | template_dev={len(dev)} ({len({p.template_family for p in dev})} families) | test={len(test)} ({len({p.template_family for p in test})} families)")
    print(f"Test external SSO={sum(p.has_external_form_action for p in test)}, credit_card={sum(p.has_credit_card_field for p in test)}")

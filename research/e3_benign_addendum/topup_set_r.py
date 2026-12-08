#!/usr/bin/env python3
"""
E3 v3.3-benign — Set R Round 2 Top-Up (Extending Candidate Pool Within Pre-Registered 400-600 Range)
====================================================================================================
Preserves all 300 captured Set L pages and all 114 Round 1 Set R pages untouched,
screens ~130 additional unique public login domains (across en, tr, de, es, fr and
multiple sectors) with the exact same headed Chrome + MV3 extension pipeline,
stops at 160 valid Set R captures (>= 150 target), seals all persisted pages under
one unified ephemeral Ed25519 key (discarding private key; keeping only
pinned_collector_public.pem), and regenerates metrics.json & E3_BENIGN_ADDENDUM_REPORT.md.
"""

from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple

import requests

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
AI_ENGINE_DIR = ROOT_DIR / "ai_engine"
FORENSIC_GUARD_DIR = ROOT_DIR / "antigravity_forensic_guard"
CODE_DIR = ROOT_DIR / "research" / "e3_benign_addendum"
RESULTS_DIR = ROOT_DIR / "research" / "results" / "e3_benign_addendum"

for p in (str(ROOT_DIR), str(AI_ENGINE_DIR), str(FORENSIC_GUARD_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from domain_intel import extract_host, registrable_domain
from research.cloaking_lab import parse_dom_signals
from research.e3_benign_addendum.chrome_capture import (
    HeadedMV3CaptureSession,
    detect_bot_wall_or_captcha,
    plain_http_fetch,
)
from research.e3_benign_addendum.run_benign_addendum import (
    PREREG_REMOTE_BRANCH,
    PREREG_REMOTE_COMMIT,
    _MARKER_ATTR_RE,
    _interleave_candidates,
    _render_report,
    _seal_page_case,
    _summarize_set,
    diagnose_decision_triggers,
)
from research.e3_benign_addendum.set_r_catalog import (
    USER_AGENT,
    SetRCandidate,
    check_robots_allowed,
    load_phish_blocklists,
    load_tranco_ranks,
)
from research.run_experiments_e1_to_e5 import evaluate_page_decision, load_production_models
from src.forensics.evidence_locker import ForensicEvidenceLocker

UTC = timezone.utc
TARGET_TOTAL_SET_R = 155

# Round 2 candidate expansion (unique registrable domains across en, tr, de, es, fr and 8+ sectors)
ROUND2_SET_R_CANDIDATES: List[Tuple[str, str, str]] = [
    # --- Spanish universities, portals, forums, media, retail (es) ---
    ("https://moodle.upct.es/login/index.php", "education_univ", "es"),
    ("https://moodle.uclm.es/login/index.php", "education_univ", "es"),
    ("https://moodle.uco.es/m2526/login/index.php", "education_univ", "es"),
    ("https://cv.usc.gal/login/index.php", "education_univ", "es"),
    ("https://moodle.ubu.es/login/index.php", "education_univ", "es"),
    ("https://cv.ujaen.es/login/index.php", "education_univ", "es"),
    ("https://aulavirtual.usal.es/login/index.php", "education_univ", "es"),
    ("https://campusvirtual.unican.es/login/index.php", "education_univ", "es"),
    ("https://campusvirtual.unirioja.es/login/index.php", "education_univ", "es"),
    ("https://moodle.ual.es/login/index.php", "education_univ", "es"),
    ("https://moodle.uhu.es/login/index.php", "education_univ", "es"),
    ("https://moodle.uca.es/login/index.php", "education_univ", "es"),
    ("https://moodle.uib.es/login/index.php", "education_univ", "es"),
    ("https://cv.udl.cat/portal/login", "education_univ", "es"),
    ("https://moodle.unavarra.es/login/index.php", "education_univ", "es"),
    ("https://moodle.deusto.es/login/index.php", "education_univ", "es"),
    ("https://www.todostuslibros.com/login", "ecommerce_retail", "es"),
    ("https://www.agapea.com/clientes/login.php", "ecommerce_retail", "es"),
    ("https://www.iberlibro.com/servlet/SignOnPL", "ecommerce_retail", "es"),
    ("https://www.verkami.com/users/sign_in", "community_forum", "es"),
    ("https://www.domestika.org/es/auth/login", "tech_saas", "es"),
    ("https://www.filmaffinity.com/es/login.php", "community_forum", "es"),
    ("https://www.3djuegos.com/foros/index.php?zona=login", "community_forum", "es"),
    ("https://www.vandal.elespanol.com/foro/login", "news_media", "es"),
    ("https://es.wikibooks.org/w/index.php?title=Special:UserLogin", "education_univ", "es"),

    # --- Turkish universities, forums, retail, media, tech (tr) ---
    ("https://moodle.eskisehir.edu.tr/login/index.php", "education_univ", "tr"),
    ("https://uzem.cumhuriyet.edu.tr/login/index.php", "education_univ", "tr"),
    ("https://uzem.pau.edu.tr/login/index.php", "education_univ", "tr"),
    ("https://uzem.sdu.edu.tr/login/index.php", "education_univ", "tr"),
    ("https://uzem.cu.edu.tr/login/index.php", "education_univ", "tr"),
    ("https://uzem.firat.edu.tr/login/index.php", "education_univ", "tr"),
    ("https://uzem.inonu.edu.tr/login/index.php", "education_univ", "tr"),
    ("https://uzem.trakya.edu.tr/login/index.php", "education_univ", "tr"),
    ("https://uzem.comu.edu.tr/login/index.php", "education_univ", "tr"),
    ("https://uzem.balikesir.edu.tr/login/index.php", "education_univ", "tr"),
    ("https://uzem.dpu.edu.tr/login/index.php", "education_univ", "tr"),
    ("https://uzem.aku.edu.tr/login/index.php", "education_univ", "tr"),
    ("https://uzem.karabuk.edu.tr/login/index.php", "education_univ", "tr"),
    ("https://uzem.duzce.edu.tr/login/index.php", "education_univ", "tr"),
    ("https://uzem.beun.edu.tr/login/index.php", "education_univ", "tr"),
    ("https://uzem.gantep.edu.tr/login/index.php", "education_univ", "tr"),
    ("https://lms.tedu.edu.tr/login/index.php", "education_univ", "tr"),
    ("https://lms.bilgi.edu.tr/login/index.php", "education_univ", "tr"),
    ("https://lms.medipol.edu.tr/login/index.php", "education_univ", "tr"),
    ("https://www.iyzico.com/giris", "finance_banking", "tr"),
    ("https://www.biletinial.com/tr-tr/uye-girisi", "travel_hospitality", "tr"),
    ("https://www.turna.com/uyelik/giris", "travel_hospitality", "tr"),
    ("https://www.kidega.com/uye-girisi", "ecommerce_retail", "tr"),
    ("https://www.ucuzkitapal.com/uye-girisi", "ecommerce_retail", "tr"),
    ("https://www.teknobiyotik.com/customer/account/login/", "ecommerce_retail", "tr"),
    ("https://www.sinerji.gen.tr/uye-girisi", "ecommerce_retail", "tr"),
    ("https://www.itopya.com/giris-yap", "ecommerce_retail", "tr"),
    ("https://www.gaming.gen.tr/hesabim/", "ecommerce_retail", "tr"),
    ("https://www.wmaraci.com/login.php", "community_forum", "tr"),

    # --- German universities, forums, media, retail, tech (de) ---
    ("https://moodle.uni-hannover.de/login/index.php", "education_univ", "de"),
    ("https://moodle.uni-rostock.de/login/index.php", "education_univ", "de"),
    ("https://moodle.uni-greifswald.de/login/index.php", "education_univ", "de"),
    ("https://moodle.uni-halle.de/login/index.php", "education_univ", "de"),
    ("https://moodle.uni-kassel.de/login/index.php", "education_univ", "de"),
    ("https://moodle.uni-marburg.de/login/index.php", "education_univ", "de"),
    ("https://moodle.uni-giessen.de/login/index.php", "education_univ", "de"),
    ("https://moodle.uni-mainz.de/login/index.php", "education_univ", "de"),
    ("https://moodle.uni-trier.de/login/index.php", "education_univ", "de"),
    ("https://moodle.uni-saarland.de/login/index.php", "education_univ", "de"),
    ("https://moodle.uni-mannheim.de/login/index.php", "education_univ", "de"),
    ("https://moodle.uni-passau.de/login/index.php", "education_univ", "de"),
    ("https://moodle.uni-bayreuth.de/login/index.php", "education_univ", "de"),
    ("https://moodle.uni-bamberg.de/login/index.php", "education_univ", "de"),
    ("https://moodle.tu-braunschweig.de/login/index.php", "education_univ", "de"),
    ("https://moodle.tu-chemnitz.de/login/index.php", "education_univ", "de"),
    ("https://moodle.tu-ilmenau.de/login/index.php", "education_univ", "de"),
    ("https://moodle.tu-cottbus.de/login/index.php", "education_univ", "de"),
    ("https://moodle.ovgu.de/login/index.php", "education_univ", "de"),
    ("https://www.buch7.de/login", "ecommerce_retail", "de"),
    ("https://www.buecher.de/go/my_login/my_login/", "ecommerce_retail", "de"),
    ("https://www.jpc.de/jpcng/home/login", "ecommerce_retail", "de"),
    ("https://www.pollin.de/account/login", "ecommerce_retail", "de"),
    ("https://www.voelkner.de/login.html", "ecommerce_retail", "de"),
    ("https://www.heise.de/forum/login/", "news_media", "de"),
    ("https://www.pro-linux.de/login.html", "news_media", "de"),
    ("https://www.netzpolitik.org/wp-login.php", "news_media", "de"),
    ("https://forum.fhem.de/index.php?action=login", "community_forum", "de"),
    ("https://www.php.de/login", "developer_opensource", "de"),
    ("https://www.c-plusplus.net/forum/login", "developer_opensource", "de"),
    ("https://de.wikibooks.org/w/index.php?title=Special:UserLogin", "education_univ", "de"),

    # --- French portals (fr) ---
    ("https://moodle.sorbonne-universite.fr/login/index.php", "education_univ", "fr"),
    ("https://moodle.u-paris.fr/login/index.php", "education_univ", "fr"),
    ("https://moodle.univ-lyon1.fr/login/index.php", "education_univ", "fr"),
    ("https://moodle.univ-toulouse.fr/login/index.php", "education_univ", "fr"),
    ("https://moodle.univ-lille.fr/login/index.php", "education_univ", "fr"),
    ("https://linuxfr.org/compte/connexion", "news_media", "fr"),
    ("https://www.developpez.net/forums/login.php", "developer_opensource", "fr"),

    # --- English diverse sectors (tech_saas, news_media, finance, gov, retail, travel, telecom, dev) ---
    ("https://lwn.net/Login/", "news_media", "en"),
    ("https://www.theregister.com/Profile/login/", "news_media", "en"),
    ("https://www.phoronix.com/forums/login/", "news_media", "en"),
    ("https://www.tomshardware.com/forums/login/", "news_media", "en"),
    ("https://www.anandtech.com/Account/Login", "news_media", "en"),
    ("https://www.techpowerup.com/forums/login/", "news_media", "en"),
    ("https://www.neowin.net/forum/login/", "news_media", "en"),
    ("https://www.sparkfun.com/login", "ecommerce_retail", "en"),
    ("https://www.adafruit.com/login", "ecommerce_retail", "en"),
    ("https://www.mouser.com/MyMouser/Login", "ecommerce_retail", "en"),
    ("https://www.digikey.com/MyDigiKey/Login", "ecommerce_retail", "en"),
    ("https://www.sweetwater.com/store/account/login", "ecommerce_retail", "en"),
    ("https://www.alibris.com/account/login", "ecommerce_retail", "en"),
    ("https://www.thriftbooks.com/account/login/", "ecommerce_retail", "en"),
    ("https://www.betterworldbooks.com/account/login", "ecommerce_retail", "en"),
    ("https://www.gutenberg.org/ebooks/", "education_univ", "en"),
    ("https://moodle.bathspa.ac.uk/login/index.php", "education_univ", "en"),
    ("https://moodle.kent.ac.uk/2025/login/index.php", "education_univ", "en"),
    ("https://moodle.lancaster.ac.uk/login/index.php", "education_univ", "en"),
    ("https://moodle.essex.ac.uk/login/index.php", "education_univ", "en"),
    ("https://moodle.royalholloway.ac.uk/login/index.php", "education_univ", "en"),
    ("https://moodle.city.ac.uk/login/index.php", "education_univ", "en"),
    ("https://moodle.qmul.ac.uk/login/index.php", "education_univ", "en"),
    ("https://moodle.brookes.ac.uk/login/index.php", "education_univ", "en"),
    ("https://moodle.sussex.ac.uk/login/index.php", "education_univ", "en"),
    ("https://www.bitwarden.com/", "tech_saas", "en"),
    ("https://vault.bitwarden.com/#/login", "tech_saas", "en"),
    ("https://nextcloud.com/", "tech_saas", "en"),
    ("https://www.linphone.org/", "telecom_isp", "en"),
    ("https://www.voip.ms/m/login.php", "telecom_isp", "en"),
    ("https://www.sipgate.de/login", "telecom_isp", "de"),
    ("https://www.giffgaff.com/auth/login", "telecom_isp", "en"),
    ("https://www.ting.com/login", "telecom_isp", "en"),
    ("https://www.hostelworld.com/login", "travel_hospitality", "en"),
    ("https://www.rome2rio.com/login", "travel_hospitality", "en"),
    ("https://www.seat61.com/", "travel_hospitality", "en"),
    ("https://www.flightaware.com/account/login", "travel_hospitality", "en"),
    ("https://www.flightradar24.com/login", "travel_hospitality", "en"),
    ("https://www.tradingview.com/accounts/signin/", "finance_banking", "en"),
    ("https://www.investing.com/members-admin/login", "finance_banking", "en"),
    ("https://www.morningstar.com/login", "finance_banking", "en"),
    ("https://www.bogleheads.org/forum/ucp.php?mode=login", "finance_banking", "en"),
    ("https://www.federalregister.gov/my/sign_in", "government_public", "en"),
    ("https://www.regulations.gov/", "government_public", "en"),
    ("https://www.data.gov.uk/user/login", "government_public", "en"),
    ("https://www.parliament.uk/", "government_public", "en"),
    ("https://www.w3.org/users/myprofile/login", "developer_opensource", "en"),
    ("https://datatracker.ietf.org/accounts/login/", "developer_opensource", "en"),
    ("https://www.cpan.org/", "developer_opensource", "en"),
    ("https://pause.perl.org/pause/authenquery", "developer_opensource", "en"),
    ("https://hackage.haskell.org/users/register-request", "developer_opensource", "en"),
    ("https://hex.pm/login", "developer_opensource", "en"),
    ("https://aur.archlinux.org/login", "developer_opensource", "en"),
    ("https://bugs.winehq.org/index.cgi?GoAheadAndLogIn=1", "developer_opensource", "en"),
    ("https://bugs.webkit.org/index.cgi?GoAheadAndLogIn=1", "developer_opensource", "en"),
    ("https://bugs.llvm.org/", "developer_opensource", "en"),
    ("https://sourceforge.net/user/login", "developer_opensource", "en"),
    # Extra high-yield public wiki / university / forum / forge logins (en, de, es, tr, fr)
    ("https://en.wikibooks.org/w/index.php?title=Special:UserLogin", "education_univ", "en"),
    ("https://en.wikiquote.org/w/index.php?title=Special:UserLogin", "education_univ", "en"),
    ("https://en.wikisource.org/w/index.php?title=Special:UserLogin", "education_univ", "en"),
    ("https://en.wikiversity.org/w/index.php?title=Special:UserLogin", "education_univ", "en"),
    ("https://en.wikivoyage.org/w/index.php?title=Special:UserLogin", "travel_hospitality", "en"),
    ("https://de.wikivoyage.org/w/index.php?title=Special:UserLogin", "travel_hospitality", "de"),
    ("https://es.wikivoyage.org/w/index.php?title=Special:UserLogin", "travel_hospitality", "es"),
    ("https://fr.wikivoyage.org/w/index.php?title=Special:UserLogin", "travel_hospitality", "fr"),
    ("https://tr.wikiquote.org/w/index.php?title=Special:UserLogin", "education_univ", "tr"),
    ("https://tr.wikisource.org/w/index.php?title=Special:UserLogin", "education_univ", "tr"),
    ("https://tr.wiktionary.org/w/index.php?title=Special:UserLogin", "education_univ", "tr"),
    ("https://de.wiktionary.org/w/index.php?title=Special:UserLogin", "education_univ", "de"),
    ("https://es.wiktionary.org/w/index.php?title=Special:UserLogin", "education_univ", "es"),
    ("https://fr.wiktionary.org/w/index.php?title=Special:UserLogin", "education_univ", "fr"),
    ("https://moodle.univ-rennes.fr/login/index.php", "education_univ", "fr"),
    ("https://moodle.univ-nantes.fr/login/index.php", "education_univ", "fr"),
    ("https://moodle.unistra.fr/login/index.php", "education_univ", "fr"),
    ("https://moodle.uni-kl.de/login/index.php", "education_univ", "de"),
    ("https://moodle.uni-osnabrueck.de/login/index.php", "education_univ", "de"),
    ("https://moodle.uni-oldenburg.de/login/index.php", "education_univ", "de"),
    ("https://moodle.uni-paderborn.de/login/index.php", "education_univ", "de"),
    ("https://moodle.uni-siegen.de/login/index.php", "education_univ", "de"),
    ("https://moodle.uni-kassel.de/moodle/login/index.php", "education_univ", "de"),
    ("https://campusvirtual.unex.es/zonauex/avuex/login/index.php", "education_univ", "es"),
    ("https://moodle.upv.es/login/index.php", "education_univ", "es"),
    ("https://moodle.uji.es/login/index.php", "education_univ", "es"),
    ("https://campusvirtual.unio.es/login/index.php", "education_univ", "es"),
    ("https://uzem.nku.edu.tr/login/index.php", "education_univ", "tr"),
    ("https://uzem.bozok.edu.tr/login/index.php", "education_univ", "tr"),
    ("https://uzem.ksu.edu.tr/login/index.php", "education_univ", "tr"),
    ("https://uzem.mku.edu.tr/login/index.php", "education_univ", "tr"),
    ("https://uzem.hitit.edu.tr/login/index.php", "education_univ", "tr"),
    ("https://uzem.bartin.edu.tr/login/index.php", "education_univ", "tr"),
    ("https://uzem.kku.edu.tr/login/index.php", "education_univ", "tr"),
    ("https://uzem.ohu.edu.tr/login/index.php", "education_univ", "tr"),
    # Round 3 ultra-reliable public login endpoints (en, tr, de, es, fr; unique registrable domains)
    ("https://meta.wikimedia.org/w/index.php?title=Special:UserLogin", "education_univ", "en"),
    ("https://www.mediawiki.org/w/index.php?title=Special:UserLogin", "developer_opensource", "en"),
    ("https://species.wikimedia.org/w/index.php?title=Special:UserLogin", "education_univ", "en"),
    ("https://en.wikinews.org/w/index.php?title=Special:UserLogin", "news_media", "en"),
    ("https://de.wikinews.org/w/index.php?title=Special:UserLogin", "news_media", "de"),
    ("https://es.wikinews.org/w/index.php?title=Special:UserLogin", "news_media", "es"),
    ("https://fr.wikinews.org/w/index.php?title=Special:UserLogin", "news_media", "fr"),
    ("https://tr.wikibooks.org/w/index.php?title=Special:UserLogin", "education_univ", "tr"),
    ("https://www.wikihow.com/index.php?title=Special:UserLogin", "community_forum", "en"),
    ("https://wiki.php.net/start?do=login", "developer_opensource", "en"),
    ("https://wiki.freebsd.org/FrontPage?action=login", "developer_opensource", "en"),
    ("https://wiki.openssl.org/index.php?title=Special:UserLogin", "developer_opensource", "en"),
    ("https://wiki.wireshark.org/FrontPage?action=login", "developer_opensource", "en"),
    ("https://wiki.osdev.org/index.php?title=Special:UserLogin", "developer_opensource", "en"),
    ("https://wiki.c2.com/", "developer_opensource", "en"),
    ("https://www.phpbb.com/community/ucp.php?mode=login", "community_forum", "en"),
    ("https://forum.xfce.org/login.php", "community_forum", "en"),
    ("https://forums.linuxmint.com/ucp.php?mode=login", "community_forum", "en"),
    ("https://forum.manjaro.org/login", "community_forum", "en"),
    ("https://forums.opensuse.org/login", "community_forum", "en"),
    ("https://forum.proxmox.com/login/", "developer_opensource", "de"),
    ("https://forum.mikrotik.com/ucp.php?mode=login", "telecom_isp", "en"),
    ("https://forum.openwrt.org/login", "telecom_isp", "en"),
    ("https://forum.netgate.com/login", "telecom_isp", "en"),
    ("https://forum.opnsense.org/index.php?action=login", "telecom_isp", "de"),
    ("https://forums.ankiweb.net/login", "education_univ", "en"),
    ("https://forum.obsidian.md/login", "tech_saas", "en"),
    ("https://community.grafana.com/login", "tech_saas", "en"),
    ("https://discuss.elastic.co/login", "tech_saas", "en"),
    ("https://discuss.hashicorp.com/login", "tech_saas", "en"),
    ("https://community.cloudflare.com/login", "tech_saas", "en"),
    ("https://discuss.kubernetes.io/login", "developer_opensource", "en"),
    ("https://forum.djangoproject.com/login", "developer_opensource", "en"),
    ("https://discuss.ocaml.org/login", "developer_opensource", "en"),
    ("https://elixirforum.com/login", "developer_opensource", "en"),
    ("https://discourse.haskell.org/login", "developer_opensource", "en"),
    ("https://forum.nim-lang.org/login", "developer_opensource", "en"),
    ("https://forums.swift.org/login", "developer_opensource", "en"),
    ("https://discourse.cmake.org/login", "developer_opensource", "en"),
    ("https://discourse.llvm.org/login", "developer_opensource", "en"),
    ("https://discuss.kde.org/login", "developer_opensource", "de"),
    ("https://forums.zotero.org/entry/signin", "education_univ", "en"),
    ("https://moodle.unibas.ch/login/index.php", "education_univ", "de"),
    ("https://moodle.uzh.ch/login/index.php", "education_univ", "de"),
    ("https://moodle.univie.ac.at/login/index.php", "education_univ", "de"),
    ("https://tuwel.tuwien.ac.at/login/index.php", "education_univ", "de"),
    ("https://moodle.uni-graz.at/login/index.php", "education_univ", "de"),
    ("https://lms.uibk.ac.at/", "education_univ", "de"),
    ("https://moodle.upv.es/login/index.php", "education_univ", "es"),
    ("https://aulavirtual.uc3m.es/login/index.php", "education_univ", "es"),
    ("https://campusvirtual.unavarra.es/portal/login", "education_univ", "es"),
    ("https://uzem.akdeniz.edu.tr/login/index.php", "education_univ", "tr"),
    ("https://uzem.atauni.edu.tr/login/index.php", "education_univ", "tr"),
    ("https://uzem.uludag.edu.tr/login/index.php", "education_univ", "tr"),
    ("https://uzem.ege.edu.tr/login/index.php", "education_univ", "tr"),
    ("https://uzem.deu.edu.tr/login/index.php", "education_univ", "tr"),
]


def run_topup() -> Dict[str, Any]:
    prereg_path = CODE_DIR / "PREREGISTRATION.md"
    prereg_sha_path = CODE_DIR / "PREREGISTRATION.sha256"
    actual_sha = hashlib.sha256(prereg_path.read_bytes()).hexdigest()
    recorded_sha = prereg_sha_path.read_text(encoding="utf-8").splitlines()[0].split()[0]
    assert actual_sha == recorded_sha, "PREREGISTRATION.md hash mismatch!"

    set_l_records: List[Dict[str, Any]] = json.loads((RESULTS_DIR / "set_l_results.json").read_text(encoding="utf-8"))
    set_r_records: List[Dict[str, Any]] = json.loads((RESULTS_DIR / "set_r_results.json").read_text(encoding="utf-8"))
    set_r_exclusions: List[Dict[str, Any]] = json.loads((RESULTS_DIR / "set_r_exclusions.json").read_text(encoding="utf-8"))
    old_metrics = json.loads((RESULTS_DIR / "metrics.json").read_text(encoding="utf-8"))

    seen_regs: Set[str] = {r["registrable_domain"] for r in set_r_records} | {e["registrable_domain"] for e in set_r_exclusions}
    print(f"[Top-Up] Loaded Set L={len(set_l_records)}, Set R={len(set_r_records)}, prior exclusions={len(set_r_exclusions)}")

    url_model, text_model = load_production_models()
    http_sess = requests.Session()
    http_sess.headers.update({"User-Agent": USER_AGENT})
    tranco_id, tranco_ranks = load_tranco_ranks(http_sess)
    phish_blocklist = load_phish_blocklists(http_sess)

    # Deduplicate Round 2 candidates against already-seen domains
    r2_cands: List[SetRCandidate] = []
    local_seen: Set[str] = set()
    for idx, (url, sector, lang) in enumerate(ROUND2_SET_R_CANDIDATES, 1):
        try:
            host = extract_host(url)
            reg = registrable_domain(host)
        except Exception:
            continue
        if reg in seen_regs or reg in local_seen:
            continue
        local_seen.add(reg)
        r2_cands.append(
            SetRCandidate(
                candidate_id=f"SETR-R2-{idx:03d}",
                domain=host,
                registrable_domain=reg,
                login_url=url,
                sector=sector,
                language=lang,
                tranco_rank=tranco_ranks.get(reg) or tranco_ranks.get(host),
            )
        )
    r2_cands = _interleave_candidates(r2_cands)
    print(f"[Top-Up] New unique Round 2 candidates: {len(r2_cands)} | target total Set R={TARGET_TOTAL_SET_R}")

    robots_cache: Dict[str, Any] = {}
    r2_screened = 0

    with HeadedMV3CaptureSession(initial_url="about:blank", headless=False) as chrome:
        browser_version = chrome.browser_version
        extension_id = chrome.extension_id
        print(f"         Chrome started: {browser_version} | MV3 ext={extension_id}")

        for cand in r2_cands:
            if len(set_r_records) >= TARGET_TOTAL_SET_R:
                break
            r2_screened += 1

            if cand.registrable_domain in phish_blocklist:
                set_r_exclusions.append({**cand.to_dict(), "reason": "phishing_feed_hit", "detail": "Domain present in PhishTank/OpenPhish at capture time"})
                continue

            if not check_robots_allowed(cand.login_url, http_sess, robots_cache):
                set_r_exclusions.append({**cand.to_dict(), "reason": "robots_txt_disallowed", "detail": "Disallowed by site robots.txt"})
                continue

            time.sleep(0.8)

            cap = chrome.capture_url(
                cand.login_url,
                expected_substr=cand.registrable_domain,
                nav_timeout=9.0,
                ext_wait=2.0,
                settle_sec=0.6,
                compress_png_width=800,
            )
            html = cap["html_source"] or ""
            final_url = cap["final_url"] or cand.login_url
            try:
                final_host = extract_host(final_url)
                final_reg = registrable_domain(final_host)
            except Exception:
                final_host = cand.domain
                final_reg = cand.registrable_domain

            if cap["nav_error"] or not html.strip():
                set_r_exclusions.append({
                    **cand.to_dict(),
                    "reason": "http_or_navigation_error",
                    "http_status": cap["http_status"],
                    "detail": cap["nav_error"] or "Empty HTML body",
                })
                continue

            dom = parse_dom_signals(html, page_domain=final_host)
            wall_reason = detect_bot_wall_or_captcha(
                cap["http_status"], str(dom.get("page_title") or ""), html, bool(dom.get("has_password_field"))
            )
            if wall_reason:
                set_r_exclusions.append({
                    **cand.to_dict(),
                    "reason": "bot_wall_or_captcha",
                    "http_status": cap["http_status"],
                    "detail": wall_reason,
                })
                continue

            if cap["http_status"] is not None and cap["http_status"] >= 400:
                set_r_exclusions.append({
                    **cand.to_dict(),
                    "reason": "http_or_navigation_error",
                    "http_status": cap["http_status"],
                    "detail": f"HTTP {cap['http_status']}",
                })
                continue

            if not dom.get("has_password_field"):
                set_r_exclusions.append({
                    **cand.to_dict(),
                    "reason": "no_password_input_rendered",
                    "http_status": cap["http_status"],
                    "final_url": final_url,
                    "detail": "Page loaded cleanly without <input type='password'> on initial passive load",
                })
                continue

            page_id = f"SETR-{len(set_r_records) + 1:03d}-{cand.sector[:4].upper()}-{cand.language.upper()}"
            ch_dec = evaluate_page_decision(
                final_url, final_host, dom, url_model, text_model, use_dom_nlp=True, use_forensics=True
            )
            diag = diagnose_decision_triggers(
                final_url, final_host, dom, url_model, text_model, ch_dec
            )

            cr_cap = plain_http_fetch(cand.login_url, timeout=8.0)
            cr_final_url = cr_cap["final_url"] or cand.login_url
            try:
                cr_host = extract_host(cr_final_url)
            except Exception:
                cr_host = cand.domain
            cr_dom = parse_dom_signals(cr_cap["html_source"], page_domain=cr_host)
            cr_dec = evaluate_page_decision(
                cr_final_url, cr_host, cr_dom, url_model, text_model, use_dom_nlp=True, use_forensics=True
            )

            html_rel = f"research/results/e3_benign_addendum/html/set_r/{page_id}.html"
            dom_rel = f"research/results/e3_benign_addendum/dom/set_r/{page_id}.json"
            png_rel = f"research/results/e3_benign_addendum/screenshots/set_r/{page_id}.png"
            (ROOT_DIR / html_rel).write_text(html, encoding="utf-8")
            (ROOT_DIR / dom_rel).write_text(json.dumps(dom, indent=2, ensure_ascii=False), encoding="utf-8")
            (ROOT_DIR / png_rel).write_bytes(cap["screenshot_bytes"])

            set_r_records.append(
                {
                    "page_id": page_id,
                    "candidate_id": cand.candidate_id,
                    "sector": cand.sector,
                    "language": cand.language,
                    "requested_url": cand.login_url,
                    "url": final_url,
                    "domain": final_host,
                    "registrable_domain": final_reg,
                    "tranco_rank": cand.tranco_rank,
                    "tranco_list_id": tranco_id,
                    "capture_utc": cap["capture_utc"],
                    "http_status": cap["http_status"] or 200,
                    "capture_meta": {
                        "extension_captured": cap["extension_captured"],
                        "dom_source": cap["dom_source"],
                        "screenshot_source": cap["screenshot_source"],
                        "elapsed_ms": cap["elapsed_ms"],
                    },
                    "persisted_files": {"html": html_rel, "dom": dom_rel, "screenshot": png_rel},
                    "chrome_dom": dom,
                    "chrome_decision": ch_dec,
                    "diagnostic": diag,
                    "crawler_http_status": cr_cap["http_status"],
                    "crawler_error": cr_cap["error"],
                    "crawler_dom": cr_dom,
                    "crawler_decision": cr_dec,
                    "evidence": {},
                }
            )
            if len(set_r_records) % 10 == 0 or len(set_r_records) == TARGET_TOTAL_SET_R:
                fps_r = sum(1 for r in set_r_records if r["chrome_decision"]["pred"] == 1)
                print(f"         Set R total: {len(set_r_records)}/{TARGET_TOTAL_SET_R} (R2 screened={r2_screened}/{len(r2_cands)}, FPs={fps_r})")

    # Seal ALL persisted Set L + Set R pages under ONE unified ephemeral Ed25519 key
    # (private key exists only inside TemporaryDirectory and is destroyed on exit!)
    print(f"[Top-Up] Sealing all {len(set_l_records) + len(set_r_records)} persisted pages under unified Ed25519 key...")
    with tempfile.TemporaryDirectory(prefix="cloaktrace_e3benign_unified_") as sign_tmp:
        locker = ForensicEvidenceLocker(
            base_cases_dir=sign_tmp,
            collector_id="CloakTrace-AI/E3-v3.3-benign-Collector",
        )
        pinned_pub_pem = locker.public_key_pem
        (RESULTS_DIR / "pinned_collector_public.pem").write_text(pinned_pub_pem, encoding="utf-8")

        for set_tag, recs in (("set_l", set_l_records), ("set_r", set_r_records)):
            for r in recs:
                html_text = (ROOT_DIR / r["persisted_files"]["html"]).read_text(encoding="utf-8", errors="replace")
                png_bytes = (ROOT_DIR / r["persisted_files"]["screenshot"]).read_bytes()
                r["evidence"] = _seal_page_case(
                    locker=locker,
                    trusted_pub_pem=pinned_pub_pem,
                    dest_case_dir=RESULTS_DIR / "evidence_cases" / set_tag / r["page_id"],
                    url=r["url"],
                    domain=r.get("registrable_domain") or r["domain"],
                    html=html_text,
                    screenshot_bytes=png_bytes,
                    decision=r["chrome_decision"],
                    http_status=r.get("http_status") or 200,
                    meta={
                        "benchmark_set": set_tag,
                        "page_id": r["page_id"],
                        "sector": r["sector"],
                        "language": r["language"],
                        "triggers": r["diagnostic"].get("triggers", []),
                    },
                )

    # Re-run marker checks across ALL persisted HTML files
    set_r_marker_hits = 0
    for r in set_r_records:
        raw_html = (ROOT_DIR / r["persisted_files"]["html"]).read_text(encoding="utf-8", errors="replace")
        if "data-lab-artifact" in raw_html or "served_phish_payload" in raw_html:
            set_r_marker_hits += 1

    set_l_changed_on_strip = 0
    for r in set_l_records:
        raw_html = (ROOT_DIR / r["persisted_files"]["html"]).read_text(encoding="utf-8", errors="replace")
        stripped = _MARKER_ATTR_RE.sub("", raw_html)
        dom_s = parse_dom_signals(stripped, page_domain=r["domain"])
        dom_s.pop("served_phish_payload", None)
        dec_s = evaluate_page_decision(
            r["url"], r["domain"], dom_s, url_model, text_model, use_dom_nlp=True, use_forensics=True
        )
        if dec_s != r["chrome_decision"]:
            set_l_changed_on_strip += 1

    (RESULTS_DIR / "set_l_results.json").write_text(json.dumps(set_l_records, indent=2, ensure_ascii=False), encoding="utf-8")
    (RESULTS_DIR / "set_r_results.json").write_text(json.dumps(set_r_records, indent=2, ensure_ascii=False), encoding="utf-8")
    (RESULTS_DIR / "set_r_exclusions.json").write_text(json.dumps(set_r_exclusions, indent=2, ensure_ascii=False), encoding="utf-8")

    set_l_test_recs = [r for r in set_l_records if r["split"] == "test"]
    set_l_dev_recs = [r for r in set_l_records if r["split"] == "template_dev"]
    total_screened = old_metrics["set_r_exclusions_summary"]["total_candidates_screened"] + r2_screened

    metrics: Dict[str, Any] = {
        "generated_utc": datetime.now(UTC).isoformat(),
        "experiment": "E3_v3_3_benign_login_addendum",
        "preregistration_sha256": actual_sha,
        "preregistration_remote_git_commit": PREREG_REMOTE_COMMIT,
        "preregistration_remote_git_branch": PREREG_REMOTE_BRANCH,
        "browser": {"version": browser_version, "extension_id": extension_id},
        "pinned_public_key_file": "research/results/e3_benign_addendum/pinned_collector_public.pem",
        "set_l_template_families": old_metrics["set_l_template_families"],
        "set_l_test": _summarize_set(set_l_test_recs),
        "set_l_template_dev": _summarize_set(set_l_dev_recs),
        "set_r_real_world": _summarize_set(set_r_records),
        "set_r_exclusions_summary": {
            "total_candidates_screened": total_screened,
            "total_excluded": len(set_r_exclusions),
            "counts_by_reason": dict(Counter(e["reason"] for e in set_r_exclusions)),
        },
        "marker_checks": {
            "set_r_marker_hits": set_r_marker_hits,
            "set_l_changed_on_strip": set_l_changed_on_strip,
        },
    }

    (RESULTS_DIR / "metrics.json").write_text(json.dumps(metrics, indent=2, ensure_ascii=False), encoding="utf-8")
    (RESULTS_DIR / "E3_BENIGN_ADDENDUM_REPORT.md").write_text(_render_report(metrics), encoding="utf-8")
    print(f"[✓] Top-Up Complete! Set L Test n={metrics['set_l_test']['n']} (FP={metrics['set_l_test']['chrome_fp']}) | Set R Real n={metrics['set_r_real_world']['n']} (FP={metrics['set_r_real_world']['chrome_fp']})")
    return metrics


if __name__ == "__main__":
    run_topup()

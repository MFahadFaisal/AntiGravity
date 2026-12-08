#!/usr/bin/env python3
"""
E3 v3.3-benign — Set R (Real-World Public Login) Candidate Catalog & Polite Pre-Filter
======================================================================================
Builds a deterministic, documented catalog of real-world public login URLs spanning
10 sectors and >= 4 languages (en, tr, de, es, plus fr), annotated with Tranco Top-100k
ranks and screened strictly BEFORE classifier evaluation for:
  1. Absence from live PhishTank & OpenPhish active phishing feeds
  2. Permission via each domain's robots.txt (urllib.robotparser)
  3. Polite rate-limited URL discovery (no credential submission, no form interaction)
"""

from __future__ import annotations

import csv
import gzip
import io
import sys
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse
from urllib.robotparser import RobotFileParser

import certifi
import requests

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
AI_ENGINE_DIR = ROOT_DIR / "ai_engine"
for p in (str(ROOT_DIR), str(AI_ENGINE_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from domain_intel import extract_host, registrable_domain

USER_AGENT = "CloakTrace-AI-AcademicResearch/3.3 (passive public login benchmark; respects robots.txt)"


@dataclass
class SetRCandidate:
    candidate_id: str
    domain: str
    registrable_domain: str
    login_url: str
    sector: str
    language: str
    tranco_rank: Optional[int] = None

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


# Curated, deterministic catalog of real-world public login pages across 10 sectors and 5 languages.
# Format: (login_url, sector, language)
# Strictly public passive login URLs; ZERO credential submission or interaction ever occurs.
RAW_SET_R_CANDIDATES: List[Tuple[str, str, str]] = [
    # --- 1. DEVELOPER & OPEN-SOURCE (en) ---
    ("https://github.com/login", "developer_opensource", "en"),
    ("https://gitlab.com/users/sign_in", "developer_opensource", "en"),
    ("https://codeberg.org/user/login", "developer_opensource", "en"),
    ("https://pypi.org/account/login/", "developer_opensource", "en"),
    ("https://rubygems.org/sign_in", "developer_opensource", "en"),
    ("https://packagist.org/login", "developer_opensource", "en"),
    ("https://sourceforge.net/auth/", "developer_opensource", "en"),
    ("https://www.npmjs.com/login", "developer_opensource", "en"),
    ("https://bugzilla.mozilla.org/index.cgi?GoAheadAndLogIn=1", "developer_opensource", "en"),
    ("https://bugzilla.kernel.org/index.cgi?GoAheadAndLogIn=1", "developer_opensource", "en"),
    ("https://bugs.gentoo.org/index.cgi?GoAheadAndLogIn=1", "developer_opensource", "en"),
    ("https://bugs.kde.org/index.cgi?GoAheadAndLogIn=1", "developer_opensource", "en"),
    ("https://bugs.freebsd.org/bugzilla/index.cgi?GoAheadAndLogIn=1", "developer_opensource", "en"),
    ("https://bz.apache.org/bugzilla/index.cgi?GoAheadAndLogIn=1", "developer_opensource", "en"),
    ("https://sourceware.org/bugzilla/index.cgi?GoAheadAndLogIn=1", "developer_opensource", "en"),
    ("https://gcc.gnu.org/bugzilla/index.cgi?GoAheadAndLogIn=1", "developer_opensource", "en"),
    ("https://bugs.documentfoundation.org/index.cgi?GoAheadAndLogIn=1", "developer_opensource", "en"),
    ("https://bugs.launchpad.net/+login", "developer_opensource", "en"),
    ("https://wiki.archlinux.org/index.php?title=Special:UserLogin", "developer_opensource", "en"),
    ("https://wiki.gentoo.org/index.php?title=Special:UserLogin", "developer_opensource", "en"),
    ("https://wiki.debian.org/FrontPage?action=login", "developer_opensource", "en"),
    ("https://wiki.nixos.org/index.php?title=Special:UserLogin", "developer_opensource", "en"),
    ("https://login.wordpress.org/", "developer_opensource", "en"),
    ("https://www.drupal.org/user/login", "developer_opensource", "en"),
    ("https://stackoverflow.com/users/login", "developer_opensource", "en"),
    ("https://superuser.com/users/login", "developer_opensource", "en"),
    ("https://serverfault.com/users/login", "developer_opensource", "en"),
    ("https://askubuntu.com/users/login", "developer_opensource", "en"),
    ("https://math.stackexchange.com/users/login", "developer_opensource", "en"),
    ("https://security.stackexchange.com/users/login", "developer_opensource", "en"),
    ("https://huggingface.co/login", "developer_opensource", "en"),
    ("https://replit.com/login", "developer_opensource", "en"),
    ("https://www.kaggle.com/account/login?phase=emailSignIn", "developer_opensource", "en"),
    ("https://www.overleaf.com/login", "developer_opensource", "en"),
    ("https://cloud.digitalocean.com/login", "developer_opensource", "en"),
    ("https://login.linode.com/login", "developer_opensource", "en"),
    ("https://my.vultr.com/", "developer_opensource", "en"),
    ("https://accounts.hetzner.com/login", "developer_opensource", "en"),
    ("https://porkbun.com/account/login", "developer_opensource", "en"),
    ("https://www.namecheap.com/myaccount/login/", "developer_opensource", "en"),
    ("https://www.hover.com/signin", "developer_opensource", "en"),
    ("https://dashboard.render.com/login", "developer_opensource", "en"),
    ("https://id.heroku.com/login", "developer_opensource", "en"),
    ("https://auth.docker.com/u/login", "developer_opensource", "en"),
    ("https://sentry.io/auth/login/", "developer_opensource", "en"),
    ("https://www.hackerrank.com/auth/login", "developer_opensource", "en"),
    ("https://leetcode.com/accounts/login/", "developer_opensource", "en"),
    ("https://codeforces.com/enter", "developer_opensource", "en"),
    ("https://atcoder.jp/login", "developer_opensource", "en"),
    ("https://www.codewars.com/users/sign_in", "developer_opensource", "en"),
    ("https://exercism.org/users/sign_in", "developer_opensource", "en"),
    ("https://git.sr.ht/login", "developer_opensource", "en"),
    ("https://savannah.gnu.org/account/login.php", "developer_opensource", "en"),
    ("https://salsa.debian.org/users/sign_in", "developer_opensource", "en"),
    ("https://gitlab.gnome.org/users/sign_in", "developer_opensource", "en"),
    ("https://invent.kde.org/users/sign_in", "developer_opensource", "en"),
    ("https://gitlab.freedesktop.org/users/sign_in", "developer_opensource", "en"),
    ("https://git.alpinelinux.org/user/login", "developer_opensource", "en"),
    ("https://gitlab.archlinux.org/users/sign_in", "developer_opensource", "en"),
    ("https://framagit.org/users/sign_in", "developer_opensource", "fr"),

    # --- 2. COMMUNITY & FORUMS (en, tr, de, es) ---
    ("https://news.ycombinator.com/login", "community_forum", "en"),
    ("https://lobste.rs/login", "community_forum", "en"),
    ("https://www.reddit.com/login/", "community_forum", "en"),
    ("https://www.openstreetmap.org/login", "community_forum", "en"),
    ("https://lichess.org/login", "community_forum", "en"),
    ("https://www.chess.com/login", "community_forum", "en"),
    ("https://itch.io/login", "community_forum", "en"),
    ("https://archiveofourown.org/users/login", "community_forum", "en"),
    ("https://www.goodreads.com/user/sign_in", "community_forum", "en"),
    ("https://letterboxd.com/sign-in/", "community_forum", "en"),
    ("https://myanimelist.net/login.php", "community_forum", "en"),
    ("https://anilist.co/login", "community_forum", "en"),
    ("https://boardgamegeek.com/login", "community_forum", "en"),
    ("https://www.ravelry.com/account/login", "community_forum", "en"),
    ("https://www.instructables.com/account/login/", "community_forum", "en"),
    ("https://hackaday.io/signin", "community_forum", "en"),
    ("https://www.printables.com/login", "community_forum", "en"),
    ("https://mastodon.social/auth/sign_in", "community_forum", "en"),
    ("https://fosstodon.org/auth/sign_in", "community_forum", "en"),
    ("https://infosec.exchange/auth/sign_in", "community_forum", "en"),
    ("https://hachyderm.io/auth/sign_in", "community_forum", "en"),
    ("https://lemmy.world/login", "community_forum", "en"),
    ("https://slashdot.org/my/login", "community_forum", "en"),
    ("https://www.metafilter.com/login", "community_forum", "en"),
    ("https://dev.to/enter", "community_forum", "en"),
    ("https://www.discogs.com/login", "community_forum", "en"),
    ("https://www.last.fm/login", "community_forum", "en"),
    ("https://www.strava.com/login", "community_forum", "en"),
    ("https://www.duolingo.com/?isLoggingIn=true", "community_forum", "en"),
    ("https://www.deviantart.com/users/login", "community_forum", "en"),
    ("https://www.technopat.net/sosyal/login/", "community_forum", "tr"),
    ("https://forum.donanimhaber.com/giris", "community_forum", "tr"),
    ("https://eksisozluk.com/giris", "community_forum", "tr"),
    ("https://www.r10.net/login.php", "community_forum", "tr"),
    ("https://forum.shiftdelete.net/login/", "community_forum", "tr"),
    ("https://www.chip.com.tr/forum/giris", "community_forum", "tr"),
    ("https://www.computerbase.de/forum/login/", "community_forum", "de"),
    ("https://www.hardwareluxx.de/community/login/", "community_forum", "de"),
    ("https://forum.ubuntuusers.de/login/", "community_forum", "de"),
    ("https://www.mikrocontroller.net/login", "community_forum", "de"),
    ("https://www.gutefrage.net/login", "community_forum", "de"),
    ("https://www.chefkoch.de/benutzer/anmelden", "community_forum", "de"),
    ("https://www.meneame.net/login", "community_forum", "es"),
    ("https://www.elotrolado.net/ucp.php?mode=login", "community_forum", "es"),
    ("https://www.mediavida.com/login", "community_forum", "es"),
    ("https://www.burbuja.info/inmobiliaria/login/", "community_forum", "es"),
    ("https://www.htcmania.com/login.php", "community_forum", "es"),

    # --- 3. EDUCATION & UNIVERSITIES (en, tr, de, es, fr) ---
    ("https://en.wikipedia.org/w/index.php?title=Special:UserLogin", "education_univ", "en"),
    ("https://tr.wikipedia.org/w/index.php?title=Special:UserLogin", "education_univ", "tr"),
    ("https://de.wikipedia.org/w/index.php?title=Special:UserLogin", "education_univ", "de"),
    ("https://es.wikipedia.org/w/index.php?title=Special:UserLogin", "education_univ", "es"),
    ("https://fr.wikipedia.org/w/index.php?title=Special:UserLogin", "education_univ", "fr"),
    ("https://en.wiktionary.org/w/index.php?title=Special:UserLogin", "education_univ", "en"),
    ("https://commons.wikimedia.org/w/index.php?title=Special:UserLogin", "education_univ", "en"),
    ("https://www.wikidata.org/w/index.php?title=Special:UserLogin", "education_univ", "en"),
    ("https://www.coursera.org/?authMode=login", "education_univ", "en"),
    ("https://authn.edx.org/login", "education_univ", "en"),
    ("https://www.khanacademy.org/login", "education_univ", "en"),
    ("https://orcid.org/signin", "education_univ", "en"),
    ("https://zenodo.org/login/", "education_univ", "en"),
    ("https://accounts.osf.io/login", "education_univ", "en"),
    ("https://arxiv.org/login", "education_univ", "en"),
    ("https://archive.org/account/login", "education_univ", "en"),
    ("https://openlibrary.org/account/login", "education_univ", "en"),
    ("https://login.itu.edu.tr/Login.aspx", "education_univ", "tr"),
    ("https://odtuclass2026f.metu.edu.tr/login/index.php", "education_univ", "tr"),
    ("https://idp.metu.edu.tr/idp/Authn/UserPassword", "education_univ", "tr"),
    ("https://stars.bilkent.edu.tr/srs/", "education_univ", "tr"),
    ("https://bilsis.hacettepe.edu.tr/", "education_univ", "tr"),
    ("https://obs.ankara.edu.tr/", "education_univ", "tr"),
    ("https://aksis.istanbul.edu.tr/", "education_univ", "tr"),
    ("https://kimlik.ege.edu.tr/", "education_univ", "tr"),
    ("https://obs.yildiz.edu.tr/", "education_univ", "tr"),
    ("https://obs.gazi.edu.tr/", "education_univ", "tr"),
    ("https://bys.marmara.edu.tr/", "education_univ", "tr"),
    ("https://obs.deu.edu.tr/", "education_univ", "tr"),
    ("https://obs.uludag.edu.tr/", "education_univ", "tr"),
    ("https://obs.akdeniz.edu.tr/", "education_univ", "tr"),
    ("https://obs.sakarya.edu.tr/", "education_univ", "tr"),
    ("https://obs.kocaeli.edu.tr/", "education_univ", "tr"),
    ("https://anadolum.anadolu.edu.tr/", "education_univ", "tr"),
    ("https://login.tum.de/", "education_univ", "de"),
    ("https://moodle.lmu.de/login/index.php", "education_univ", "de"),
    ("https://moodle.rwth-aachen.de/login/index.php", "education_univ", "de"),
    ("https://ilias.studium.kit.edu/login.php", "education_univ", "de"),
    ("https://moodle.hu-berlin.de/login/index.php", "education_univ", "de"),
    ("https://isis.tu-berlin.de/login/index.php", "education_univ", "de"),
    ("https://moodle.uni-heidelberg.de/login/index.php", "education_univ", "de"),
    ("https://ilias.uni-freiburg.de/login.php", "education_univ", "de"),
    ("https://ilias.uni-stuttgart.de/login.php", "education_univ", "de"),
    ("https://studon.fau.de/login.php", "education_univ", "de"),
    ("https://opal.sachsen.de/", "education_univ", "de"),
    ("https://campusvirtual.ucm.es/", "education_univ", "es"),
    ("https://moodle.uam.es/login/index.php", "education_univ", "es"),
    ("https://moodle.upm.es/titulaciones/oficiales/login/index.php", "education_univ", "es"),
    ("https://campusvirtual.ub.edu/login/index.php", "education_univ", "es"),
    ("https://atenea.upc.edu/login/index.php", "education_univ", "es"),
    ("https://prado.ugr.es/", "education_univ", "es"),
    ("https://aulavirtual.uv.es/login/index.php", "education_univ", "es"),
    ("https://poliformat.upv.es/", "education_univ", "es"),
    ("https://studium.usal.es/login/index.php", "education_univ", "es"),
    ("https://moodle.unizar.es/add/login/index.php", "education_univ", "es"),
    ("https://egela.ehu.eus/login/index.php", "education_univ", "es"),
    ("https://campusvirtual.uma.es/", "education_univ", "es"),
    ("https://aulavirtual.um.es/", "education_univ", "es"),
    ("https://moodle.epfl.ch/login/index.php", "education_univ", "fr"),
    ("https://moodle-app2.let.ethz.ch/login/index.php", "education_univ", "de"),

    # --- 4. TECH & SAAS (en, de, tr, es) ---
    ("https://app.fastmail.com/login/", "tech_saas", "en"),
    ("https://account.proton.me/login", "tech_saas", "en"),
    ("https://app.tuta.com/login", "tech_saas", "de"),
    ("https://posteo.de/en", "tech_saas", "de"),
    ("https://login.mailbox.org/", "tech_saas", "de"),
    ("https://discord.com/login", "tech_saas", "en"),
    ("https://app.todoist.com/auth/login", "tech_saas", "en"),
    ("https://www.dropbox.com/login", "tech_saas", "en"),
    ("https://account.box.com/login", "tech_saas", "en"),
    ("https://www.figma.com/login", "tech_saas", "en"),
    ("https://miro.com/login/", "tech_saas", "en"),
    ("https://app.asana.com/-/login", "tech_saas", "en"),
    ("https://auth.monday.com/auth/login_monday", "tech_saas", "en"),
    ("https://airtable.com/login", "tech_saas", "en"),
    ("https://app.clickup.com/login", "tech_saas", "en"),
    ("https://login.mailchimp.com/", "tech_saas", "en"),
    ("https://app.hubspot.com/login", "tech_saas", "en"),
    ("https://accounts.zoho.com/signin", "tech_saas", "en"),
    ("https://zoom.us/signin", "tech_saas", "en"),
    ("https://vimeo.com/log_in", "tech_saas", "en"),
    ("https://bandcamp.com/login", "tech_saas", "en"),
    ("https://www.tumblr.com/login", "tech_saas", "en"),
    ("https://www.pinterest.com/login/", "tech_saas", "en"),
    ("https://www.patreon.com/login", "tech_saas", "en"),
    ("https://ko-fi.com/account/login", "tech_saas", "en"),
    ("https://app.gumroad.com/login", "tech_saas", "en"),
    ("https://login.wordpress.com/log-in", "tech_saas", "en"),
    ("https://login.squarespace.com/", "tech_saas", "en"),
    ("https://webflow.com/dashboard/login", "tech_saas", "en"),
    ("https://login.ionos.de/", "tech_saas", "de"),
    ("https://www.strato.de/apps/CustomerService", "tech_saas", "de"),
    ("https://login.xing.com/", "tech_saas", "de"),
    ("https://www.gmx.net/", "tech_saas", "de"),
    ("https://web.de/", "tech_saas", "de"),
    ("https://app.parasut.com/users/sign_in", "tech_saas", "tr"),
    ("https://www.natro.com/musteri-paneli", "tech_saas", "tr"),
    ("https://www.turhost.com/musteri-paneli", "tech_saas", "tr"),
    ("https://www.guzel.net.tr/clientarea.php", "tech_saas", "tr"),
    ("https://www.holded.com/login", "tech_saas", "es"),
    ("https://www.webempresa.com/areacliente.php", "tech_saas", "es"),
    ("https://www.dinahosting.com/acceso", "tech_saas", "es"),

    # --- 5. NEWS & MEDIA (en, tr, de, es, fr) ---
    ("https://myaccount.nytimes.com/auth/login", "news_media", "en"),
    ("https://profile.theguardian.com/signin", "news_media", "en"),
    ("https://account.bbc.com/signin", "news_media", "en"),
    ("https://accounts.ft.com/login", "news_media", "en"),
    ("https://myaccount.economist.com/s/login/", "news_media", "en"),
    ("https://www.reuters.com/account/sign-in/", "news_media", "en"),
    ("https://arstechnica.com/civis/login/", "news_media", "en"),
    ("https://www.heise.de/sso/login/", "news_media", "de"),
    ("https://account.golem.de/login", "news_media", "de"),
    ("https://gruppenkonto.spiegel.de/anmelden", "news_media", "de"),
    ("https://meine.zeit.de/anmelden", "news_media", "de"),
    ("https://www.faz.net/mein-faz-net/anmelden", "news_media", "de"),
    ("https://id.sueddeutsche.de/login", "news_media", "de"),
    ("https://www.tagesspiegel.de/login", "news_media", "de"),
    ("https://elpais.com/subscriptions/#/sign-in", "news_media", "es"),
    ("https://www.elmundo.es/login.html", "news_media", "es"),
    ("https://www.eldiario.es/usuarios/entrar/", "news_media", "es"),
    ("https://www.20minutos.es/usuarios/entrar/", "news_media", "es"),
    ("https://www.xataka.com/entrar", "news_media", "es"),
    ("https://www.hurriyet.com.tr/uyelik/giris", "news_media", "tr"),
    ("https://www.sozcu.com.tr/giris/", "news_media", "tr"),
    ("https://www.haberturk.com/uyelik/giris", "news_media", "tr"),
    ("https://webrazzi.com/giris/", "news_media", "tr"),
    ("https://www.lemonde.fr/connexion/", "news_media", "fr"),

    # --- 6. E-COMMERCE & RETAIL (en, tr, de, es) ---
    ("https://www.etsy.com/signin", "ecommerce_retail", "en"),
    ("https://bookshop.org/users/sign_in", "ecommerce_retail", "en"),
    ("https://www.powells.com/login", "ecommerce_retail", "en"),
    ("https://www.abebooks.com/servlet/SignOnPL", "ecommerce_retail", "en"),
    ("https://www.bhphotovideo.com/bnh/controller/home?O=RootPage.jsp&A=getpage&Q=login.jsp", "ecommerce_retail", "en"),
    ("https://www.newegg.com/signin", "ecommerce_retail", "en"),
    ("https://www.rei.com/login", "ecommerce_retail", "en"),
    ("https://www.kitapyurdu.com/index.php?route=account/login", "ecommerce_retail", "tr"),
    ("https://www.bkmkitap.com/uye-girisi-sayfasi", "ecommerce_retail", "tr"),
    ("https://www.dr.com.tr/login", "ecommerce_retail", "tr"),
    ("https://www.idefix.com/login", "ecommerce_retail", "tr"),
    ("https://www.n11.com/giris-yap", "ecommerce_retail", "tr"),
    ("https://www.ciceksepeti.com/uye-girisi", "ecommerce_retail", "tr"),
    ("https://www.vatanbilgisayar.com/login", "ecommerce_retail", "tr"),
    ("https://www.teknosa.com/login", "ecommerce_retail", "tr"),
    ("https://www.hepsiburada.com/uyelik/giris", "ecommerce_retail", "tr"),
    ("https://www.trendyol.com/giris", "ecommerce_retail", "tr"),
    ("https://www.thomann.de/de/mythomann_login.html", "ecommerce_retail", "de"),
    ("https://www.reichelt.de/index.html?ACTION=25", "ecommerce_retail", "de"),
    ("https://www.mindfactory.de/login.php", "ecommerce_retail", "de"),
    ("https://www.alternate.de/login.xhtml", "ecommerce_retail", "de"),
    ("https://www.cyberport.de/login.html", "ecommerce_retail", "de"),
    ("https://www.thalia.de/login", "ecommerce_retail", "de"),
    ("https://www.hugendubel.de/de/account/login", "ecommerce_retail", "de"),
    ("https://www.medimops.de/login/", "ecommerce_retail", "de"),
    ("https://www.conrad.de/de/login.html", "ecommerce_retail", "de"),
    ("https://www.otto.de/user/login", "ecommerce_retail", "de"),
    ("https://www.kleinanzeigen.de/m-einloggen.html", "ecommerce_retail", "de"),
    ("https://www.pccomponentes.com/login", "ecommerce_retail", "es"),
    ("https://www.casadellibro.com/login", "ecommerce_retail", "es"),
    ("https://www.fnac.es/Account/LogOn", "ecommerce_retail", "es"),
    ("https://www.elcorteingles.es/cuentas/login/", "ecommerce_retail", "es"),
    ("https://www.decathlon.es/es/login", "ecommerce_retail", "es"),
    ("https://www.leroymerlin.es/login", "ecommerce_retail", "es"),
    ("https://www.idealista.com/login", "ecommerce_retail", "es"),
    ("https://www.infojobs.net/candidate/candidate-login/candidate-login.xhtml", "ecommerce_retail", "es"),

    # --- 7. FINANCE & BANKING (en, tr, de, es) ---
    ("https://dashboard.stripe.com/login", "finance_banking", "en"),
    ("https://wise.com/login", "finance_banking", "en"),
    ("https://www.paypal.com/signin", "finance_banking", "en"),
    ("https://id.kraken.com/sign-in", "finance_banking", "en"),
    ("https://digital.fidelity.com/prgw/digital/login/full-page", "finance_banking", "en"),
    ("https://online.lloydsbank.co.uk/personal/logon/login.jsp", "finance_banking", "en"),
    ("https://sube.garantibbva.com.tr/isube/login/login/passwordentrypersonal-tr", "finance_banking", "tr"),
    ("https://www.isbank.com.tr/Internet/index.html", "finance_banking", "tr"),
    ("https://bireysel.ziraatbank.com.tr/Transactions/Login/FirstLogin.aspx", "finance_banking", "tr"),
    ("https://sube.halkbank.com.tr/InternetBankingHost/HostLogin", "finance_banking", "tr"),
    ("https://sube.vakifbank.com.tr/bireysel/", "finance_banking", "tr"),
    ("https://internetsubesi.yapikredi.com.tr/ngi/index.do", "finance_banking", "tr"),
    ("https://www.enpara.com/internet-subesi", "finance_banking", "tr"),
    ("https://www.papara.com/personal/#!/login", "finance_banking", "tr"),
    ("https://banking.dkb.de/login", "finance_banking", "de"),
    ("https://banking.ing.de/app/obligo/login", "finance_banking", "de"),
    ("https://kunde.comdirect.de/lp/wt/login", "finance_banking", "de"),
    ("https://www.consorsbank.de/ev/Mein-Konto-und-Depot/Login", "finance_banking", "de"),
    ("https://meine.deutsche-bank.de/trxm/db/", "finance_banking", "de"),
    ("https://app.n26.com/login", "finance_banking", "de"),
    ("https://www.bbva.es/personas/acceso-clientes.html", "finance_banking", "es"),
    ("https://particulares.bancosantander.es/login/", "finance_banking", "es"),
    ("https://loc.caixabank.es/GPeticiones", "finance_banking", "es"),
    ("https://www.openbank.es/acceso-clientes", "finance_banking", "es"),
    ("https://www.bankinter.com/banca/nav/acceso-clientes", "finance_banking", "es"),

    # --- 8. GOVERNMENT & PUBLIC INSTITUTIONS (en, tr, de, es, fr) ---
    ("https://secure.login.gov/", "government_public", "en"),
    ("https://reg.usps.com/entreg/LoginAction_input", "government_public", "en"),
    ("https://www.access.service.gov.uk/login/signin/creds", "government_public", "en"),
    ("https://giris.turkiye.gov.tr/Giris/gir", "government_public", "tr"),
    ("https://ivd.gib.gov.tr/", "government_public", "tr"),
    ("https://mhrs.gov.tr/vatandas/", "government_public", "tr"),
    ("https://enabiz.gov.tr/", "government_public", "tr"),
    ("https://www.elster.de/eportal/login/softpse", "government_public", "de"),
    ("https://id.bund.de/de/login", "government_public", "de"),
    ("https://clave.gob.es/", "government_public", "es"),
    ("https://sede.agenciatributaria.gob.es/", "government_public", "es"),
    ("https://moncompte.service-public.fr/", "government_public", "fr"),
    ("https://ecas.ec.europa.eu/cas/login", "government_public", "en"),

    # --- 9. TELECOM & ISP (en, tr, de, es) ---
    ("https://www.bt.com/login", "telecom_isp", "en"),
    ("https://id.ee.co.uk/id/login", "telecom_isp", "en"),
    ("https://www.turkcell.com.tr/giris", "telecom_isp", "tr"),
    ("https://www.vodafone.com.tr/yanimda/giris", "telecom_isp", "tr"),
    ("https://onlineislemler.turktelekom.com.tr/", "telecom_isp", "tr"),
    ("https://turk.net/online-islemler", "telecom_isp", "tr"),
    ("https://accounts.login.idm.telekom.com/", "telecom_isp", "de"),
    ("https://www.vodafone.de/meinvodafone/account/login", "telecom_isp", "de"),
    ("https://login.o2online.de/", "telecom_isp", "de"),
    ("https://www.1und1.de/login", "telecom_isp", "de"),
    ("https://www.movistar.es/mi-movistar/acceso", "telecom_isp", "es"),
    ("https://areaclientes.orange.es/", "telecom_isp", "es"),
    ("https://mivodafone.vodafone.es/", "telecom_isp", "es"),
    ("https://mi.pepephone.com/login", "telecom_isp", "es"),
    ("https://www.digi.es/mi-digi", "telecom_isp", "es"),

    # --- 10. TRAVEL & HOSPITALITY (en, tr, de, es) ---
    ("https://www.amtrak.com/home.html?login=true", "travel_hospitality", "en"),
    ("https://www.eurostar.com/us-en/login", "travel_hospitality", "en"),
    ("https://www.hilton.com/en/hilton-honors/login/", "travel_hospitality", "en"),
    ("https://www.marriott.com/sign-in.mi", "travel_hospitality", "en"),
    ("https://www.turkishairlines.com/tr-tr/miles-and-smiles/giris/", "travel_hospitality", "tr"),
    ("https://www.flypgs.com/bolbol/giris", "travel_hospitality", "tr"),
    ("https://www.obilet.com/uye-girisi", "travel_hospitality", "tr"),
    ("https://www.enuygun.com/uyelik/giris", "travel_hospitality", "tr"),
    ("https://www.biletix.com/login/TURKIYE/tr", "travel_hospitality", "tr"),
    ("https://accounts.bahn.de/auth/realms/db/protocol/openid-connect/auth", "travel_hospitality", "de"),
    ("https://www.bahn.de/buchung/kundenkonto", "travel_hospitality", "de"),
    ("https://shop.flixbus.de/login", "travel_hospitality", "de"),
    ("https://venta.renfe.com/vol/login.do", "travel_hospitality", "es"),
    ("https://www.alsa.es/login", "travel_hospitality", "es"),
    ("https://www.iberia.com/es/login/", "travel_hospitality", "es"),
    ("https://www.vueling.com/es/servicios-vueling/vueling-club/acceso", "travel_hospitality", "es"),

    # --- EXTRA HIGH-YIELD MULTI-SECTOR PUBLIC PORTALS (en, tr, de, es, fr) ---
    ("https://moodle.org/login/index.php", "education_univ", "en"),
    ("https://moodle.ucl.ac.uk/login/index.php", "education_univ", "en"),
    ("https://moodle.warwick.ac.uk/login/index.php", "education_univ", "en"),
    ("https://moodle.bath.ac.uk/login/index.php", "education_univ", "en"),
    ("https://moodle.gla.ac.uk/login/index.php", "education_univ", "en"),
    ("https://moodle.manchester.ac.uk/login/index.php", "education_univ", "en"),
    ("https://moodle.york.ac.uk/login/index.php", "education_univ", "en"),
    ("https://moodle.nottingham.ac.uk/login/index.php", "education_univ", "en"),
    ("https://moodle.leeds.ac.uk/login/index.php", "education_univ", "en"),
    ("https://moodle.bristol.ac.uk/login/index.php", "education_univ", "en"),
    ("https://moodle.monash.edu/login/index.php", "education_univ", "en"),
    ("https://moodle.telt.unsw.edu.au/login/index.php", "education_univ", "en"),
    ("https://moodle.concordia.ca/moodle/login/index.php", "education_univ", "en"),
    ("https://eclass.yorku.ca/login/index.php", "education_univ", "en"),
    ("https://learn.canterbury.ac.nz/login/index.php", "education_univ", "en"),
    ("https://moodle.uni-bremen.de/login/index.php", "education_univ", "de"),
    ("https://moodle.uni-due.de/login/index.php", "education_univ", "de"),
    ("https://moodle.ruhr-uni-bochum.de/login/index.php", "education_univ", "de"),
    ("https://moodle.tu-darmstadt.de/login/index.php", "education_univ", "de"),
    ("https://moodle.uni-leipzig.de/login/index.php", "education_univ", "de"),
    ("https://moodle.uni-wuppertal.de/login/index.php", "education_univ", "de"),
    ("https://moodle.uni-potsdam.de/login/index.php", "education_univ", "de"),
    ("https://moodle.uni-konstanz.de/login/index.php", "education_univ", "de"),
    ("https://moodle.uni-regensburg.de/login/index.php", "education_univ", "de"),
    ("https://moodle.uni-kiel.de/login/index.php", "education_univ", "de"),
    ("https://moodle.uni-jena.de/login/index.php", "education_univ", "de"),
    ("https://moodle.uni-ulm.de/login/index.php", "education_univ", "de"),
    ("https://moodle.uni-wuerzburg.de/login/index.php", "education_univ", "de"),
    ("https://moodle.uni-bielefeld.de/login/index.php", "education_univ", "de"),
    ("https://moodle.uni-augsburg.de/login/index.php", "education_univ", "de"),
    ("https://moodle.uni-tuebingen.de/login/index.php", "education_univ", "de"),
    ("https://campusvirtual.ull.es/login/index.php", "education_univ", "es"),
    ("https://campusvirtual.uva.es/login/index.php", "education_univ", "es"),
    ("https://moodle.udc.es/login/index.php", "education_univ", "es"),
    ("https://campusvirtual.unex.es/portal/login/index.php", "education_univ", "es"),
    ("https://moodle.upf.edu/login/index.php", "education_univ", "es"),
    ("https://cv.uoc.edu/", "education_univ", "es"),
    ("https://moodle.udg.edu/login/index.php", "education_univ", "es"),
    ("https://moodle.urv.cat/login/index.php", "education_univ", "es"),
    ("https://moodle.unav.es/login/index.php", "education_univ", "es"),
    ("https://moodle.uc3m.es/login/index.php", "education_univ", "es"),
    ("https://uzem.selcuk.edu.tr/login/index.php", "education_univ", "tr"),
    ("https://uzem.erciyes.edu.tr/login/index.php", "education_univ", "tr"),
    ("https://uzem.ktu.edu.tr/login/index.php", "education_univ", "tr"),
    ("https://uzem.omu.edu.tr/login/index.php", "education_univ", "tr"),
    ("https://lms.iyte.edu.tr/login/index.php", "education_univ", "tr"),
    ("https://lms.gtu.edu.tr/login/index.php", "education_univ", "tr"),
    ("https://moodle.boun.edu.tr/login/index.php", "education_univ", "tr"),
    ("https://ninova.itu.edu.tr/", "education_univ", "tr"),
    ("https://sucourse.sabanciuniv.edu/plus/login/index.php", "education_univ", "tr"),
    ("https://moodle.khas.edu.tr/login/index.php", "education_univ", "tr"),
    ("https://moodle.yeditepe.edu.tr/login/index.php", "education_univ", "tr"),
    ("https://lms.bahcesehir.edu.tr/login/index.php", "education_univ", "tr"),
    ("https://lms.ozyegin.edu.tr/login/index.php", "education_univ", "tr"),
    ("https://forgejo.org/user/login", "developer_opensource", "en"),
    ("https://gitea.com/user/login", "developer_opensource", "en"),
    ("https://git.disroot.org/user/login", "developer_opensource", "en"),
    ("https://notabug.org/user/login", "developer_opensource", "en"),
    ("https://repo.or.cz/login", "developer_opensource", "en"),
    ("https://bugs.python.org/user?@template=login", "developer_opensource", "en"),
    ("https://issues.apache.org/jira/login.jsp", "developer_opensource", "en"),
    ("https://bugs.php.net/login.php", "developer_opensource", "en"),
    ("https://bugs.mysql.com/login.php", "developer_opensource", "en"),
    ("https://bugs.eclipse.org/bugs/index.cgi?GoAheadAndLogIn=1", "developer_opensource", "en"),
    ("https://wiki.openstreetmap.org/w/index.php?title=Special:UserLogin", "community_forum", "en"),
    ("https://wiki.videolan.org/index.php?title=Special:UserLogin", "developer_opensource", "en"),
    ("https://wiki.postgresql.org/index.php?title=Special:UserLogin", "developer_opensource", "en"),
    ("https://wiki.python.org/moin/FrontPage?action=login", "developer_opensource", "en"),
    ("https://wiki.ubuntu.com/Home?action=login", "developer_opensource", "en"),
    ("https://meta.discourse.org/login", "community_forum", "en"),
    ("https://discuss.python.org/login", "developer_opensource", "en"),
    ("https://users.rust-lang.org/login", "developer_opensource", "en"),
    ("https://discourse.julialang.org/login", "developer_opensource", "en"),
    ("https://discuss.pytorch.org/login", "developer_opensource", "en"),
    ("https://discourse.nixos.org/login", "developer_opensource", "en"),
    ("https://community.home-assistant.io/login", "community_forum", "en"),
    ("https://forum.arduino.cc/login", "community_forum", "en"),
    ("https://forums.raspberrypi.com/ucp.php?mode=login", "community_forum", "en"),
    ("https://forums.debian.net/ucp.php?mode=login", "community_forum", "en"),
    ("https://bbs.archlinux.org/login.php", "community_forum", "en"),
    ("https://forums.gentoo.org/login.php", "community_forum", "en"),
    ("https://forums.freebsd.org/login/", "community_forum", "en"),
    ("https://forum.kde.org/login", "community_forum", "en"),
    ("https://discourse.gnome.org/login", "developer_opensource", "en"),
]


def load_tranco_ranks(session: requests.Session) -> Tuple[str, Dict[str, int]]:
    meta = session.get("https://tranco-list.eu/api/lists/date/latest", timeout=15, verify=certifi.where()).json()
    lid = meta["list_id"]
    time.sleep(1.0)
    r = session.get(f"https://tranco-list.eu/download/{lid}/1000000", timeout=45, verify=certifi.where())
    r.raise_for_status()
    ranks: Dict[str, int] = {}
    for line in r.text.splitlines():
        parts = line.strip().split(",")
        if len(parts) == 2 and parts[0].isdigit():
            ranks[parts[1].strip().lower()] = int(parts[0])
    return lid, ranks


def load_phish_blocklists(session: requests.Session) -> Set[str]:
    regs: Set[str] = set()
    # PhishTank
    try:
        r = session.get("https://data.phishtank.com/data/online-valid.csv.gz", timeout=35, verify=certifi.where())
        if r.status_code == 200:
            text = gzip.decompress(r.content).decode("utf-8", errors="replace")
            for row in csv.DictReader(io.StringIO(text)):
                u = (row.get("url") or "").strip()
                try:
                    regs.add(registrable_domain(extract_host(u)))
                except Exception:
                    pass
    except Exception:
        pass
    # OpenPhish
    try:
        r2 = session.get("https://openphish.com/feed.txt", timeout=15, verify=certifi.where())
        if r2.status_code == 200:
            for line in r2.text.splitlines():
                try:
                    regs.add(registrable_domain(extract_host(line.strip())))
                except Exception:
                    pass
    except Exception:
        pass
    return regs


def check_robots_allowed(url: str, session: requests.Session, cache: Dict[str, Optional[RobotFileParser]]) -> bool:
    """Checks robots.txt politely via urllib.robotparser. Allows if robots.txt is 404/absent."""
    parsed = urlparse(url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    if origin not in cache:
        rp = RobotFileParser()
        robots_url = f"{origin}/robots.txt"
        try:
            r = session.get(robots_url, timeout=5, verify=certifi.where(), allow_redirects=True)
            if r.status_code == 200 and r.text:
                rp.parse(r.text.splitlines())
                cache[origin] = rp
            else:
                cache[origin] = None
        except Exception:
            cache[origin] = None
    rp_cached = cache[origin]
    if rp_cached is None:
        return True
    try:
        return bool(rp_cached.can_fetch(USER_AGENT, url) and rp_cached.can_fetch("*", url))
    except Exception:
        return True


def build_set_r_candidates(
    tranco_ranks: Dict[str, int],
) -> List[SetRCandidate]:
    """Deduplicates candidate catalog by registrable domain + URL while preserving fixed deterministic order."""
    out: List[SetRCandidate] = []
    seen_domains: Set[str] = set()
    for idx, (url, sector, lang) in enumerate(RAW_SET_R_CANDIDATES, 1):
        try:
            host = extract_host(url)
            reg = registrable_domain(host)
        except Exception:
            continue
        if reg in seen_domains:
            continue
        seen_domains.add(reg)
        rank = tranco_ranks.get(reg) or tranco_ranks.get(host)
        out.append(
            SetRCandidate(
                candidate_id=f"SETR-CAND-{idx:03d}",
                domain=host,
                registrable_domain=reg,
                login_url=url,
                sector=sector,
                language=lang,
                tranco_rank=rank,
            )
        )
    return out

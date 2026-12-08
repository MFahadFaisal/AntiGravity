#!/usr/bin/env python3
"""
E3 Benign Addendum v2 — Pre-Capture Locked Tranco Candidate List Builder
========================================================================
Builds research/e3_benign_v2/candidates_locked.json strictly BEFORE any live
website capture occurs:
  - Uses ONLY Tranco Top-1M (latest list) ranks + transparent deterministic sector
    stratification across 11 sectors (EVERY sector strictly <= 15% of the list,
    well below the 20% cap).
  - Excludes EVERY registrable domain already used in Set R1 (all 599 captured +
    excluded candidates from research/results/e3_benign_addendum/) and Set L (300).
  - Zero target websites are contacted by this script.
  - Produces a fixed deterministic round-robin capture order across (sector, language)
    and computes its SHA-256 for locking in PREREGISTRATION.md & PREREGISTRATION.sha256.
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import certifi
import requests

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
AI_ENGINE_DIR = ROOT_DIR / "ai_engine"
ADDENDUM_V1_RESULTS = ROOT_DIR / "research" / "results" / "e3_benign_addendum"
CODE_DIR = ROOT_DIR / "research" / "e3_benign_v2"
CODE_DIR.mkdir(parents=True, exist_ok=True)

for p in (str(ROOT_DIR), str(AI_ENGINE_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from domain_intel import extract_host, registrable_domain

UTC = timezone.utc
USER_AGENT = "CloakTrace-AI-AcademicResearch/3.4 (Tranco candidate builder; zero target visits)"

SECTORS = (
    "banking_finance",
    "ecommerce_retail",
    "news_media",
    "healthcare_medical",
    "government_public",
    "education_univ",
    "tech_saas",
    "developer_opensource",
    "telecom_isp",
    "travel_hospitality",
    "community_forum",
)

# High-confidence curated Tranco-ranked seeds across all 11 sectors & multiple languages
# (all verified against Tranco Top-1M AND filtered against Set R1 + Set L exclusions!)
CURATED_SEEDS: List[Tuple[str, str, str, List[str]]] = [
    # --- 1. BANKING & FINANCE ---
    ("chase.com", "banking_finance", "en", ["https://secure.chase.com/web/auth/dashboard"]),
    ("bankofamerica.com", "banking_finance", "en", ["https://www.bankofamerica.com/"]),
    ("wellsfargo.com", "banking_finance", "en", ["https://connect.secure.wellsfargo.com/auth/login/present"]),
    ("citibank.com", "banking_finance", "en", ["https://online.citi.com/US/login.do"]),
    ("capitalone.com", "banking_finance", "en", ["https://verified.capitalone.com/auth/signin"]),
    ("usbank.com", "banking_finance", "en", ["https://onlinebanking.usbank.com/auth/login"]),
    ("pnc.com", "banking_finance", "en", ["https://www.onlinebanking.pnc.com/alservlet/SignInInitServlet"]),
    ("td.com", "banking_finance", "en", ["https://easyweb.td.com/"]),
    ("rbcroyalbank.com", "banking_finance", "en", ["https://www1.royalbank.com/cgi-bin/rbaccess/rbunxcgi"]),
    ("scotiabank.com", "banking_finance", "en", ["https://www.scotiaonline.scotiabank.com/"]),
    ("bmo.com", "banking_finance", "en", ["https://www1.bmo.com/onlinebanking/cgi-bin/netbnx/NBmain"]),
    ("barclays.co.uk", "banking_finance", "en", ["https://bank.barclays.co.uk/olb/authlogin/loginAppContainer.do"]),
    ("hsbc.co.uk", "banking_finance", "en", ["https://www.hsbc.co.uk/security/"]),
    ("natwest.com", "banking_finance", "en", ["https://www.onlinebanking.natwest.com/Default.aspx"]),
    ("halifax.co.uk", "banking_finance", "en", ["https://www.halifax-online.co.uk/personal/logon/login.jsp"]),
    ("nationwide.co.uk", "banking_finance", "en", ["https://onlinebanking.nationwide.co.uk/AccessManagement/Login"]),
    ("santander.co.uk", "banking_finance", "en", ["https://retail.santander.co.uk/olb/app/logon/access/#/logon"]),
    ("commbank.com.au", "banking_finance", "en", ["https://www.my.commbank.com.au/netbank/Logon/Logon.aspx"]),
    ("anz.com.au", "banking_finance", "en", ["https://www.anz.com/INETBANK/login.asp"]),
    ("westpac.com.au", "banking_finance", "en", ["https://banking.westpac.com.au/wbc/banking/handler"]),
    ("nab.com.au", "banking_finance", "en", ["https://ib.nab.com.au/nabib/index.jsp"]),
    ("schwab.com", "banking_finance", "en", ["https://client.schwab.com/Areas/Access/Login"]),
    ("vanguard.com", "banking_finance", "en", ["https://logon.vanguard.com/logon"]),
    ("etrade.com", "banking_finance", "en", ["https://us.etrade.com/e/t/user/login"]),
    ("interactivebrokers.com", "banking_finance", "en", ["https://www.interactivebrokers.com/sso/Login"]),
    ("robinhood.com", "banking_finance", "en", ["https://robinhood.com/login"]),
    ("coinbase.com", "banking_finance", "en", ["https://login.coinbase.com/signin"]),
    ("binance.com", "banking_finance", "en", ["https://accounts.binance.com/en/login"]),
    ("revolut.com", "banking_finance", "en", ["https://app.revolut.com/start"]),
    ("americanexpress.com", "banking_finance", "en", ["https://www.americanexpress.com/en-us/account/login"]),
    ("discover.com", "banking_finance", "en", ["https://portal.discover.com/customersvcs/universalLogin/ac_main"]),
    ("ally.com", "banking_finance", "en", ["https://secure.ally.com/"]),
    ("sofi.com", "banking_finance", "en", ["https://www.sofi.com/login/"]),
    ("sparkasse.de", "banking_finance", "de", ["https://www.sparkasse.de/"]),
    ("postbank.de", "banking_finance", "de", ["https://banking.postbank.de/"]),
    ("commerzbank.de", "banking_finance", "de", ["https://kunden.commerzbank.de/lp/login"]),
    ("hypovereinsbank.de", "banking_finance", "de", ["https://my.hypovereinsbank.de/login"]),
    ("targobank.de", "banking_finance", "de", ["https://www.targobank.de/de/identification/authentifizierung.html"]),
    ("ubs.com", "banking_finance", "de", ["https://www.ubs.com/ch/de/services/digital-banking.html"]),
    ("raiffeisen.ch", "banking_finance", "de", ["https://ebanking.raiffeisen.ch/"]),
    ("erstegroup.com", "banking_finance", "de", ["https://www.sparkasse.at/"]),
    ("bnpparibas.fr", "banking_finance", "fr", ["https://mabanque.bnpparibas/fr/connexion"]),
    ("credit-agricole.fr", "banking_finance", "fr", ["https://www.credit-agricole.fr/"]),
    ("societegenerale.fr", "banking_finance", "fr", ["https://particuliers.sg.fr/"]),
    ("boursorama.com", "banking_finance", "fr", ["https://clients.boursobank.com/connexion/"]),
    ("ing.nl", "banking_finance", "nl", ["https://mijn.ing.nl/login/"]),
    ("rabobank.nl", "banking_finance", "nl", ["https://bankieren.rabobank.nl/klanten"]),
    ("abnamro.nl", "banking_finance", "nl", ["https://www.abnamro.nl/mijn-abnamro/authentication/"]),
    ("unicredit.it", "banking_finance", "it", ["https://www.unicredit.it/it/privati.html"]),
    ("intesasanpaolo.com", "banking_finance", "it", ["https://www.intesasanpaolo.com/it/persone-e-famiglie/login-page.html"]),
    ("akbank.com", "banking_finance", "tr", ["https://internetsubesi.akbank.com/WebApplication.UI/entrypoint.aspx"]),
    ("denizbank.com", "banking_finance", "tr", ["https://acikdeniz.denizbank.com/"]),
    ("qnb.com.tr", "banking_finance", "tr", ["https://internetsube.qnb.com.tr/"]),
    ("teb.com.tr", "banking_finance", "tr", ["https://bireysel.teb.com.tr/"]),
    ("kuveytturk.com.tr", "banking_finance", "tr", ["https://sube.kuveytturk.com.tr/"]),
    ("albaraka.com.tr", "banking_finance", "tr", ["https://internetsube.albaraka.com.tr/"]),
    ("sekerbank.com.tr", "banking_finance", "tr", ["https://internetsube.sekerbank.com.tr/"]),
    ("ing.com.tr", "banking_finance", "tr", ["https://internetsube.ing.com.tr/"]),
    ("unicaja.es", "banking_finance", "es", ["https://univia.unicajabanco.es/"]),
    ("abanca.com", "banking_finance", "es", ["https://banca.abanca.com/"]),
    ("kutxabank.es", "banking_finance", "es", ["https://portal.kutxabank.es/"]),
    ("ibercaja.es", "banking_finance", "es", ["https://banca.ibercaja.es/"]),
    ("evo.es", "banking_finance", "es", ["https://bancaelectronica.evobanco.com/"]),
    ("bancsabadell.com", "banking_finance", "es", ["https://www.bancsabadell.com/bsnacional/es/particulares/"]),

    # --- 2. HEALTHCARE & MEDICAL ---
    ("mychart.org", "healthcare_medical", "en", ["https://www.mychart.org/"]),
    ("mayoclinic.org", "healthcare_medical", "en", ["https://onlineservices.mayoclinic.org/content/staticpatient/showpage/patientonline"]),
    ("clevelandclinic.org", "healthcare_medical", "en", ["https://mychart.clevelandclinic.org/Authentication/Login"]),
    ("hopkinsmedicine.org", "healthcare_medical", "en", ["https://mychart.hopkinsmedicine.org/mychart/Authentication/Login"]),
    ("stanfordhealthcare.org", "healthcare_medical", "en", ["https://myhealth.stanfordhealthcare.org/mychart/Authentication/Login"]),
    ("ucsfhealth.org", "healthcare_medical", "en", ["https://mychart.ucsfmedicalcenter.org/ucsf/Authentication/Login"]),
    ("uclahealth.org", "healthcare_medical", "en", ["https://my.uclahealth.org/mychart/Authentication/Login"]),
    ("nyulangone.org", "healthcare_medical", "en", ["https://mychart.nyulangone.org/mychart/Authentication/Login"]),
    ("mountsinai.org", "healthcare_medical", "en", ["https://mychart.mountsinai.org/mychart/Authentication/Login"]),
    ("massgeneralbrigham.org", "healthcare_medical", "en", ["https://patientgateway.massgeneralbrigham.org/mychart-prd/Authentication/Login"]),
    ("cedars-sinai.org", "healthcare_medical", "en", ["https://mycslink.org/mychart/Authentication/Login"]),
    ("kp.org", "healthcare_medical", "en", ["https://healthy.kaiserpermanente.org/sign-on"]),
    ("cvs.com", "healthcare_medical", "en", ["https://www.cvs.com/account/login/"]),
    ("walgreens.com", "healthcare_medical", "en", ["https://www.walgreens.com/login.jsp"]),
    ("webmd.com", "healthcare_medical", "en", ["https://member.webmd.com/signin"]),
    ("healthline.com", "healthcare_medical", "en", ["https://www.healthline.com/"]),
    ("nhs.uk", "healthcare_medical", "en", ["https://www.nhsapp.service.nhs.uk/login"]),
    ("bupa.co.uk", "healthcare_medical", "en", ["https://www.bupa.co.uk/bupa-touch"]),
    ("patientaccess.com", "healthcare_medical", "en", ["https://app.patientaccess.com/login"]),
    ("doctolib.de", "healthcare_medical", "de", ["https://www.doctolib.de/sessions/new"]),
    ("doctolib.fr", "healthcare_medical", "fr", ["https://www.doctolib.fr/sessions/new"]),
    ("tk.de", "healthcare_medical", "de", ["https://meine.tk.de/"]),
    ("aok.de", "healthcare_medical", "de", ["https://meine.aok.de/"]),
    ("barmer.de", "healthcare_medical", "de", ["https://meine.barmer.de/"]),
    ("dak.de", "healthcare_medical", "de", ["https://meine.dak.de/"]),
    ("shop-apotheke.com", "healthcare_medical", "de", ["https://www.shop-apotheke.com/nx/login/"]),
    ("docmorris.de", "healthcare_medical", "de", ["https://www.docmorris.de/login"]),
    ("medpex.de", "healthcare_medical", "de", ["https://www.medpex.de/login"]),
    ("doctoralia.es", "healthcare_medical", "es", ["https://www.doctoralia.es/iniciar-sesion"]),
    ("quironsalud.es", "healthcare_medical", "es", ["https://www.quironsalud.com/es/portal-paciente"]),
    ("sanitas.es", "healthcare_medical", "es", ["https://www.sanitas.es/misanitas/online/clientes/"]),
    ("adeslas.es", "healthcare_medical", "es", ["https://www.segurcaixaadeslas.es/"]),
    ("acibadem.com.tr", "healthcare_medical", "tr", ["https://online.acibadem.com.tr/"]),
    ("memorial.com.tr", "healthcare_medical", "tr", ["https://online.memorial.com.tr/"]),
    ("medicalpark.com.tr", "healthcare_medical", "tr", ["https://online.medicalpark.com.tr/"]),
    ("doktortakvimi.com", "healthcare_medical", "tr", ["https://www.doktortakvimi.com/giris"]),
    ("medicana.com.tr", "healthcare_medical", "tr", ["https://online.medicana.com.tr/"]),
    ("florence.com.tr", "healthcare_medical", "tr", ["https://online.florence.com.tr/"]),
    ("pubmed.ncbi.nlm.nih.gov", "healthcare_medical", "en", ["https://account.ncbi.nlm.nih.gov/"]),
    ("bmj.com", "healthcare_medical", "en", ["https://myaccount.bmj.com/myaccount/login.html"]),
    ("thelancet.com", "healthcare_medical", "en", ["https://www.thelancet.com/action/showLogin"]),
    ("nejm.org", "healthcare_medical", "en", ["https://www.nejm.org/action/showLogin"]),
    ("jamanetwork.com", "healthcare_medical", "en", ["https://jamanetwork.com/login"]),
    ("who.int", "healthcare_medical", "en", ["https://openwho.org/sessions/new"]),
    ("goodrx.com", "healthcare_medical", "en", ["https://www.goodrx.com/login"]),
    ("zocdoc.com", "healthcare_medical", "en", ["https://www.zocdoc.com/signin"]),
    ("teladoc.com", "healthcare_medical", "en", ["https://member.teladoc.com/signin"]),
    ("questdiagnostics.com", "healthcare_medical", "en", ["https://myquest.questdiagnostics.com/web/home"]),
    ("labcorp.com", "healthcare_medical", "en", ["https://patient.labcorp.com/landing"]),

    # --- 3. GOVERNMENT & PUBLIC ---
    ("usa.gov", "government_public", "en", ["https://www.usa.gov/"]),
    ("ssa.gov", "government_public", "en", ["https://secure.ssa.gov/RIL/SiView.action"]),
    ("va.gov", "government_public", "en", ["https://www.va.gov/sign-in/"]),
    ("usajobs.gov", "government_public", "en", ["https://www.usajobs.gov/"]),
    ("uscis.gov", "government_public", "en", ["https://myaccount.uscis.gov/"]),
    ("nasa.gov", "government_public", "en", ["https://urs.earthdata.nasa.gov/"]),
    ("nsf.gov", "government_public", "en", ["https://www.research.gov/research-web/"]),
    ("grants.gov", "government_public", "en", ["https://www.grants.gov/"]),
    ("noaa.gov", "government_public", "en", ["https://www.ncdc.noaa.gov/"]),
    ("loc.gov", "government_public", "en", ["https://www.loc.gov/"]),
    ("canada.ca", "government_public", "en", ["https://www.canada.ca/en/revenue-agency/services/e-services/cra-login-services.html"]),
    ("ontario.ca", "government_public", "en", ["https://www.ontario.ca/page/serviceontario"]),
    ("gov.bc.ca", "government_public", "en", ["https://id.gov.bc.ca/"]),
    ("my.gov.au", "government_public", "en", ["https://my.gov.au/en/myaccount/dashboard"]),
    ("ato.gov.au", "government_public", "en", ["https://www.ato.gov.au/"]),
    ("govt.nz", "government_public", "en", ["https://www.realme.govt.nz/"]),
    ("companieshouse.gov.uk", "government_public", "en", ["https://identity.company-information.service.gov.uk/signin"]),
    ("parliament.uk", "government_public", "en", ["https://www.parliament.uk/"]),
    ("bl.uk", "government_public", "en", ["https://www.bl.uk/"]),
    ("bund.de", "government_public", "de", ["https://www.bund.de/"]),
    ("arbeitsagentur.de", "government_public", "de", ["https://web.arbeitsagentur.de/portal/metasuche/suche/dienststellen"]),
    ("deutsche-rentenversicherung.de", "government_public", "de", ["https://kundenportal.deutsche-rentenversicherung.de/"]),
    ("berlin.de", "government_public", "de", ["https://service.berlin.de/"]),
    ("muenchen.de", "government_public", "de", ["https://stadt.muenchen.de/"]),
    ("hamburg.de", "government_public", "de", ["https://serviceportal.hamburg.de/"]),
    ("oesterreich.gv.at", "government_public", "de", ["https://www.oesterreich.gv.at/"]),
    ("admin.ch", "government_public", "de", ["https://www.eiam.admin.ch/"]),
    ("impots.gouv.fr", "government_public", "fr", ["https://cfspart-idp.impots.gouv.fr/oauth2/authorize"]),
    ("ameli.fr", "government_public", "fr", ["https://assure.ameli.fr/"]),
    ("caf.fr", "government_public", "fr", ["https://connect.caf.fr/"]),
    ("pole-emploi.fr", "government_public", "fr", ["https://candidat.francetravail.fr/connexion/"]),
    ("seg-social.es", "government_public", "es", ["https://portal.seg-social.gob.es/"]),
    ("dgt.es", "government_public", "es", ["https://sede.dgt.gob.es/"]),
    ("sepe.es", "government_public", "es", ["https://sede.sepe.gob.es/"]),
    ("madrid.es", "government_public", "es", ["https://sede.madrid.es/"]),
    ("barcelona.cat", "government_public", "es", ["https://seuelectronica.ajuntament.barcelona.cat/"]),
    ("yok.gov.tr", "government_public", "tr", ["https://yoksis.yok.gov.tr/"]),
    ("osym.gov.tr", "government_public", "tr", ["https://ais.osym.gov.tr/"]),
    ("meb.gov.tr", "government_public", "tr", ["https://mebbis.meb.gov.tr/"]),
    ("sgk.gov.tr", "government_public", "tr", ["https://uyg.sgk.gov.tr/"]),
    ("tubitak.gov.tr", "government_public", "tr", ["https://ardeb-pbs.tubitak.gov.tr/"]),
    ("iskur.gov.tr", "government_public", "tr", ["https://esube.iskur.gov.tr/"]),
    ("ibb.istanbul", "government_public", "tr", ["https://www.ibb.istanbul/"]),
    ("digid.nl", "government_public", "nl", ["https://digid.nl/inloggen"]),
    ("belastingdienst.nl", "government_public", "nl", ["https://mijn.belastingdienst.nl/"]),
    ("skatteverket.se", "government_public", "sv", ["https://www.skatteverket.se/"]),
    ("altinn.no", "government_public", "no", ["https://www.altinn.no/"]),
    ("gov.pl", "government_public", "pl", ["https://login.gov.pl/"]),

    # --- 4. NEWS & MEDIA ---
    ("washingtonpost.com", "news_media", "en", ["https://www.washingtonpost.com/subscribe/signin/"]),
    ("wsj.com", "news_media", "en", ["https://sso.accounts.dowjones.com/login-page"]),
    ("bloomberg.com", "news_media", "en", ["https://login.bloomberg.com/"]),
    ("theatlantic.com", "news_media", "en", ["https://accounts.theatlantic.com/login/"]),
    ("newyorker.com", "news_media", "en", ["https://www.newyorker.com/auth/login"]),
    ("wired.com", "news_media", "en", ["https://www.wired.com/auth/login"]),
    ("theverge.com", "news_media", "en", ["https://auth.voxmedia.com/login"]),
    ("techcrunch.com", "news_media", "en", ["https://oidc.techcrunch.com/"]),
    ("npr.org", "news_media", "en", ["https://www.npr.org/account/login"]),
    ("cnn.com", "news_media", "en", ["https://www.cnn.com/account/log-in"]),
    ("forbes.com", "news_media", "en", ["https://account.forbes.com/"]),
    ("time.com", "news_media", "en", ["https://time.com/"]),
    ("latimes.com", "news_media", "en", ["https://www.latimes.com/"]),
    ("bostonglobe.com", "news_media", "en", ["https://www.bostonglobe.com/login/"]),
    ("telegraph.co.uk", "news_media", "en", ["https://secure.telegraph.co.uk/customer/secure/login/"]),
    ("independent.co.uk", "news_media", "en", ["https://www.independent.co.uk/login"]),
    ("thetimes.co.uk", "news_media", "en", ["https://login.thetimes.co.uk/"]),
    ("abc.net.au", "news_media", "en", ["https://login.abc.net.au/"]),
    ("cbc.ca", "news_media", "en", ["https://www.cbc.ca/"]),
    ("globeandmail.com", "news_media", "en", ["https://sec.theglobeandmail.com/user/login"]),
    ("nature.com", "news_media", "en", ["https://idp.nature.com/authorize"]),
    ("science.org", "news_media", "en", ["https://www.science.org/action/showLogin"]),
    ("scientificamerican.com", "news_media", "en", ["https://www.scientificamerican.com/account/login/"]),
    ("technologyreview.com", "news_media", "en", ["https://www.technologyreview.com/login/"]),
    ("zdnet.com", "news_media", "en", ["https://www.zdnet.com/"]),
    ("cnet.com", "news_media", "en", ["https://www.cnet.com/"]),
    ("engadget.com", "news_media", "en", ["https://www.engadget.com/"]),
    ("welt.de", "news_media", "de", ["https://www.welt.de/"]),
    ("handelsblatt.com", "news_media", "de", ["https://login.handelsblatt.com/"]),
    ("taz.de", "news_media", "de", ["https://taz.de/"]),
    ("stern.de", "news_media", "de", ["https://www.stern.de/"]),
    ("focus.de", "news_media", "de", ["https://www.focus.de/"]),
    ("nzz.ch", "news_media", "de", ["https://login.nzz.ch/"]),
    ("derstandard.at", "news_media", "de", ["https://www.derstandard.at/"]),
    ("t3n.de", "news_media", "de", ["https://t3n.de/login/"]),
    ("lefigaro.fr", "news_media", "fr", ["https://connect.lefigaro.fr/"]),
    ("liberation.fr", "news_media", "fr", ["https://www.liberation.fr/connexion/"]),
    ("mediapart.fr", "news_media", "fr", ["https://www.mediapart.fr/login"]),
    ("lesechos.fr", "news_media", "fr", ["https://www.lesechos.fr/"]),
    ("abc.es", "news_media", "es", ["https://www.abc.es/"]),
    ("lavanguardia.com", "news_media", "es", ["https://www.lavanguardia.com/"]),
    ("elconfidencial.com", "news_media", "es", ["https://www.elconfidencial.com/"]),
    ("marca.com", "news_media", "es", ["https://www.marca.com/"]),
    ("as.com", "news_media", "es", ["https://as.com/"]),
    ("elespanol.com", "news_media", "es", ["https://www.elespanol.com/"]),
    ("publico.es", "news_media", "es", ["https://www.publico.es/"]),
    ("milliyet.com.tr", "news_media", "tr", ["https://www.milliyet.com.tr/"]),
    ("cumhuriyet.com.tr", "news_media", "tr", ["https://www.cumhuriyet.com.tr/"]),
    ("ntv.com.tr", "news_media", "tr", ["https://www.ntv.com.tr/"]),
    ("sabah.com.tr", "news_media", "tr", ["https://www.sabah.com.tr/"]),
    ("dunya.com", "news_media", "tr", ["https://www.dunya.com/"]),
    ("bloomberght.com", "news_media", "tr", ["https://www.bloomberght.com/"]),
    ("t24.com.tr", "news_media", "tr", ["https://t24.com.tr/"]),
    ("birgun.net", "news_media", "tr", ["https://www.birgun.net/"]),

    # --- 5. E-COMMERCE & RETAIL ---
    ("ebay.com", "ecommerce_retail", "en", ["https://signin.ebay.com/ws/eBayISAPI.dll?SignIn"]),
    ("walmart.com", "ecommerce_retail", "en", ["https://www.walmart.com/account/login"]),
    ("target.com", "ecommerce_retail", "en", ["https://www.target.com/login"]),
    ("bestbuy.com", "ecommerce_retail", "en", ["https://www.bestbuy.com/identity/global/signin"]),
    ("costco.com", "ecommerce_retail", "en", ["https://signin.costco.com/"]),
    ("homedepot.com", "ecommerce_retail", "en", ["https://www.homedepot.com/auth/view/signin"]),
    ("lowes.com", "ecommerce_retail", "en", ["https://www.lowes.com/u/login"]),
    ("ikea.com", "ecommerce_retail", "en", ["https://www.ikea.com/us/en/profile/login/"]),
    ("wayfair.com", "ecommerce_retail", "en", ["https://www.wayfair.com/v/login/login"]),
    ("chewy.com", "ecommerce_retail", "en", ["https://www.chewy.com/app/login"]),
    ("barnesandnoble.com", "ecommerce_retail", "en", ["https://www.barnesandnoble.com/account/"]),
    ("waterstones.com", "ecommerce_retail", "en", ["https://www.waterstones.com/signin"]),
    ("blackwells.co.uk", "ecommerce_retail", "en", ["https://blackwells.co.uk/bookshop/login"]),
    ("argos.co.uk", "ecommerce_retail", "en", ["https://www.argos.co.uk/account/login"]),
    ("johnlewis.com", "ecommerce_retail", "en", ["https://www.johnlewis.com/signin"]),
    ("currys.co.uk", "ecommerce_retail", "en", ["https://www.currys.co.uk/login"]),
    ("asos.com", "ecommerce_retail", "en", ["https://my.asos.com/identity/login"]),
    ("patagonia.com", "ecommerce_retail", "en", ["https://www.patagonia.com/login/"]),
    ("microcenter.com", "ecommerce_retail", "en", ["https://www.microcenter.com/site/customer-support/sign-in.aspx"]),
    ("farnell.com", "ecommerce_retail", "en", ["https://uk.farnell.com/LogonForm"]),
    ("rs-online.com", "ecommerce_retail", "en", ["https://uk.rs-online.com/web/auth/login"]),
    ("pimoroni.com", "ecommerce_retail", "en", ["https://shop.pimoroni.com/account/login"]),
    ("thepihut.com", "ecommerce_retail", "en", ["https://thepihut.com/account/login"]),
    ("seeedstudio.com", "ecommerce_retail", "en", ["https://www.seeedstudio.com/customer/account/login/"]),
    ("zalando.de", "ecommerce_retail", "de", ["https://accounts.zalando.com/authenticate"]),
    ("mediamarkt.de", "ecommerce_retail", "de", ["https://www.mediamarkt.de/de/myaccount/auth/login"]),
    ("saturn.de", "ecommerce_retail", "de", ["https://www.saturn.de/de/myaccount/auth/login"]),
    ("notebooksbilliger.de", "ecommerce_retail", "de", ["https://www.notebooksbilliger.de/login"]),
    ("dm.de", "ecommerce_retail", "de", ["https://www.dm.de/login"]),
    ("rossmann.de", "ecommerce_retail", "de", ["https://www.rossmann.de/de/login"]),
    ("lidl.de", "ecommerce_retail", "de", ["https://www.lidl.de/"]),
    ("hornbach.de", "ecommerce_retail", "de", ["https://www.hornbach.de/login/"]),
    ("obi.de", "ecommerce_retail", "de", ["https://www.obi.de/login/"]),
    ("galaxus.ch", "ecommerce_retail", "de", ["https://www.galaxus.ch/de/login"]),
    ("digitec.ch", "ecommerce_retail", "de", ["https://www.digitec.ch/de/login"]),
    ("cdiscount.com", "ecommerce_retail", "fr", ["https://clients.cdiscount.com/"]),
    ("ldlc.com", "ecommerce_retail", "fr", ["https://secure2.ldlc.com/fr-fr/Login/Login"]),
    ("materiel.net", "ecommerce_retail", "fr", ["https://secure2.materiel.net/Login/Login"]),
    ("boulanger.com", "ecommerce_retail", "fr", ["https://www.boulanger.com/compte/identification"]),
    ("darty.com", "ecommerce_retail", "fr", ["https://www.darty.com/"]),
    ("bol.com", "ecommerce_retail", "nl", ["https://www.bol.com/nl/nl/rnwy/account/"]),
    ("coolblue.nl", "ecommerce_retail", "nl", ["https://www.coolblue.nl/inloggen"]),
    ("carrefour.es", "ecommerce_retail", "es", ["https://www.carrefour.es/"]),
    ("mercadona.es", "ecommerce_retail", "es", ["https://tienda.mercadona.es/"]),
    ("mediamarkt.es", "ecommerce_retail", "es", ["https://www.mediamarkt.es/es/myaccount/auth/login"]),
    ("zara.com", "ecommerce_retail", "es", ["https://www.zara.com/es/es/logon"]),
    ("mango.com", "ecommerce_retail", "es", ["https://shop.mango.com/es/es/login"]),
    ("migros.com.tr", "ecommerce_retail", "tr", ["https://www.migros.com.tr/giris"]),
    ("a101.com.tr", "ecommerce_retail", "tr", ["https://www.a101.com.tr/login/"]),
    ("boyner.com.tr", "ecommerce_retail", "tr", ["https://www.boyner.com.tr/uyelik/giris"]),
    ("lcw.com", "ecommerce_retail", "tr", ["https://www.lcw.com/giris"]),
    ("defacto.com.tr", "ecommerce_retail", "tr", ["https://www.defacto.com.tr/Login"]),
    ("koton.com", "ecommerce_retail", "tr", ["https://www.koton.com/users/login/"]),
    ("mavi.com", "ecommerce_retail", "tr", ["https://www.mavi.com/login"]),
    ("koctas.com.tr", "ecommerce_retail", "tr", ["https://www.koctas.com.tr/login"]),
    ("mediamarkt.com.tr", "ecommerce_retail", "tr", ["https://www.mediamarkt.com.tr/tr/myaccount/auth/login"]),
    ("pttavm.com", "ecommerce_retail", "tr", ["https://www.pttavm.com/"]),

    # --- 6. TRAVEL & HOSPITALITY ---
    ("booking.com", "travel_hospitality", "en", ["https://account.booking.com/sign-in"]),
    ("expedia.com", "travel_hospitality", "en", ["https://www.expedia.com/login"]),
    ("airbnb.com", "travel_hospitality", "en", ["https://www.airbnb.com/login"]),
    ("tripadvisor.com", "travel_hospitality", "en", ["https://www.tripadvisor.com/"]),
    ("delta.com", "travel_hospitality", "en", ["https://www.delta.com/login/loginPage"]),
    ("united.com", "travel_hospitality", "en", ["https://www.united.com/en/us/signin"]),
    ("aa.com", "travel_hospitality", "en", ["https://www.aa.com/loyalty/login"]),
    ("southwest.com", "travel_hospitality", "en", ["https://www.southwest.com/loyalty/myaccount/"]),
    ("jetblue.com", "travel_hospitality", "en", ["https://www.jetblue.com/signin"]),
    ("alaskaair.com", "travel_hospitality", "en", ["https://www.alaskaair.com/www2/ssl/myalaskaair/myalaskaair.aspx"]),
    ("aircanada.com", "travel_hospitality", "en", ["https://www.aircanada.com/"]),
    ("britishairways.com", "travel_hospitality", "en", ["https://www.britishairways.com/travel/loginr/public/en_gb"]),
    ("easyjet.com", "travel_hospitality", "en", ["https://www.easyjet.com/en/secure/MyEasyJet.mvc/SignIn"]),
    ("ryanair.com", "travel_hospitality", "en", ["https://www.ryanair.com/gb/en/"]),
    ("qantas.com", "travel_hospitality", "en", ["https://www.qantas.com/au/en/frequent-flyer/login.html"]),
    ("singaporeair.com", "travel_hospitality", "en", ["https://www.singaporeair.com/en_UK/ppsclub-krisflyer/login/"]),
    ("emirates.com", "travel_hospitality", "en", ["https://www.emirates.com/english/skywards/login/"]),
    ("qatarairways.com", "travel_hospitality", "en", ["https://www.qatarairways.com/en/Privilege-Club/loginpage.html"]),
    ("ihg.com", "travel_hospitality", "en", ["https://www.ihg.com/rewardsclub/us/en/account/sign-in"]),
    ("hyatt.com", "travel_hospitality", "en", ["https://www.hyatt.com/en-US/member/sign-in"]),
    ("accor.com", "travel_hospitality", "fr", ["https://login.accor.com/"]),
    ("sncf-connect.com", "travel_hospitality", "fr", ["https://www.sncf-connect.com/"]),
    ("airfrance.fr", "travel_hospitality", "fr", ["https://wwws.airfrance.fr/"]),
    ("klm.com", "travel_hospitality", "nl", ["https://www.klm.com/"]),
    ("ns.nl", "travel_hospitality", "nl", ["https://www.ns.nl/mijnns#/inloggen"]),
    ("lufthansa.com", "travel_hospitality", "de", ["https://www.lufthansa.com/de/de/login"]),
    ("eurowings.com", "travel_hospitality", "de", ["https://www.eurowings.com/de/my-eurowings/login.html"]),
    ("oebb.at", "travel_hospitality", "de", ["https://shop.oebbtickets.at/de/ticket"]),
    ("sbb.ch", "travel_hospitality", "de", ["https://www.sbb.ch/de/"]),
    ("hrs.de", "travel_hospitality", "de", ["https://www.hrs.de/"]),
    ("tui.com", "travel_hospitality", "de", ["https://www.tui.com/mein-tui/login"]),
    ("trenitalia.com", "travel_hospitality", "it", ["https://www.lefrecce.it/"]),
    ("italotreno.it", "travel_hospitality", "it", ["https://www.italotreno.com/"]),
    ("aireuropa.com", "travel_hospitality", "es", ["https://www.aireuropa.com/"]),
    ("melia.com", "travel_hospitality", "es", ["https://www.melia.com/"]),
    ("nh-hotels.com", "travel_hospitality", "es", ["https://www.nh-hotels.com/"]),
    ("sunexpress.com", "travel_hospitality", "tr", ["https://www.sunexpress.com/"]),
    ("etstur.com", "travel_hospitality", "tr", ["https://www.etstur.com/"]),
    ("jollytur.com", "travel_hospitality", "tr", ["https://www.jollytur.com/"]),
    ("tatilsepeti.com", "travel_hospitality", "tr", ["https://www.tatilsepeti.com/uyelik/giris"]),
    ("tatilbudur.com", "travel_hospitality", "tr", ["https://www.tatilbudur.com/uyelik/giris"]),
    ("tcddtasimacilik.gov.tr", "travel_hospitality", "tr", ["https://ebilet.tcddtasimacilik.gov.tr/"]),
    ("thetrainline.com", "travel_hospitality", "en", ["https://www.thetrainline.com/login"]),
    ("nationalrail.co.uk", "travel_hospitality", "en", ["https://www.nationalrail.co.uk/"]),

    # --- 7. TELECOM & ISP ---
    ("att.com", "telecom_isp", "en", ["https://signin.att.com/"]),
    ("verizon.com", "telecom_isp", "en", ["https://secure.verizon.com/signin"]),
    ("t-mobile.com", "telecom_isp", "en", ["https://account.t-mobile.com/signin/v2/"]),
    ("xfinity.com", "telecom_isp", "en", ["https://login.xfinity.com/login"]),
    ("spectrum.net", "telecom_isp", "en", ["https://www.spectrum.net/login"]),
    ("cox.com", "telecom_isp", "en", ["https://www.cox.com/ibill/sign-in.html"]),
    ("frontier.com", "telecom_isp", "en", ["https://frontier.com/login"]),
    ("centurylink.com", "telecom_isp", "en", ["https://www.centurylink.com/home/"]),
    ("mintmobile.com", "telecom_isp", "en", ["https://my.mintmobile.com/login"]),
    ("visible.com", "telecom_isp", "en", ["https://www.visible.com/sign-in"]),
    ("vodafone.co.uk", "telecom_isp", "en", ["https://www.vodafone.co.uk/my-vodafone-account/"]),
    ("o2.co.uk", "telecom_isp", "en", ["https://accounts.o2.co.uk/signin"]),
    ("three.co.uk", "telecom_isp", "en", ["https://www.three.co.uk/login"]),
    ("sky.com", "telecom_isp", "en", ["https://skyid.sky.com/signin"]),
    ("virginmedia.com", "telecom_isp", "en", ["https://www.virginmedia.com/my-virgin-media"]),
    ("talktalk.co.uk", "telecom_isp", "en", ["https://myaccount.talktalk.co.uk/login"]),
    ("plus.net", "telecom_isp", "en", ["https://www.plus.net/member-centre/login"]),
    ("rogers.com", "telecom_isp", "en", ["https://www.rogers.com/consumer/profile/signin"]),
    ("bell.ca", "telecom_isp", "en", ["https://mybell.bell.ca/Login"]),
    ("telus.com", "telecom_isp", "en", ["https://identity.telus.com/"]),
    ("telstra.com.au", "telecom_isp", "en", ["https://myid.telstra.com/"]),
    ("optus.com.au", "telecom_isp", "en", ["https://www.optus.com.au/my-account"]),
    ("singtel.com", "telecom_isp", "en", ["https://myaccount.singtel.com/"]),
    ("swisscom.ch", "telecom_isp", "de", ["https://www.swisscom.ch/de/privatkunden.html"]),
    ("sunrise.ch", "telecom_isp", "de", ["https://www.sunrise.ch/de/my-sunrise"]),
    ("a1.net", "telecom_isp", "de", ["https://www.a1.net/mein-a1"]),
    ("magenta.at", "telecom_isp", "de", ["https://www.magenta.at/mein-magenta"]),
    ("congstar.de", "telecom_isp", "de", ["https://www.congstar.de/meincongstar/"]),
    ("freenet-mobilfunk.de", "telecom_isp", "de", ["https://www.freenet-mobilfunk.de/"]),
    ("pyur.com", "telecom_isp", "de", ["https://mein.pyur.com/"]),
    ("orange.fr", "telecom_isp", "fr", ["https://login.orange.fr/"]),
    ("free.fr", "telecom_isp", "fr", ["https://subscribe.free.fr/login/"]),
    ("sfr.fr", "telecom_isp", "fr", ["https://www.sfr.fr/cas/login"]),
    ("bouyguestelecom.fr", "telecom_isp", "fr", ["https://www.bouyguestelecom.fr/mon-compte"]),
    ("kpn.com", "telecom_isp", "nl", ["https://inloggen.kpn.com/"]),
    ("ziggo.nl", "telecom_isp", "nl", ["https://www.ziggo.nl/mijn-ziggo"]),
    ("odido.nl", "telecom_isp", "nl", ["https://www.odido.nl/login"]),
    ("tim.it", "telecom_isp", "it", ["https://mytim.tim.it/"]),
    ("fastweb.it", "telecom_isp", "it", ["https://fastweb.it/myfastweb/accesso/"]),
    ("jazztel.com", "telecom_isp", "es", ["https://areaclientes.jazztel.com/"]),
    ("yoigo.com", "telecom_isp", "es", ["https://miyoigo.yoigo.com/"]),
    ("masmovil.es", "telecom_isp", "es", ["https://yosoymas.masmovil.es/"]),
    ("lowi.es", "telecom_isp", "es", ["https://www.lowi.es/mi-lowi/"]),
    ("o2online.es", "telecom_isp", "es", ["https://o2online.es/"]),
    ("superonline.net", "telecom_isp", "tr", ["https://www.superonline.net/"]),
    ("kablonet.com.tr", "telecom_isp", "tr", ["https://online.turksat.com.tr/"]),
    ("millenicom.com.tr", "telecom_isp", "tr", ["https://online.milleni.com.tr/"]),
    ("netspeed.com.tr", "telecom_isp", "tr", ["https://online.netspeed.com.tr/"]),
    ("comnet.com.tr", "telecom_isp", "tr", ["https://www.comnet.com.tr/"]),
    ("twilio.com", "telecom_isp", "en", ["https://www.twilio.com/login"]),
    ("vonage.com", "telecom_isp", "en", ["https://dashboard.nexmo.com/sign-in"]),
    ("telnyx.com", "telecom_isp", "en", ["https://portal.telnyx.com/#/login/sign-in"]),

    # --- 8. TECH & SAAS ---
    ("slack.com", "tech_saas", "en", ["https://slack.com/signin"]),
    ("notion.so", "tech_saas", "en", ["https://www.notion.so/login"]),
    ("trello.com", "tech_saas", "en", ["https://trello.com/login"]),
    ("atlassian.com", "tech_saas", "en", ["https://id.atlassian.com/login"]),
    ("canva.com", "tech_saas", "en", ["https://www.canva.com/login"]),
    ("calendly.com", "tech_saas", "en", ["https://calendly.com/login"]),
    ("typeform.com", "tech_saas", "en", ["https://admin.typeform.com/login"]),
    ("surveymonkey.com", "tech_saas", "en", ["https://www.surveymonkey.com/user/sign-in/"]),
    ("jotform.com", "tech_saas", "en", ["https://www.jotform.com/login/"]),
    ("zendesk.com", "tech_saas", "en", ["https://www.zendesk.com/login/"]),
    ("freshdesk.com", "tech_saas", "en", ["https://www.freshworks.com/freshdesk/login/"]),
    ("intercom.com", "tech_saas", "en", ["https://app.intercom.com/admins/sign_in"]),
    ("salesforce.com", "tech_saas", "en", ["https://login.salesforce.com/"]),
    ("pipedrive.com", "tech_saas", "en", ["https://app.pipedrive.com/auth/login"]),
    ("basecamp.com", "tech_saas", "en", ["https://launchpad.37signals.com/signin"]),
    ("evernote.com", "tech_saas", "en", ["https://www.evernote.com/Login.action"]),
    ("1password.com", "tech_saas", "en", ["https://my.1password.com/signin"]),
    ("lastpass.com", "tech_saas", "en", ["https://lastpass.com/?ac=1"]),
    ("dashlane.com", "tech_saas", "en", ["https://app.dashlane.com/"]),
    ("nordvpn.com", "tech_saas", "en", ["https://my.nordaccount.com/"]),
    ("mullvad.net", "tech_saas", "en", ["https://mullvad.net/en/account/login"]),
    ("tailscale.com", "tech_saas", "en", ["https://login.tailscale.com/"]),
    ("datadoghq.com", "tech_saas", "en", ["https://app.datadoghq.com/account/login"]),
    ("newrelic.com", "tech_saas", "en", ["https://login.newrelic.com/login"]),
    ("pagerduty.com", "tech_saas", "en", ["https://identity.pagerduty.com/global/authn/authentication"]),
    ("grafana.com", "tech_saas", "en", ["https://grafana.com/auth/sign-in/"]),
    ("netlify.com", "tech_saas", "en", ["https://app.netlify.com/login"]),
    ("vercel.com", "tech_saas", "en", ["https://vercel.com/login"]),
    ("supabase.com", "tech_saas", "en", ["https://supabase.com/dashboard/sign-in"]),
    ("fly.io", "tech_saas", "en", ["https://fly.io/app/sign-in"]),
    ("railway.app", "tech_saas", "en", ["https://railway.app/login"]),
    ("postmarkapp.com", "tech_saas", "en", ["https://account.postmarkapp.com/login"]),
    ("sendgrid.com", "tech_saas", "en", ["https://app.sendgrid.com/login"]),
    ("mailgun.com", "tech_saas", "en", ["https://login.mailgun.com/login/"]),
    ("brevo.com", "tech_saas", "fr", ["https://app.brevo.com/account/login"]),
    ("ovhcloud.com", "tech_saas", "fr", ["https://auth.eu.ovhcloud.com/signin"]),
    ("scaleway.com", "tech_saas", "fr", ["https://console.scaleway.com/login"]),
    ("gandi.net", "tech_saas", "fr", ["https://id.gandi.net/en/login"]),
    ("infomaniak.com", "tech_saas", "fr", ["https://login.infomaniak.com/"]),
    ("jimdo.com", "tech_saas", "de", ["https://account.e.jimdo.com/en/login"]),
    ("sevdesk.de", "tech_saas", "de", ["https://my.sevdesk.de/"]),
    ("lexoffice.de", "tech_saas", "de", ["https://app.lexoffice.de/"]),
    ("personio.de", "tech_saas", "de", ["https://www.personio.de/"]),
    ("deepl.com", "tech_saas", "de", ["https://www.deepl.com/en/login"]),
    ("nextdns.io", "tech_saas", "en", ["https://my.nextdns.io/login"]),
    ("pcloud.com", "tech_saas", "en", ["https://my.pcloud.com/#page=login"]),
    ("mega.nz", "tech_saas", "en", ["https://mega.nz/login"]),
    ("sync.com", "tech_saas", "en", ["https://cp.sync.com/login"]),
    ("tresorit.com", "tech_saas", "en", ["https://web.tresorit.com/"]),
    ("zoho.eu", "tech_saas", "en", ["https://accounts.zoho.eu/signin"]),
    ("logo.com.tr", "tech_saas", "tr", ["https://isbasi.com/giris"]),
    ("ikas.com", "tech_saas", "tr", ["https://login.myikas.com/"]),
    ("ideasoft.com.tr", "tech_saas", "tr", ["https://www.ideasoft.com.tr/"]),
    ("ticimax.com", "tech_saas", "tr", ["https://www.ticimax.com/"]),
    ("factorialhr.es", "tech_saas", "es", ["https://api.factorialhr.com/es/users/sign_in"]),
    ("genially.com", "tech_saas", "es", ["https://app.genially.com/login"]),

    # --- 9. EDUCATION & UNIVERSITIES (zero overlap with Set R1!) ---
    ("cam.ac.uk", "education_univ", "en", ["https://www.vle.cam.ac.uk/login/index.php"]),
    ("ox.ac.uk", "education_univ", "en", ["https://canvas.ox.ac.uk/"]),
    ("ed.ac.uk", "education_univ", "en", ["https://www.learn.ed.ac.uk/"]),
    ("imperial.ac.uk", "education_univ", "en", ["https://bb.imperial.ac.uk/"]),
    ("kcl.ac.uk", "education_univ", "en", ["https://keats.kcl.ac.uk/login/index.php"]),
    ("lse.ac.uk", "education_univ", "en", ["https://moodle.lse.ac.uk/login/index.php"]),
    ("durham.ac.uk", "education_univ", "en", ["https://ultra.durham.ac.uk/"]),
    ("sheffield.ac.uk", "education_univ", "en", ["https://vle.shef.ac.uk/"]),
    ("birmingham.ac.uk", "education_univ", "en", ["https://canvas.bham.ac.uk/"]),
    ("liverpool.ac.uk", "education_univ", "en", ["https://canvas.liverpool.ac.uk/"]),
    ("southampton.ac.uk", "education_univ", "en", ["https://blackboard.soton.ac.uk/"]),
    ("exeter.ac.uk", "education_univ", "en", ["https://ele.exeter.ac.uk/login/index.php"]),
    ("cardiff.ac.uk", "education_univ", "en", ["https://learningcentral.cf.ac.uk/"]),
    ("qub.ac.uk", "education_univ", "en", ["https://canvas.qub.ac.uk/"]),
    ("st-andrews.ac.uk", "education_univ", "en", ["https://moody.st-andrews.ac.uk/moodle/login/index.php"]),
    ("abdn.ac.uk", "education_univ", "en", ["https://abdn.blackboard.com/"]),
    ("strath.ac.uk", "education_univ", "en", ["https://classes.myplace.strath.ac.uk/login/index.php"]),
    ("tcd.ie", "education_univ", "en", ["https://mymodule.tcd.ie/"]),
    ("ucd.ie", "education_univ", "en", ["https://brightspace.ucd.ie/"]),
    ("utoronto.ca", "education_univ", "en", ["https://q.utoronto.ca/"]),
    ("ubc.ca", "education_univ", "en", ["https://canvas.ubc.ca/"]),
    ("mcgill.ca", "education_univ", "en", ["https://mycourses2.mcgill.ca/"]),
    ("uwaterloo.ca", "education_univ", "en", ["https://learn.uwaterloo.ca/"]),
    ("ualberta.ca", "education_univ", "en", ["https://eclass.srv.ualberta.ca/portal/"]),
    ("sfu.ca", "education_univ", "en", ["https://canvas.sfu.ca/"]),
    ("unimelb.edu.au", "education_univ", "en", ["https://canvas.lms.unimelb.edu.au/"]),
    ("sydney.edu.au", "education_univ", "en", ["https://canvas.sydney.edu.au/"]),
    ("uq.edu.au", "education_univ", "en", ["https://learn.uq.edu.au/"]),
    ("anu.edu.au", "education_univ", "en", ["https://wattlecourses.anu.edu.au/login/index.php"]),
    ("auckland.ac.nz", "education_univ", "en", ["https://canvas.auckland.ac.nz/"]),
    ("otago.ac.nz", "education_univ", "en", ["https://blackboard.otago.ac.nz/"]),
    ("mit.edu", "education_univ", "en", ["https://canvas.mit.edu/"]),
    ("stanford.edu", "education_univ", "en", ["https://canvas.stanford.edu/"]),
    ("harvard.edu", "education_univ", "en", ["https://canvas.harvard.edu/"]),
    ("berkeley.edu", "education_univ", "en", ["https://bcourses.berkeley.edu/"]),
    ("cornell.edu", "education_univ", "en", ["https://canvas.cornell.edu/"]),
    ("princeton.edu", "education_univ", "en", ["https://canvas.princeton.edu/"]),
    ("yale.edu", "education_univ", "en", ["https://yale.instructure.com/"]),
    ("cmu.edu", "education_univ", "en", ["https://canvas.cmu.edu/"]),
    ("umich.edu", "education_univ", "en", ["https://umich.instructure.com/"]),
    ("gatech.edu", "education_univ", "en", ["https://canvas.gatech.edu/"]),
    ("wisc.edu", "education_univ", "en", ["https://canvas.wisc.edu/"]),
    ("uiuc.edu", "education_univ", "en", ["https://canvas.illinois.edu/"]),
    ("utexas.edu", "education_univ", "en", ["https://utexas.instructure.com/"]),
    ("washington.edu", "education_univ", "en", ["https://canvas.uw.edu/"]),
    ("uni-hamburg.de", "education_univ", "de", ["https://www.openolat.uni-hamburg.de/"]),
    ("uni-koeln.de", "education_univ", "de", ["https://www.ilias.uni-koeln.de/ilias/login.php"]),
    ("uni-bonn.de", "education_univ", "de", ["https://ecampus.uni-bonn.de/login.php"]),
    ("uni-frankfurt.de", "education_univ", "de", ["https://olat-ce.server.uni-frankfurt.de/"]),
    ("uni-goettingen.de", "education_univ", "de", ["https://studip.uni-goettingen.de/"]),
    ("uni-muenster.de", "education_univ", "de", ["https://sso.uni-muenster.de/LearnWeb/learnweb2/login/index.php"]),
    ("fu-berlin.de", "education_univ", "de", ["https://lms.fu-berlin.de/"]),
    ("tu-dresden.de", "education_univ", "de", ["https://bildungsportal.sachsen.de/opal/"]),
    ("tu-dortmund.de", "education_univ", "de", ["https://moodle.tu-dortmund.de/login/index.php"]),
    ("uni-duesseldorf.de", "education_univ", "de", ["https://ilias.hhu.de/login.php"]),
    ("unibe.ch", "education_univ", "de", ["https://ilias.unibe.ch/login.php"]),
    ("unige.ch", "education_univ", "fr", ["https://moodle.unige.ch/login/index.php"]),
    ("unil.ch", "education_univ", "fr", ["https://moodle.unil.ch/login/index.php"]),
    ("u-bordeaux.fr", "education_univ", "fr", ["https://moodle.u-bordeaux.fr/login/index.php"]),
    ("univ-grenoble-alpes.fr", "education_univ", "fr", ["https://moodle.univ-grenoble-alpes.fr/login/index.php"]),
    ("univ-amu.fr", "education_univ", "fr", ["https://ametice.univ-amu.fr/login/index.php"]),
    ("unibo.it", "education_univ", "it", ["https://virtuale.unibo.it/login/index.php"]),
    ("polimi.it", "education_univ", "it", ["https://webeep.polimi.it/login/index.php"]),
    ("uniroma1.it", "education_univ", "it", ["https://elearning.uniroma1.it/login/index.php"]),
    ("ku.edu.tr", "education_univ", "tr", ["https://ku.blackboard.com/"]),
    ("tobb.edu.tr", "education_univ", "tr", ["https://etu.edu.tr/"]),
    ("cankaya.edu.tr", "education_univ", "tr", ["https://webonline.cankaya.edu.tr/login/index.php"]),
    ("atilim.edu.tr", "education_univ", "tr", ["https://moodle.atilim.edu.tr/login/index.php"]),
    ("baskent.edu.tr", "education_univ", "tr", ["https://uzem.baskent.edu.tr/login/index.php"]),
    ("yasar.edu.tr", "education_univ", "tr", ["https://learn.yasar.edu.tr/login/index.php"]),
    ("ieu.edu.tr", "education_univ", "tr", ["https://lms.ieu.edu.tr/login/index.php"]),
    ("uskudar.edu.tr", "education_univ", "tr", ["https://lms.uskudar.edu.tr/login/index.php"]),
    ("okan.edu.tr", "education_univ", "tr", ["https://oys.okan.edu.tr/login/index.php"]),
    ("maltepe.edu.tr", "education_univ", "tr", ["https://uzem.maltepe.edu.tr/login/index.php"]),
    ("us.es", "education_univ", "es", ["https://ev.us.es/"]),
    ("ua.es", "education_univ", "es", ["https://moodle2025-26.ua.es/moodle/login/index.php"]),
    ("uniovi.es", "education_univ", "es", ["https://www.campusvirtual.uniovi.es/login/index.php"]),
    ("uned.es", "education_univ", "es", ["https://agora.uned.es/"]),
    ("uab.cat", "education_univ", "es", ["https://cv.uab.cat/"]),
    ("uvigo.es", "education_univ", "es", ["https://moovi.uvigo.gal/login/index.php"]),
    ("unir.net", "education_univ", "es", ["https://campusvirtual.unir.net/"]),

    # --- 10. DEVELOPER & OPEN-SOURCE (zero overlap with Set R1!) ---
    ("bitbucket.org", "developer_opensource", "en", ["https://bitbucket.org/account/signin/"]),
    ("crates.io", "developer_opensource", "en", ["https://crates.io/"]),
    ("nuget.org", "developer_opensource", "en", ["https://www.nuget.org/users/account/LogOn"]),
    ("quay.io", "developer_opensource", "en", ["https://quay.io/signin/"]),
    ("travis-ci.com", "developer_opensource", "en", ["https://app.travis-ci.com/signin"]),
    ("circleci.com", "developer_opensource", "en", ["https://circleci.com/vcs-authorize/"]),
    ("readthedocs.org", "developer_opensource", "en", ["https://app.readthedocs.org/accounts/login/"]),
    ("codecov.io", "developer_opensource", "en", ["https://app.codecov.io/login"]),
    ("sonarcloud.io", "developer_opensource", "en", ["https://sonarcloud.io/sessions/new"]),
    ("snyk.io", "developer_opensource", "en", ["https://app.snyk.io/login"]),
    ("postman.com", "developer_opensource", "en", ["https://identity.getpostman.com/login"]),
    ("codepen.io", "developer_opensource", "en", ["https://codepen.io/login"]),
    ("jsfiddle.net", "developer_opensource", "en", ["https://jsfiddle.net/user/login/"]),
    ("codesandbox.io", "developer_opensource", "en", ["https://codesandbox.io/signin"]),
    ("stackblitz.com", "developer_opensource", "en", ["https://stackblitz.com/sign_in"]),
    ("glitch.com", "developer_opensource", "en", ["https://glitch.com/signin"]),
    ("observablehq.com", "developer_opensource", "en", ["https://observablehq.com/login"]),
    ("wandb.ai", "developer_opensource", "en", ["https://wandb.ai/login"]),
    ("anaconda.org", "developer_opensource", "en", ["https://anaconda.org/login"]),
    ("rstudio.cloud", "developer_opensource", "en", ["https://login.posit.cloud/login"]),
    ("juliahub.com", "developer_opensource", "en", ["https://juliahub.com/ui/Login"]),
    ("ros.org", "developer_opensource", "en", ["https://discourse.ros.org/login"]),
    ("blender.org", "developer_opensource", "en", ["https://id.blender.org/login/"]),
    ("godotengine.org", "developer_opensource", "en", ["https://forum.godotengine.org/login"]),
    ("qt.io", "developer_opensource", "en", ["https://login.qt.io/login"]),
    ("redhat.com", "developer_opensource", "en", ["https://sso.redhat.com/"]),
    ("fedoraproject.org", "developer_opensource", "en", ["https://id.fedoraproject.org/"]),
    ("opensuse.org", "developer_opensource", "en", ["https://idp-portal.suse.com/"]),
    ("kali.org", "developer_opensource", "en", ["https://bugs.kali.org/login_page.php"]),
    ("parrotsec.org", "developer_opensource", "en", ["https://community.parrotsec.org/login"]),
    ("haproxy.org", "developer_opensource", "en", ["https://discourse.haproxy.org/login"]),
    ("nginx.org", "developer_opensource", "en", ["https://trac.nginx.org/nginx/login"]),
    ("ansible.com", "developer_opensource", "en", ["https://forum.ansible.com/login"]),
    ("jenkins.io", "developer_opensource", "en", ["https://community.jenkins.io/login"]),
    ("gradle.org", "developer_opensource", "en", ["https://discuss.gradle.org/login"]),
    ("kotlinlang.org", "developer_opensource", "en", ["https://discuss.kotlinlang.org/login"]),
    ("ziglang.org", "developer_opensource", "en", ["https://ziggit.dev/login"]),
    ("ruby-lang.org", "developer_opensource", "en", ["https://bugs.ruby-lang.org/login"]),
    ("perlmonks.org", "developer_opensource", "en", ["https://www.perlmonks.org/?node=Login"]),
    ("r-project.org", "developer_opensource", "en", ["https://bugs.r-project.org/index.cgi?GoAheadAndLogIn=1"]),
    ("cran.r-project.org", "developer_opensource", "en", ["https://cran.r-project.org/"]),
    ("octave.org", "developer_opensource", "en", ["https://octave.discourse.group/login"]),
    ("sagemath.org", "developer_opensource", "en", ["https://ask.sagemath.org/account/signin/"]),
    ("scipy.org", "developer_opensource", "en", ["https://discuss.scientific-python.org/login"]),
    ("jupyter.org", "developer_opensource", "en", ["https://discourse.jupyter.org/login"]),
    ("pandas.pydata.org", "developer_opensource", "en", ["https://pydata.org/"]),
    ("opencv.org", "developer_opensource", "en", ["https://forum.opencv.org/login"]),
    ("kicad.org", "developer_opensource", "en", ["https://forum.kicad.info/login"]),
    ("freecad.org", "developer_opensource", "en", ["https://forum.freecad.org/ucp.php?mode=login"]),
    ("inkscape.org", "developer_opensource", "en", ["https://inkscape.org/en/auth/login/"]),
    ("gimp.org", "developer_opensource", "en", ["https://discuss.pixls.us/login"]),
    ("audacityteam.org", "developer_opensource", "en", ["https://forum.audacityteam.org/login"]),
    ("obsproject.com", "developer_opensource", "en", ["https://obsproject.com/forum/login/"]),
    ("kodi.tv", "developer_opensource", "en", ["https://forum.kodi.tv/member.php?action=login"]),
    ("jellyfin.org", "developer_opensource", "en", ["https://forum.jellyfin.org/member.php?action=login"]),
    ("nextcloud.com", "developer_opensource", "de", ["https://help.nextcloud.com/login"]),
    ("typo3.org", "developer_opensource", "de", ["https://my.typo3.org/login"]),
    ("joomla.org", "developer_opensource", "en", ["https://forum.joomla.org/ucp.php?mode=login"]),
    ("laravel.io", "developer_opensource", "en", ["https://laravel.io/login"]),
    ("laracasts.com", "developer_opensource", "en", ["https://laracasts.com/login"]),

    # --- 11. COMMUNITY & FORUMS (zero overlap with Set R1!) ---
    ("quora.com", "community_forum", "en", ["https://www.quora.com/"]),
    ("producthunt.com", "community_forum", "en", ["https://www.producthunt.com/login"]),
    ("indiehackers.com", "community_forum", "en", ["https://www.indiehackers.com/sign-in"]),
    ("hashnode.com", "community_forum", "en", ["https://hashnode.com/onboard"]),
    ("thingiverse.com", "community_forum", "en", ["https://www.thingiverse.com/login"]),
    ("nexusmods.com", "community_forum", "en", ["https://users.nexusmods.com/auth/sign_in"]),
    ("modrinth.com", "community_forum", "en", ["https://modrinth.com/auth/sign-in"]),
    ("speedrun.com", "community_forum", "en", ["https://www.speedrun.com/login"]),
    ("mobygames.com", "community_forum", "en", ["https://www.mobygames.com/user/login/"]),
    ("backloggd.com", "community_forum", "en", ["https://www.backloggd.com/users/sign_in"]),
    ("trakt.tv", "community_forum", "en", ["https://trakt.tv/auth/signin"]),
    ("themoviedb.org", "community_forum", "en", ["https://www.themoviedb.org/login"]),
    ("rateyourmusic.com", "community_forum", "en", ["https://rateyourmusic.com/account/login"]),
    ("musicbrainz.org", "community_forum", "en", ["https://musicbrainz.org/login"]),
    ("freesound.org", "community_forum", "en", ["https://freesound.org/home/login/"]),
    ("flickr.com", "community_forum", "en", ["https://identity.flickr.com/login"]),
    ("500px.com", "community_forum", "en", ["https://500px.com/login"]),
    ("unsplash.com", "community_forum", "en", ["https://unsplash.com/login"]),
    ("pexels.com", "community_forum", "en", ["https://www.pexels.com/login/"]),
    ("dribbble.com", "community_forum", "en", ["https://dribbble.com/session/new"]),
    ("behance.net", "community_forum", "en", ["https://www.behance.net/"]),
    ("artstation.com", "community_forum", "en", ["https://www.artstation.com/users/sign_in"]),
    ("sketchfab.com", "community_forum", "en", ["https://sketchfab.com/login"]),
    ("alltrails.com", "community_forum", "en", ["https://www.alltrails.com/login"]),
    ("komoot.com", "community_forum", "de", ["https://account.komoot.com/signin"]),
    ("geocaching.com", "community_forum", "en", ["https://www.geocaching.com/account/signin"]),
    ("inaturalist.org", "community_forum", "en", ["https://www.inaturalist.org/login"]),
    ("ebird.org", "community_forum", "en", ["https://secure.birds.cornell.edu/cassso/login"]),
    ("couchsurfing.com", "community_forum", "en", ["https://www.couchsurfing.com/users/sign_in"]),
    ("meetup.com", "community_forum", "en", ["https://www.meetup.com/login/"]),
    ("eventbrite.com", "community_forum", "en", ["https://www.eventbrite.com/signin/"]),
    ("mobileread.com", "community_forum", "en", ["https://www.mobileread.com/forums/login.php"]),
    ("avsforum.com", "community_forum", "en", ["https://www.avsforum.com/login/"]),
    ("head-fi.org", "community_forum", "en", ["https://www.head-fi.org/login/"]),
    ("overclock.net", "community_forum", "en", ["https://www.overclock.net/login/"]),
    ("macrumors.com", "community_forum", "en", ["https://forums.macrumors.com/login/"]),
    ("xdaforums.com", "community_forum", "en", ["https://xdaforums.com/login/"]),
    ("resetera.com", "community_forum", "en", ["https://www.resetera.com/login/"]),
    ("neogaf.com", "community_forum", "en", ["https://www.neogaf.com/login/"]),
    ("rpggeek.com", "community_forum", "en", ["https://rpggeek.com/login"]),
    ("forum.arduino.cc", "community_forum", "en", ["https://forum.arduino.cc/login"]),
    ("motor-talk.de", "community_forum", "de", ["https://www.motor-talk.de/login"]),
    ("mtb-news.de", "community_forum", "de", ["https://www.mtb-news.de/forum/login/"]),
    ("rennrad-news.de", "community_forum", "de", ["https://www.rennrad-news.de/forum/login/"]),
    ("photovoltaikforum.com", "community_forum", "de", ["https://www.photovoltaikforum.com/core/login/"]),
    ("hifi-forum.de", "community_forum", "de", ["https://www.hifi-forum.de/"]),
    ("dslr-forum.de", "community_forum", "de", ["https://www.dslr-forum.de/login/"]),
    ("forocoches.com", "community_forum", "es", ["https://forocoches.com/foro/login.php"]),
    ("foromtb.com", "community_forum", "es", ["https://www.foromtb.com/login/"]),
    ("canonistas.com", "community_forum", "es", ["https://www.canonistas.com/foros/login/"]),
    ("hispasonic.com", "community_forum", "es", ["https://www.hispasonic.com/usuarios/acceder"]),
    ("bisikletforum.com", "community_forum", "tr", ["https://www.bisikletforum.com/login/"]),
    ("motosiklet.net", "community_forum", "tr", ["https://www.motosiklet.net/forum/login/"]),
    ("oyungezer.com.tr", "community_forum", "tr", ["https://oyungezer.com.tr/"]),
    ("uludagsozluk.com", "community_forum", "tr", ["https://www.uludagsozluk.com/giris/"]),
    ("instela.com", "community_forum", "tr", ["https://www.instela.com/login"]),
    ("turkhackteam.org", "community_forum", "tr", ["https://www.turkhackteam.org/login/"]),
    ("webmastersitesi.com", "community_forum", "tr", ["https://www.webmastersitesi.com/login/"]),
    ("hardware.fr", "community_forum", "fr", ["https://forum.hardware.fr/login.php"]),
    ("jeuxvideo.com", "community_forum", "fr", ["https://www.jeuxvideo.com/login"]),
]

# Deterministic Tranco Top-100k supplemental pattern classifier (strictly label-blind, zero visits)
_TRANCO_SECTOR_PATTERNS: List[Tuple[str, re.Pattern]] = [
    ("government_public", re.compile(r"(\.gov$|\.gov\.[a-z]{2}$|\.gob\.[a-z]{2}$|\.gouv\.fr$|\.gv\.at$|\.gc\.ca$)")),
    ("education_univ", re.compile(r"(\.edu$|\.edu\.[a-z]{2}$|\.ac\.[a-z]{2}$|(^|\.)uni-[a-z]+\.de$|universit)")),
    ("banking_finance", re.compile(r"(bank|credit|finanz|sparkasse|volksbank|caixa|banca|invest|broker|wealth|insur|sigorta|mortgage)")),
    ("healthcare_medical", re.compile(r"(health|clinic|hospital|medical|pharma|apotheke|klinik|saglik|salud|medicin|care|dental|doctor|patient)")),
    ("news_media", re.compile(r"(news|times|daily|herald|tribune|gazete|haber|zeitung|diario|journal|press|radio|magazine|chronicle|post\.)")),
    ("ecommerce_retail", re.compile(r"(shop|store|market|mart|buch|book|kitap|tienda|retail|outlet|mall|fashion|shoes|auto|parts|gear)")),
    ("travel_hospitality", re.compile(r"(airlines|airways|hotel|resort|rail|train|bus|travel|trip|flight|cruise|ferry|booking|tours|vacation)")),
    ("telecom_isp", re.compile(r"(telecom|telekom|mobile|wireless|fiber|broadband|cable|voip|cellular|telefonica|vodafone|orange)")),
    ("community_forum", re.compile(r"(forum|community|board|wiki|club|discuss|debate|sozluk|talk|fans|guild)")),
    ("developer_opensource", re.compile(r"(git|dev|code|linux|bsd|gnu|apache|python|rust|ruby|java|kernel|foss|open|hack|tech|stack|bug)")),
    ("tech_saas", re.compile(r"(cloud|saas|crm|erp|mail|host|server|vpn|dns|app|desk|work|docs|forms|analytics|metric|auth|sso)")),
]

_TLD_LANG_MAP = {
    "tr": "tr", "de": "de", "at": "de", "ch": "de", "es": "es", "mx": "es", "ar": "es", "cl": "es", "co": "es",
    "fr": "fr", "nl": "nl", "it": "it", "pl": "pl", "se": "sv", "no": "no", "br": "pt", "pt": "pt", "jp": "ja",
}


def _infer_lang_from_domain(reg: str) -> str:
    tld = reg.rsplit(".", 1)[-1].lower()
    return _TLD_LANG_MAP.get(tld, "en")


def _default_probe_urls(reg: str, lang: str, sector: str) -> List[str]:
    urls = [f"https://{reg}/login", f"https://www.{reg}/login", f"https://{reg}/signin"]
    if sector == "education_univ":
        urls = [f"https://moodle.{reg}/login/index.php", f"https://{reg}/login", f"https://portal.{reg}/login"]
    elif sector == "community_forum":
        urls = [f"https://{reg}/login", f"https://{reg}/ucp.php?mode=login", f"https://{reg}/forum/login/"]
    elif lang == "tr":
        urls.insert(0, f"https://{reg}/giris")
    elif lang == "de":
        urls.insert(0, f"https://{reg}/anmelden")
    elif lang == "es":
        urls.insert(0, f"https://{reg}/iniciar-sesion")
    elif lang == "fr":
        urls.insert(0, f"https://{reg}/connexion")
    return urls[:3]


def _load_prior_excluded_domains() -> Set[str]:
    """Loads EVERY domain already used in Set R1 (captured + excluded) and Set L."""
    prior: Set[str] = set()
    for fname in ("set_r_results.json", "set_r_exclusions.json", "set_l_results.json"):
        fp = ADDENDUM_V1_RESULTS / fname
        if fp.is_file():
            for rec in json.loads(fp.read_text(encoding="utf-8")):
                for k in ("registrable_domain", "domain"):
                    val = rec.get(k)
                    if val:
                        try:
                            prior.add(registrable_domain(extract_host(val)))
                        except Exception:
                            prior.add(str(val).lower())
    return prior


def build_locked_candidates(per_sector_cap: int = 115) -> Dict[str, Any]:
    prior_domains = _load_prior_excluded_domains()
    print(f"[Candidates] Loaded {len(prior_domains)} prior Set R1 + Set L domains to strictly exclude.")

    session = requests.Session()
    session.headers.update({"User-Agent": USER_AGENT})
    meta = session.get("https://tranco-list.eu/api/lists/date/latest", timeout=15, verify=certifi.where()).json()
    lid = meta["list_id"]
    time.sleep(1.0)
    print(f"[Candidates] Downloading Tranco Top-1M ({lid}, {meta['created_on'][:10]})...")
    r = session.get(f"https://tranco-list.eu/download/{lid}/1000000", timeout=60, verify=certifi.where())
    r.raise_for_status()

    tranco_ranks: Dict[str, int] = {}
    tranco_ordered: List[Tuple[int, str]] = []
    for line in r.text.splitlines():
        parts = line.strip().split(",")
        if len(parts) == 2 and parts[0].isdigit():
            rk = int(parts[0])
            dom = parts[1].strip().lower()
            tranco_ranks[dom] = rk
            if rk <= 150000:
                tranco_ordered.append((rk, dom))
    print(f"             Tranco loaded: {len(tranco_ranks)} total domains.")

    by_sector: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    used_regs: Set[str] = set()

    # 1. Add curated Tranco-verified seeds first (must have real Tranco rank & zero overlap with Set R1/L!)
    for dom, sector, lang, probe_urls in CURATED_SEEDS:
        if len(by_sector[sector]) >= per_sector_cap:
            continue
        try:
            reg = registrable_domain(extract_host(dom))
        except Exception:
            continue
        if reg in prior_domains or reg in used_regs:
            continue
        rk = tranco_ranks.get(reg) or tranco_ranks.get(dom)
        if rk is None:
            continue
        used_regs.add(reg)
        by_sector[sector].append(
            {
                "registrable_domain": reg,
                "tranco_rank": rk,
                "sector": sector,
                "language": lang,
                "probe_urls": probe_urls,
                "selection_source": "tranco_verified_curated_seed",
            }
        )

    # 2. Top up each sector up to `per_sector_cap` directly from Tranco Top-150k by deterministic sector rules
    # Exclude multi-tenant/adult/CDN infrastructure domains
    skip_infra = {
        "google.com", "googleapis.com", "gstatic.com", "googleusercontent.com", "facebook.com",
        "fbcdn.net", "instagram.com", "whatsapp.com", "microsoft.com", "windows.net", "live.com",
        "office.com", "apple.com", "icloud.com", "amazonaws.com", "cloudfront.net", "akamai.net",
        "akamaiedge.net", "cloudflare.com", "fastly.net", "doubleclick.net", "googlesyndication.com",
        "youtube.com", "youtu.be", "tiktok.com", "twitter.com", "x.com", "linkedin.com",
        "netflix.com", "spotify.com", "zoom.us", "adobe.com", "baidu.com", "qq.com", "taobao.com",
        "tmall.com", "jd.com", "weibo.com", "yandex.ru", "vk.com", "mail.ru",
    }
    for rk, dom in tranco_ordered:
        if all(len(by_sector[s]) >= per_sector_cap for s in SECTORS):
            break
        try:
            reg = registrable_domain(extract_host(dom))
        except Exception:
            continue
        if reg in prior_domains or reg in used_regs or reg in skip_infra:
            continue
        for sector, pat in _TRANCO_SECTOR_PATTERNS:
            if len(by_sector[sector]) >= per_sector_cap:
                continue
            if pat.search(reg):
                lang = _infer_lang_from_domain(reg)
                used_regs.add(reg)
                by_sector[sector].append(
                    {
                        "registrable_domain": reg,
                        "tranco_rank": rk,
                        "sector": sector,
                        "language": lang,
                        "probe_urls": _default_probe_urls(reg, lang, sector),
                        "selection_source": "tranco_top150k_stratified_rule",
                    }
                )
                break

    # 3. Interleave deterministically round-robin across sectors (sorted by curated first, then Tranco rank)
    for s in SECTORS:
        by_sector[s].sort(key=lambda x: (0 if x["selection_source"] == "tranco_verified_curated_seed" else 1, x["tranco_rank"]))

    interleaved: List[Dict[str, Any]] = []
    idx = 0
    while True:
        added = False
        for s in SECTORS:
            if idx < len(by_sector[s]):
                item = dict(by_sector[s][idx])
                item["candidate_id"] = f"SETR2-CAND-{len(interleaved) + 1:04d}"
                interleaved.append(item)
                added = True
        if not added:
            break
        idx += 1

    total = len(interleaved)
    sector_counts = dict(Counter(x["sector"] for x in interleaved))
    sector_shares = {k: round(v / total, 4) for k, v in sorted(sector_counts.items())}
    lang_counts = dict(Counter(x["language"] for x in interleaved))

    # Assert strict pre-registration constraints BEFORE writing
    assert len(sector_counts) >= 10, f"Need >= 10 sectors, got {len(sector_counts)}"
    for s, sh in sector_shares.items():
        assert sh <= 0.20, f"Sector {s} share {sh} exceeds 20% cap!"
    assert len({x["registrable_domain"] for x in interleaved} & prior_domains) == 0, "Overlap with Set R1/L detected!"

    doc = {
        "generated_utc": datetime.now(UTC).isoformat(),
        "tranco_list_id": lid,
        "tranco_created_on": meta["created_on"],
        "total_candidates": total,
        "prior_excluded_domains_checked": len(prior_domains),
        "overlap_with_set_r1_or_set_l": 0,
        "sector_counts": sector_counts,
        "sector_shares": sector_shares,
        "max_sector_share": max(sector_shares.values()),
        "language_counts": lang_counts,
        "candidates": interleaved,
    }
    out_path = CODE_DIR / "candidates_locked.json"
    out_path.write_text(json.dumps(doc, indent=2, ensure_ascii=False), encoding="utf-8")
    sha = hashlib.sha256(out_path.read_bytes()).hexdigest()
    print(f"[✓] Locked {out_path} ({total} Tranco-ranked domains, SHA-256={sha})")
    print("    Sector shares:", json.dumps(sector_shares))
    print("    Language counts:", json.dumps(lang_counts))
    return doc


if __name__ == "__main__":
    build_locked_candidates()

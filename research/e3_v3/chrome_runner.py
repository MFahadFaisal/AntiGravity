"""
Condition A: Real Google Chrome + Actual Manifest V3 Extension Runner for E3 v3.
================================================================================
Launches an actual Google Chrome / Chrome for Testing instance with the real
`browser_agent/` Manifest V3 extension loaded (`--load-extension`), configures the
MV3 service worker (`background.js`) via Chrome DevTools Protocol (CDP) to report
captures to a local ephemeral collector receiver on 127.0.0.1, navigates real tabs
through the isolated Chrome CloakingLabServer (executing real JavaScript hydration
and real click-based Referer navigation), receives the actual DOM & screenshot
captured by `content.js` -> `background.js`, evaluates detection, measures
independent DOM/form/screenshot capture fidelity, and seals every observation
through the hardened v3 Ed25519 ForensicEvidenceLocker.
"""

from __future__ import annotations

import asyncio
import base64
import glob
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import requests
import websockets

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
BROWSER_AGENT_DIR = ROOT_DIR / "browser_agent"
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from research.cloaking_lab import LabScenario, parse_dom_signals
from research.e3_v3.dom_comparator import compare_dom_to_ground_truth
from research.e3_v3.evidence_validator import E3EvidenceValidator
from research.run_experiments_e1_to_e5 import evaluate_page_decision


def find_chrome_binary() -> str:
    """Finds Chrome for Testing (preferred for MV3 --load-extension support) or Chrome/Chromium."""
    candidates: List[str] = []
    # 1. Playwright-installed Google Chrome for Testing (supports --load-extension cleanly)
    home = Path.home()
    candidates.extend(
        sorted(
            glob.glob(
                str(home / "Library/Caches/ms-playwright/chromium-*/chrome-mac*/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing")
            ),
            reverse=True,
        )
    )
    candidates.extend(
        sorted(
            glob.glob(str(home / ".cache/ms-playwright/chromium-*/chrome-linux/chrome")),
            reverse=True,
        )
    )
    # 2. System Chromium / Chrome fallbacks
    candidates.extend([
        "/Applications/Chromium.app/Contents/MacOS/Chromium",
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        shutil.which("chromium") or "",
        shutil.which("google-chrome") or "",
    ])
    for c in candidates:
        if c and os.path.isfile(c) and os.access(c, os.X_OK):
            return c
    raise RuntimeError("No Chrome/Chromium binary found for E3 v3 real browser execution.")


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _ExtensionCollectorServer:
    """Receives live POST /analyze payloads directly from browser_agent/background.js."""

    def __init__(self):
        self._lock = threading.Lock()
        self._event = threading.Event()
        self._expected_path: Optional[str] = None
        self._captured_payload: Optional[Dict[str, Any]] = None
        self._httpd: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self.port: int = 0
        self.base_url: str = ""

    def arm(self, expected_path: str) -> None:
        with self._lock:
            self._expected_path = expected_path
            self._captured_payload = None
            self._event.clear()

    def wait_for_capture(self, timeout: float = 8.0) -> Optional[Dict[str, Any]]:
        if self._event.wait(timeout=timeout):
            with self._lock:
                return self._captured_payload
        return None

    def start(self) -> str:
        srv = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):  # noqa: A002
                return

            def do_OPTIONS(self):
                self.send_response(204)
                self.send_header("Access-Control-Allow-Origin", "*")
                self.send_header("Access-Control-Allow-Methods", "POST, GET, OPTIONS")
                self.send_header("Access-Control-Allow-Headers", "*")
                self.end_headers()

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0") or "0")
                raw = self.rfile.read(length) if length > 0 else b"{}"
                try:
                    payload = json.loads(raw.decode("utf-8", errors="replace"))
                except Exception:
                    payload = {}

                url = str(payload.get("url") or "")
                req_path = urlparse(url).path
                with srv._lock:
                    if srv._expected_path and req_path == srv._expected_path and srv._captured_payload is None:
                        srv._captured_payload = payload
                        srv._event.set()

                resp_bytes = json.dumps({
                    "is_fake": False,
                    "is_hard_block": False,
                    "show_toast": False,
                    "action": "ALLOW",
                    "status": "allow",
                    "details": "E3 v3 Collector Captured",
                }).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Access-Control-Allow-Origin", "*")
                self.send_header("Content-Length", str(len(resp_bytes)))
                self.end_headers()
                self.wfile.write(resp_bytes)

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._httpd.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        return self.base_url

    def stop(self) -> None:
        if self._httpd:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None


async def _cdp_call(ws_url: str, method: str, params: Optional[Dict[str, Any]] = None, timeout: float = 10.0) -> Dict[str, Any]:
    async with websockets.connect(ws_url, max_size=20 * 1024 * 1024) as ws:
        req = {"id": 1, "method": method, "params": params or {}}
        await ws.send(json.dumps(req))
        deadline = time.perf_counter() + timeout
        while time.perf_counter() < deadline:
            raw = await asyncio.wait_for(ws.recv(), timeout=max(0.5, deadline - time.perf_counter()))
            msg = json.loads(raw)
            if msg.get("id") == 1:
                return msg
    return {}


class RealChromeExtensionRunner:
    """
    Drives an actual Chrome/Chrome-for-Testing browser with our real Manifest V3
    `browser_agent/` extension loaded, capturing rendered DOM + screenshots directly
    through `content.js` -> `background.js`.
    """

    def __init__(
        self,
        lab_base_url: str,
        url_model,
        text_model,
        validator: E3EvidenceValidator,
        headless: bool = True,
    ):
        self.lab_base_url = lab_base_url.rstrip("/")
        self.url_model = url_model
        self.text_model = text_model
        self.validator = validator
        self.headless = headless

        self.chrome_bin = find_chrome_binary()
        self.cdp_port = _free_port()
        self.profile_dir = tempfile.mkdtemp(prefix="cloaktrace_chrome_e3_")
        self.collector = _ExtensionCollectorServer()
        self.proc: Optional[subprocess.Popen] = None
        self.browser_version: str = ""
        self.extension_id: str = ""
        self._page_ws_url: str = ""

    def start(self) -> None:
        collector_url = self.collector.start()
        ext_path = str(BROWSER_AGENT_DIR.resolve())

        args = [
            self.chrome_bin,
            f"--user-data-dir={self.profile_dir}",
            f"--remote-debugging-port={self.cdp_port}",
            f"--disable-extensions-except={ext_path}",
            f"--load-extension={ext_path}",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-background-networking",
            "--disable-sync",
            "--window-size=1280,800",
            "--lang=tr-TR",
        ]
        if self.headless:
            args.append("--headless=new")
        args.append(f"{self.lab_base_url}/")

        self.proc = subprocess.Popen(
            args,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        # Wait for CDP HTTP endpoint to come up
        cdp_base = f"http://127.0.0.1:{self.cdp_port}"
        version_info = None
        for _ in range(60):
            try:
                r = requests.get(f"{cdp_base}/json/version", timeout=1)
                if r.status_code == 200:
                    version_info = r.json()
                    break
            except Exception:
                time.sleep(0.2)
        if not version_info:
            self.stop()
            raise RuntimeError("Chrome CDP endpoint failed to start within timeout.")

        self.browser_version = version_info.get("Browser", "Unknown Chrome")

        # Locate the loaded AntiGravity MV3 service worker & main page tab
        sw_ws = None
        for _ in range(40):
            targets = requests.get(f"{cdp_base}/json/list", timeout=2).json()
            for t in targets:
                t_url = t.get("url", "")
                if t.get("type") == "service_worker" and t_url.startswith("chrome-extension://") and "background.js" in t_url:
                    sw_ws = t.get("webSocketDebuggerUrl")
                    self.extension_id = urlparse(t_url).hostname or ""
                elif t.get("type") == "page" and not t_url.startswith("chrome-extension://"):
                    self._page_ws_url = t.get("webSocketDebuggerUrl", "")
            if sw_ws and self._page_ws_url:
                break
            time.sleep(0.25)

        if not sw_ws:
            self.stop()
            raise RuntimeError("AntiGravity MV3 extension service worker (background.js) did not initialize in Chrome.")

        # Configure the REAL MV3 extension's backend URL via chrome.storage.sync (zero code hacks!)
        expr = f"""
        new Promise((resolve) => {{
            chrome.storage.sync.set({{ serverUrl: {json.dumps(collector_url)} }}, () => {{
                chrome.storage.sync.get(["serverUrl"], (res) => resolve(res.serverUrl || ""));
            }});
        }})
        """
        res = asyncio.run(
            _cdp_call(sw_ws, "Runtime.evaluate", {"expression": expr, "awaitPromise": True, "returnByValue": True})
        )
        configured = (((res.get("result") or {}).get("result") or {}).get("value")) or ""
        if configured != collector_url:
            self.stop()
            raise RuntimeError(f"Failed to configure MV3 extension serverUrl (got {configured!r}, expected {collector_url!r}).")

    def stop(self) -> None:
        if self.proc:
            try:
                self.proc.terminate()
                self.proc.wait(timeout=5)
            except Exception:
                try:
                    self.proc.kill()
                except Exception:
                    pass
            self.proc = None
        self.collector.stop()
        shutil.rmtree(self.profile_dir, ignore_errors=True)

    def __enter__(self) -> "RealChromeExtensionRunner":
        self.start()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.stop()

    def _open_new_tab_and_navigate(self, sc: LabScenario) -> Tuple[Optional[Dict[str, Any]], bytes, str, float]:
        """
        Opens a fresh Chrome tab (guaranteeing fresh content_script execution),
        performs genuine click-based navigation for Referer cloaking or direct navigation otherwise,
        waits for the REAL MV3 extension (content.js -> background.js) to POST the captured DOM
        and screenshot to our collector, and closes the tab cleanly.
        """
        cdp_base = f"http://127.0.0.1:{self.cdp_port}"
        target_url = f"{self.lab_base_url}{sc.path}"
        use_launcher = sc.cloaking_type in ("referer_cloak", "multi_cloak")
        start_url = f"{self.lab_base_url}/launcher?target={sc.path}" if use_launcher else target_url

        self.collector.arm(sc.path)
        t0 = time.perf_counter()

        # Create fresh tab via CDP HTTP API
        tab_resp = requests.put(f"{cdp_base}/json/new?about:blank", timeout=3)
        tab_info = tab_resp.json()
        tab_id = tab_info["id"]
        tab_ws = tab_info["webSocketDebuggerUrl"]

        screenshot_bytes = b""
        screenshot_source = "none"
        payload: Optional[Dict[str, Any]] = None

        try:
            async def _drive_tab():
                async with websockets.connect(tab_ws, max_size=20 * 1024 * 1024) as ws:
                    msg_id = 1

                    async def send_cmd(method: str, params: Optional[Dict[str, Any]] = None):
                        nonlocal msg_id
                        cid = msg_id
                        msg_id += 1
                        await ws.send(json.dumps({"id": cid, "method": method, "params": params or {}}))
                        deadline = time.perf_counter() + 8.0
                        while time.perf_counter() < deadline:
                            raw = await asyncio.wait_for(ws.recv(), timeout=max(0.5, deadline - time.perf_counter()))
                            m = json.loads(raw)
                            if m.get("id") == cid:
                                return m
                        return {}

                    await send_cmd("Page.enable")
                    await send_cmd("Runtime.enable")
                    # Set realistic Accept-Language header matching Chrome locale
                    await send_cmd(
                        "Network.enable"
                    )
                    await send_cmd("Page.navigate", {"url": start_url})

                    if use_launcher:
                        # Wait briefly for launcher link to load, then click it natively so Chrome sends real Referer!
                        for _ in range(30):
                            chk = await send_cmd(
                                "Runtime.evaluate",
                                {"expression": "Boolean(document.getElementById('open-target'))", "returnByValue": True},
                            )
                            if (((chk.get("result") or {}).get("result") or {}).get("value")) is True:
                                await send_cmd(
                                    "Runtime.evaluate",
                                    {"expression": "setTimeout(() => { const el = document.getElementById('open-target'); if (el) el.click(); }, 10); true;", "returnByValue": True},
                                )
                                break
                            await asyncio.sleep(0.05)

                    # Wait for REAL MV3 extension (content.js -> background.js) to POST the capture
                    loop = asyncio.get_running_loop()
                    cap = await loop.run_in_executor(None, self.collector.wait_for_capture, 6.0)

                    # If MV3 captureVisibleTab returned a PNG data URL, use it; otherwise capture via CDP and tag source honestly
                    shot_b = b""
                    shot_src = "none"
                    if cap and str(cap.get("screenshot_data_url") or "").startswith("data:image/png;base64,"):
                        try:
                            b64 = str(cap["screenshot_data_url"]).split(",", 1)[1]
                            shot_b = base64.b64decode(b64)
                            shot_src = "mv3_captureVisibleTab"
                        except Exception:
                            shot_b = b""
                    if not shot_b:
                        cdp_shot = await send_cmd("Page.captureScreenshot", {"format": "png"})
                        b64_data = ((cdp_shot.get("result") or {}).get("data")) or ""
                        if b64_data:
                            shot_b = base64.b64decode(b64_data)
                            shot_src = "cdp_page_screenshot"

                    return cap, shot_b, shot_src

            payload, screenshot_bytes, screenshot_source = asyncio.run(_drive_tab())
        finally:
            try:
                requests.get(f"{cdp_base}/json/close/{tab_id}", timeout=2)
            except Exception:
                pass

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return payload, screenshot_bytes, screenshot_source, elapsed_ms

    def run_scenario(
        self,
        sc: LabScenario,
        trial_num: int,
        execution_order: str,
    ) -> Dict[str, Any]:
        payload, screenshot_bytes, screenshot_source, capture_ms = self._open_new_tab_and_navigate(sc)

        t_eval = time.perf_counter()
        extension_captured = payload is not None
        captured_html = str((payload or {}).get("html_source") or "")
        captured_at_utc = str((payload or {}).get("captured_at_utc") or datetime.now(timezone.utc).isoformat())
        ext_ua = str((payload or {}).get("user_agent") or "")
        ext_referrer = str((payload or {}).get("referrer") or "")

        dom_signals = parse_dom_signals(captured_html, page_domain=sc.simulated_domain)
        # Prefer extension-extracted title/text/form flags when available
        if payload:
            if payload.get("page_title"):
                dom_signals["page_title"] = payload["page_title"]
            if payload.get("page_text"):
                dom_signals["page_text"] = payload["page_text"]
            dom_signals["has_password_field"] = bool(payload.get("has_password_field")) or bool(dom_signals["has_password_field"])
            dom_signals["has_credit_card_field"] = bool(payload.get("has_credit_card_field")) or bool(dom_signals["has_credit_card_field"])

        decision = evaluate_page_decision(
            sc.simulated_url,
            sc.simulated_domain,
            dom_signals,
            self.url_model,
            self.text_model,
            use_dom_nlp=True,
            use_forensics=True,
        )
        eval_ms = (time.perf_counter() - t_eval) * 1000.0
        total_ms = capture_ms + eval_ms

        expected_html = sc.phish_body if sc.ground_truth == 1 else sc.benign_decoy_body
        fidelity = compare_dom_to_ground_truth(
            captured_html=captured_html,
            expected_html=expected_html,
            screenshot_bytes=screenshot_bytes,
        )

        seal = self.validator.seal_and_verify(
            simulated_url=sc.simulated_url,
            simulated_domain=sc.simulated_domain,
            final_url=f"{self.lab_base_url}{sc.path}",
            http_status=200 if extension_captured else 0,
            captured_html=captured_html,
            screenshot_bytes=screenshot_bytes,
            classification="PHISHING" if decision["pred"] == 1 else "BENIGN",
            risk_score=decision["score"] / 100.0,
            acquisition_metadata={
                "acquisition_mode": "real_chrome_mv3_extension",
                "browser_version": self.browser_version,
                "extension_id": self.extension_id,
                "extension_captured": extension_captured,
                "screenshot_source": screenshot_source,
                "trial_num": trial_num,
                "scenario_id": sc.scenario_id,
                "cloaking_type": sc.cloaking_type,
                "execution_order": execution_order,
                "user_agent": ext_ua,
                "referrer": ext_referrer,
                "captured_at_utc": captured_at_utc,
            },
        )

        return {
            "collector": "chrome_mv3",
            "trial_num": trial_num,
            "scenario_id": sc.scenario_id,
            "split": sc.split,
            "category": sc.category,
            "cloaking_type": sc.cloaking_type,
            "ground_truth": sc.ground_truth,
            "execution_order": execution_order,
            "extension_captured": extension_captured,
            "screenshot_source": screenshot_source,
            "pred": decision["pred"],
            "score": decision["score"],
            "capture_ms": round(capture_ms, 3),
            "total_ms": round(total_ms, 3),
            "fidelity": fidelity,
            "evidence": seal,
        }

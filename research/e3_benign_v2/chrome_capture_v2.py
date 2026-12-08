#!/usr/bin/env python3
"""
E3 Benign Addendum v2 — Improved Headed Google Chrome + Actual MV3 Extension Capture
====================================================================================
Uses the EXACT unmodified `browser_agent/` MV3 extension and headed Google Chrome
(`Chrome/159.0.8154.6`) while fixing two collector-harness issues from v1:
  1. Reads `screenshot_data_url` (exact field sent by `browser_agent/background.js:204`)
     so real `mv3_captureVisibleTab` screenshots are properly captured.
  2. Accepts extension POSTs across cross-domain SSO redirects for the active tab
     (instead of discarding them when final hostname != requested hostname), and inspects
     `chrome.storage.session` via CDP when the unmodified MV3 service worker short-circuits
     on `AntiGravityClientEngine.predict(url) >= 88`, distinguishing:
       - `mv3_extension`: full DOM delivered by MV3 content.js -> background.js POST
       - `mv3_edge_shortcircuit_cdp_dom`: MV3 extension intercepted & edge-blocked before POST
       - `cdp_fallback`: CDP DOM extraction fallback

Strictly passive: NEVER types, clicks, or submits any form.
"""

from __future__ import annotations

import asyncio
import base64
import io
import json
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
from typing import Any, Dict, Optional
from urllib.parse import urlparse

import requests
import websockets
from PIL import Image

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
BROWSER_AGENT_DIR = ROOT_DIR / "browser_agent"
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from research.e3_benign_addendum.chrome_capture import detect_bot_wall_or_captcha
from research.e3_v3.chrome_runner import find_chrome_binary

UTC = timezone.utc


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _compress_png(png_bytes: bytes, max_width: int = 800) -> bytes:
    if not png_bytes:
        return b""
    try:
        img = Image.open(io.BytesIO(png_bytes)).convert("RGB")
        if img.width > max_width:
            new_h = max(1, int(img.height * (max_width / img.width)))
            img = img.resize((max_width, new_h), Image.Resampling.LANCZOS)
        out = io.BytesIO()
        img.save(out, format="PNG", optimize=True)
        return out.getvalue()
    except Exception:
        return png_bytes


class _ActiveTabCollector:
    """Receives live POST /analyze payloads from browser_agent/background.js for the active tab."""

    def __init__(self):
        self._lock = threading.Lock()
        self._event = threading.Event()
        self._armed = False
        self._captured_payload: Optional[Dict[str, Any]] = None
        self._httpd: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self.port = 0
        self.base_url = ""

    def arm(self) -> None:
        with self._lock:
            self._captured_payload = None
            self._armed = True
            self._event.clear()

    def disarm(self) -> None:
        with self._lock:
            self._armed = False

    def wait_for_capture(self, timeout: float = 3.0) -> Optional[Dict[str, Any]]:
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
                with srv._lock:
                    if srv._armed and srv._captured_payload is None and url.startswith("http"):
                        srv._captured_payload = payload
                        srv._event.set()

                resp_bytes = json.dumps(
                    {
                        "is_fake": False,
                        "is_hard_block": False,
                        "show_toast": False,
                        "action": "ALLOW",
                        "status": "allow",
                        "details": "E3 Benign v2 Collector Captured",
                    }
                ).encode("utf-8")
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


async def _cdp_call(ws_url: str, method: str, params: Optional[Dict[str, Any]] = None, timeout: float = 8.0) -> Dict[str, Any]:
    async with websockets.connect(ws_url, max_size=25 * 1024 * 1024, open_timeout=5.0, close_timeout=2.0) as ws:
        req = {"id": 1, "method": method, "params": params or {}}
        await ws.send(json.dumps(req))
        deadline = time.perf_counter() + timeout
        while time.perf_counter() < deadline:
            raw = await asyncio.wait_for(ws.recv(), timeout=max(0.4, deadline - time.perf_counter()))
            msg = json.loads(raw)
            if msg.get("id") == 1:
                return msg
    return {}


class HeadedMV3CaptureV2:
    """Headed Google Chrome + unmodified MV3 extension capture session with accurate MV3 accounting."""

    def __init__(self, initial_url: str = "about:blank"):
        self.initial_url = initial_url
        self.chrome_bin = find_chrome_binary()
        self.cdp_port = _free_port()
        self.profile_dir = tempfile.mkdtemp(prefix="cloaktrace_chrome_v2_")
        self.collector = _ActiveTabCollector()
        self.proc: Optional[subprocess.Popen] = None
        self.browser_version = ""
        self.extension_id = ""
        self._sw_ws: str = ""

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
            "--lang=en-US",
            self.initial_url,
        ]
        self.proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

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
            raise RuntimeError("Chrome CDP endpoint failed to start.")
        self.browser_version = version_info.get("Browser", "Unknown Chrome")

        sw_ws = None
        page_ws = None
        for _ in range(60):
            targets = requests.get(f"{cdp_base}/json/list", timeout=2).json()
            for t in targets:
                t_url = t.get("url", "")
                if t.get("type") == "service_worker" and t_url.startswith("chrome-extension://") and "background.js" in t_url:
                    sw_ws = t.get("webSocketDebuggerUrl")
                    self.extension_id = urlparse(t_url).hostname or ""
                elif t.get("type") == "page" and not t_url.startswith("chrome-extension://"):
                    page_ws = t.get("webSocketDebuggerUrl")
            if sw_ws and page_ws:
                break
            time.sleep(0.25)

        if not sw_ws:
            self.stop()
            raise RuntimeError("MV3 extension service worker did not initialize.")
        self._sw_ws = sw_ws

        expr = f"""
        new Promise((resolve) => {{
            chrome.storage.sync.set({{ serverUrl: {json.dumps(collector_url)} }}, () => {{
                chrome.storage.sync.get(["serverUrl"], (res) => resolve(res.serverUrl || ""));
            }});
        }})
        """
        configured = ""
        for _ in range(6):
            time.sleep(0.4)
            try:
                res = asyncio.run(
                    _cdp_call(sw_ws, "Runtime.evaluate", {"expression": expr, "awaitPromise": True, "returnByValue": True})
                )
                configured = (((res.get("result") or {}).get("result") or {}).get("value")) or ""
                if configured == collector_url:
                    break
            except Exception:
                pass
        if configured != collector_url:
            self.stop()
            raise RuntimeError(f"Failed to configure MV3 serverUrl: got {configured!r}")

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

    def __enter__(self) -> "HeadedMV3CaptureV2":
        self.start()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.stop()

    def _check_mv3_edge_shortcircuit(self, target_host: str) -> bool:
        """Checks chrome.storage.session in MV3 SW to see if AntiGravityClientEngine edge-blocked before POST."""
        if not self._sw_ws or not target_host:
            return False
        expr = f"""
        new Promise((resolve) => {{
            chrome.storage.session.get(null, (all) => {{
                const hit = Object.values(all || {{}}).some(v => v && v.url && v.url.includes({json.dumps(target_host)}) && v.data && v.data.is_hard_block);
                resolve(Boolean(hit));
            }});
        }})
        """
        try:
            res = asyncio.run(
                asyncio.wait_for(
                    _cdp_call(self._sw_ws, "Runtime.evaluate", {"expression": expr, "awaitPromise": True, "returnByValue": True}, timeout=3.0),
                    timeout=4.0,
                )
            )
            return bool((((res.get("result") or {}).get("result") or {}).get("value")))
        except Exception:
            return False

    def capture_url(
        self,
        url: str,
        nav_timeout: float = 9.0,
        ext_wait: float = 2.2,
        settle_sec: float = 0.65,
        compress_png_width: int = 800,
    ) -> Dict[str, Any]:
        cdp_base = f"http://127.0.0.1:{self.cdp_port}"
        self.collector.arm()
        capture_utc = datetime.now(UTC).isoformat()
        t0 = time.perf_counter()

        tab_resp = requests.put(f"{cdp_base}/json/new?about:blank", timeout=5)
        tab_info = tab_resp.json()
        tab_id = tab_info["id"]
        tab_ws = tab_info["webSocketDebuggerUrl"]

        http_status: Optional[int] = None
        final_url = url
        cdp_html = ""
        cdp_png = b""
        nav_error: Optional[str] = None

        try:
            async def _drive():
                nonlocal http_status, final_url, cdp_html, cdp_png, nav_error
                async with websockets.connect(tab_ws, max_size=25 * 1024 * 1024, open_timeout=5.0, close_timeout=2.0) as ws:
                    msg_id = 0

                    async def send_cmd(method: str, params: Optional[Dict[str, Any]] = None, wait_sec: float = 8.0):
                        nonlocal msg_id, http_status
                        msg_id += 1
                        cur_id = msg_id
                        await ws.send(json.dumps({"id": cur_id, "method": method, "params": params or {}}))
                        end_t = time.perf_counter() + wait_sec
                        while time.perf_counter() < end_t:
                            raw = await asyncio.wait_for(ws.recv(), timeout=max(0.3, end_t - time.perf_counter()))
                            m = json.loads(raw)
                            if m.get("method") == "Network.responseReceived":
                                p = m.get("params") or {}
                                if p.get("type") == "Document":
                                    st = (p.get("response") or {}).get("status")
                                    if isinstance(st, int):
                                        http_status = st
                            if m.get("id") == cur_id:
                                return m
                        return {}

                    await send_cmd("Page.enable", wait_sec=4.0)
                    await send_cmd("Network.enable", wait_sec=4.0)
                    nav_res = await send_cmd("Page.navigate", {"url": url}, wait_sec=nav_timeout)
                    err_text = (nav_res.get("result") or {}).get("errorText")
                    if err_text:
                        nav_error = str(err_text)
                        return

                    load_deadline = time.perf_counter() + nav_timeout
                    while time.perf_counter() < load_deadline:
                        try:
                            raw = await asyncio.wait_for(ws.recv(), timeout=0.5)
                            m = json.loads(raw)
                            if m.get("method") == "Network.responseReceived":
                                p = m.get("params") or {}
                                if p.get("type") == "Document":
                                    st = (p.get("response") or {}).get("status")
                                    if isinstance(st, int):
                                        http_status = st
                            elif m.get("method") == "Page.loadEventFired":
                                break
                        except asyncio.TimeoutError:
                            if self.collector._event.is_set():
                                break

                    await asyncio.sleep(settle_sec)

                    ev_url = await send_cmd("Runtime.evaluate", {"expression": "window.location.href", "returnByValue": True}, wait_sec=3.0)
                    v_url = (((ev_url.get("result") or {}).get("result") or {}).get("value"))
                    if isinstance(v_url, str) and v_url.startswith("http"):
                        final_url = v_url

                    ev_html = await send_cmd(
                        "Runtime.evaluate",
                        {"expression": "document.documentElement ? document.documentElement.outerHTML : ''", "returnByValue": True},
                        wait_sec=4.0,
                    )
                    v_html = (((ev_html.get("result") or {}).get("result") or {}).get("value"))
                    if isinstance(v_html, str):
                        cdp_html = v_html

                    ss_res = await send_cmd("Page.captureScreenshot", {"format": "png"}, wait_sec=5.0)
                    b64 = (ss_res.get("result") or {}).get("data")
                    if b64:
                        cdp_png = base64.b64decode(b64)

            asyncio.run(asyncio.wait_for(_drive(), timeout=nav_timeout + 8.0))
            ext_payload = self.collector.wait_for_capture(timeout=ext_wait) if not nav_error else None
        except Exception as e:
            nav_error = f"{e.__class__.__name__}: {str(e)[:120]}"
            ext_payload = None
        finally:
            self.collector.disarm()
            try:
                requests.get(f"{cdp_base}/json/close/{tab_id}", timeout=3)
            except Exception:
                pass

        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        ext_captured = bool(ext_payload and (ext_payload.get("html_source") or ext_payload.get("page_text")))
        mv3_edge_blocked = False
        if ext_captured:
            dom_source = "mv3_extension"
            html_source = ext_payload.get("html_source") or cdp_html or ""
        elif cdp_html:
            final_host = (urlparse(final_url).hostname or "").lower()
            mv3_edge_blocked = self._check_mv3_edge_shortcircuit(final_host)
            dom_source = "mv3_edge_shortcircuit_cdp_dom" if mv3_edge_blocked else "cdp_fallback"
            html_source = cdp_html
        else:
            dom_source = "none"
            html_source = ""

        # Read `screenshot_data_url` (exact key sent by browser_agent/background.js:204!)
        screenshot_bytes = b""
        screenshot_source = "none"
        if ext_payload:
            s_url = ext_payload.get("screenshot_data_url") or ext_payload.get("screenshot_b64") or ""
            if isinstance(s_url, str) and s_url:
                b64_raw = s_url.split(",", 1)[-1]
                try:
                    screenshot_bytes = base64.b64decode(b64_raw)
                    screenshot_source = "mv3_captureVisibleTab"
                except Exception:
                    screenshot_bytes = b""
        if not screenshot_bytes and cdp_png:
            screenshot_bytes = cdp_png
            screenshot_source = "cdp_page_screenshot"

        screenshot_bytes = _compress_png(screenshot_bytes, max_width=compress_png_width)

        return {
            "capture_utc": capture_utc,
            "requested_url": url,
            "final_url": final_url,
            "http_status": http_status,
            "nav_error": nav_error,
            "extension_captured": ext_captured,
            "mv3_edge_shortcircuit": mv3_edge_blocked,
            "dom_source": dom_source,
            "screenshot_source": screenshot_source,
            "html_source": html_source,
            "screenshot_bytes": screenshot_bytes,
            "elapsed_ms": elapsed_ms,
        }

"""Admin HTTP API (stdlib http.server, threaded).

Endpoints (all require `Authorization: Bearer <KPOOL_ADMIN_TOKEN>`):
  GET  /admin/health
  GET  /admin/leaderboard?pool=kangaroo|scan
  GET  /admin/solutions            -> hit metadata, NEVER keys
  POST /admin/solutions/{id}/reveal-> returns privkey (logged)
  GET  /admin/found_keys           -> scan-pool finds, metadata only
  POST /admin/found_keys/{id}/reveal
  GET  /admin/monitor              -> balance-monitor snapshot
  GET  /admin/stats

Private keys are never exposed without an explicit reveal call, and every
reveal is written to the ledger event log.
"""

import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs


class AdminAPI:
    def __init__(self, dpstore, ledger, host="127.0.0.1", port=8080,
                 monitor=None):
        self.dpstore = dpstore
        self.ledger = ledger
        self.monitor = monitor
        self.host = host
        self.port = port
        self.token = os.environ.get("KPOOL_ADMIN_TOKEN", "")
        # emails allowed to admin via Firebase ID token (from Google/email
        # login). Comma-separated, case-insensitive.
        self.admin_emails = {
            e.strip().lower() for e in
            os.environ.get("KPOOL_ADMIN_EMAILS", "").split(",") if e.strip()}
        self._httpd = None

    def start(self):
        api = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _auth_ok(self):
                auth = self.headers.get("Authorization", "")
                if api.token and auth == f"Bearer {api.token}":
                    return True
                if auth.startswith("Bearer ") and api.admin_emails:
                    return api._firebase_admin_ok(auth[7:])
                return False

            def _json(self, code, obj):
                body = json.dumps(obj, default=str).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                # bearer-token auth (no cookies) -> wildcard origin is safe
                self.send_header("Access-Control-Allow-Origin", "*")
                self.send_header("Access-Control-Allow-Headers",
                                 "Authorization, Content-Type, "
                                 "ngrok-skip-browser-warning")
                self.end_headers()
                self.wfile.write(body)

            def do_OPTIONS(self):
                self.send_response(204)
                self.send_header("Access-Control-Allow-Origin", "*")
                self.send_header("Access-Control-Allow-Headers",
                                 "Authorization, Content-Type, "
                                 "ngrok-skip-browser-warning")
                self.send_header("Access-Control-Allow-Methods",
                                 "GET, POST, OPTIONS")
                self.end_headers()

            def do_GET(self):
                # leaderboard is public stats (worker addresses + counts
                # are already shown on the public dashboard); everything
                # else requires auth
                public = (urlparse(self.path).path == "/admin/leaderboard")
                if not public and not self._auth_ok():
                    return self._json(401, {"error": "unauthorized"})
                u = urlparse(self.path)
                path, qs = u.path, parse_qs(u.query)
                if path == "/admin/health":
                    return self._json(200, {"ok": True})
                if path == "/admin/leaderboard":
                    pool = qs.get("pool", ["kangaroo"])[0]
                    return self._json(200, {"pool": pool,
                                            "workers": api.ledger.leaderboard(pool)})
                if path == "/admin/solutions":
                    rows = [{"id": r[0], "pool": r[1], "target": r[2],
                             "ts": r[3], "revealed": bool(r[4])}
                            for r in api.ledger.solution_status()]
                    return self._json(200, {"solutions": rows})
                if path == "/admin/found_keys":
                    rows = [{"id": r[0], "pool": r[1], "ts": r[2],
                             "address": r[3], "amount_sats": r[4],
                             "source": r[5], "revealed": bool(r[6])}
                            for r in api.ledger.found_keys()]
                    return self._json(200, {"found_keys": rows})
                if path == "/admin/hits":
                    # per-hit reward shares: {worker: fraction} for the
                    # workers active in the period that produced the hit
                    return self._json(200, {"hits": api.ledger.hit_shares()})
                if path == "/admin/stats":
                    return self._json(200, api.dpstore.stats("", 0))
                if path == "/admin/monitor" and api.monitor:
                    targets, last = api.monitor.snapshot()
                    return self._json(200, {
                        "targets": targets,
                        "balances": {k: {"address": v["address"],
                                         "sats": last.get(k)}
                                     for k, v in targets.items()}})
                return self._json(404, {"error": "not found"})

            def do_POST(self):
                if not self._auth_ok():
                    return self._json(401, {"error": "unauthorized"})
                parts = urlparse(self.path).path.strip("/").split("/")
                # /admin/solutions/{id}/reveal
                if (len(parts) == 4 and parts[:2] == ["admin", "solutions"]
                        and parts[3] == "reveal"):
                    try:
                        sid = int(parts[2])
                    except ValueError:
                        return self._json(400, {"error": "bad id"})
                    key = api.ledger.reveal_solution(sid, "admin-api")
                    if key is None:
                        return self._json(404, {"error": "no such solution"})
                    return self._json(200, {"privkey_hex": key})
                # /admin/found_keys/{id}/reveal
                if (len(parts) == 4 and parts[:2] == ["admin", "found_keys"]
                        and parts[3] == "reveal"):
                    try:
                        kid = int(parts[2])
                    except ValueError:
                        return self._json(400, {"error": "bad id"})
                    key = api.ledger.reveal_found_key(kid, "admin-api")
                    if key is None:
                        return self._json(404, {"error": "no such key"})
                    return self._json(200, {"privkey_hex": key})
                return self._json(404, {"error": "not found"})

        self._httpd = ThreadingHTTPServer((self.host, self.port), H)
        threading.Thread(target=self._httpd.serve_forever, daemon=True).start()
        print(f"[admin] listening on http://{self.host}:{self.port}")

    def _firebase_admin_ok(self, id_token: str) -> bool:
        """Verify a Firebase ID token and check the email against
        KPOOL_ADMIN_EMAILS. Initializes firebase_admin lazily so the admin
        API works even with the sqlite ledger."""
        try:
            import firebase_admin
            from firebase_admin import auth as fb_auth
            if not firebase_admin._apps:
                from firebase_admin import credentials
                cred_path = os.environ.get("FIREBASE_SERVICE_ACCOUNT")
                if cred_path and os.path.exists(cred_path):
                    firebase_admin.initialize_app(
                        credentials.Certificate(cred_path))
                else:
                    # verify_id_token only needs the project id (token
                    # audience + Google's public certs) -- no service
                    # account key required. A stray
                    # GOOGLE_APPLICATION_CREDENTIALS pointing at a missing
                    # file would make initialize_app() fall back to ADC and
                    # crash, so drop it for this init.
                    os.environ.pop("GOOGLE_APPLICATION_CREDENTIALS", None)
                    firebase_admin.initialize_app(options={
                        "projectId": os.environ.get(
                            "FIREBASE_PROJECT_ID", "mainframe-e3b13")})
            decoded = fb_auth.verify_id_token(id_token)
            email = (decoded.get("email") or "").lower()
            if email not in self.admin_emails:
                print(f"[admin] token valid but email {email!r} not admin")
            return email in self.admin_emails
        except Exception as e:
            print(f"[admin] firebase verify failed: {type(e).__name__}: {e}")
            return False

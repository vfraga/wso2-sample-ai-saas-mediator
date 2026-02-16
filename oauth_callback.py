import asyncio
import http.server
import socketserver
import threading
from urllib.parse import urlparse, parse_qs


class OAuthCallbackServer:
    def __init__(self, port: int = 6274, timeout: int = 120):
        self.port = port
        self.timeout = timeout
        self.auth_code = None
        self.state = None
        self._error = None
        self._httpd = None

    class _Handler(http.server.SimpleHTTPRequestHandler):
        parent = None

        def do_GET(self):
            url = urlparse(self.path)
            params = parse_qs(url.query)

            # 1. Handle Errors
            if "error" in params:
                self.parent._error = params["error"][0]
                self._respond(200, b"Authorization failed. Check terminal.")
                return

            # 2. Handle Success
            if "code" in params:
                self.parent.auth_code = params["code"][0]
                self.parent.state = params.get("state", [None])[0]
                self._respond(200, b"<h1>Authentication Successful!</h1><p>You can close this window.</p>")
                return

            # 3. Handle Invalid Paths
            if url.path != "/oauth/callback":
                self._respond(404, b"Invalid Callback URL.")
                return

        def _respond(self, code, content):
            self.send_response(code)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(content)

        def log_message(self, log_format, *args):
            return  # Squelch logs for cleaner terminal

    def start(self):
        handler = self._Handler
        handler.parent = self
        # allow_reuse_address fixes "Address already in use" errors during restart
        socketserver.TCPServer.allow_reuse_address = True
        self._httpd = socketserver.TCPServer(("localhost", self.port), handler)
        thread = threading.Thread(target=self._httpd.serve_forever)
        thread.daemon = True
        thread.start()

    def stop(self):
        if self._httpd:
            self._httpd.shutdown()
            self._httpd.server_close()

    async def wait_for_code(self):
        """Returns (auth_code, state, error)."""
        elapsed = 0
        while self.auth_code is None and self._error is None and elapsed < self.timeout:
            await asyncio.sleep(0.1)
            elapsed += 0.1
        return self.auth_code, self.state, self._error

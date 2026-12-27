"""Local web server: only listens on this computer.

Any website open in the browser can try to talk to 127.0.0.1. Three checks stop them: the
Host header (DNS rebinding), the Origin header (forged requests) and a session cookie.
"""
import json
import secrets
import threading
import time
from collections import Counter
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .coffre import KDF, Vault, VaultError, WrongPassword
from .secrets_utiles import generate, is_weak, read_csv

WEB = Path(__file__).parent / "web"
TYPES = {".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8", ".js": "text/javascript; charset=utf-8",
         ".svg": "image/svg+xml", ".woff2": "font/woff2"}
MAX_BODY = 4_000_000


class Refused(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, path: Path, port: int = 8421, idle: int = 300, kdf: dict = KDF):
        super().__init__(("127.0.0.1", port), Handler)
        self.path, self.idle, self.kdf = path, idle, kdf
        self.vault: Vault | None = None
        self.token = ""
        self.last = 0.0
        self.lock = threading.RLock()
        self.hosts = {f"127.0.0.1:{self.server_port}", f"localhost:{self.server_port}"}

    def service_actions(self):
        """Called about twice a second by serve_forever: closes a forgotten vault."""
        if self.vault and time.monotonic() - self.last > self.idle and self.lock.acquire(blocking=False):
            try:
                self.close_vault()
            finally:
                self.lock.release()

    def close_vault(self):
        self.vault, self.token = None, ""

    def start_session(self, vault: Vault) -> str:
        self.vault, self.token, self.last = vault, secrets.token_urlsafe(32), time.monotonic()
        return self.token


class Handler(BaseHTTPRequestHandler):
    server: Server
    server_version, sys_version = "SafeStream", ""
    timeout = 20

    def log_message(self, *args):  # nothing about the vault goes to the terminal
        pass

    def do_GET(self): self.handle_request("GET")
    def do_POST(self): self.handle_request("POST")
    def do_PUT(self): self.handle_request("PUT")
    def do_DELETE(self): self.handle_request("DELETE")

    def handle_request(self, method):
        self.cookie = None
        try:
            if self.headers.get("Host") not in self.server.hosts:
                raise Refused(403, "Adresse refusée.")
            path = self.path.split("?")[0]
            if not path.startswith("/api/"):
                if method != "GET":
                    raise Refused(405, "Méthode refusée.")
                return self.send_file(path)
            body = {}
            if method != "GET":
                if self.headers.get("Origin") not in {f"http://{h}" for h in self.server.hosts}:
                    raise Refused(403, "Origine refusée.")
                body = self.read_body()
            with self.server.lock:
                answer = self.route(method, path.removeprefix("/api/").split("/"), body)
            self.send_json(200, answer)
        except Refused as error:
            self.send_json(error.status, {"erreur": str(error)})
        except WrongPassword as error:
            self.send_json(403, {"erreur": str(error)})
        except VaultError as error:
            self.send_json(400, {"erreur": str(error)})
        except OSError as error:
            self.send_json(500, {"erreur": f"Écriture impossible : {error.strerror}. Rien n'a été changé."})

    def read_body(self) -> dict:
        try:
            size = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            size = -1
        if not 0 <= size <= MAX_BODY:
            self.close_connection = True
            raise Refused(413, "Envoi trop volumineux.")
        try:
            body = json.loads(self.rfile.read(size) or b"{}")
        except ValueError:
            raise Refused(400, "Envoi illisible.") from None
        if not isinstance(body, dict):
            raise Refused(400, "Envoi illisible.")
        return body

    def has_session(self) -> bool:
        sent = SimpleCookie(self.headers.get("Cookie", "")).get("safestream")
        return bool(self.server.vault and sent and secrets.compare_digest(sent.value, self.server.token))

    def route(self, method, parts, body):
        server = self.server
        text = lambda name: body[name] if isinstance(body.get(name), str) else ""  # noqa: E731
        if (method, parts) == ("GET", ["etat"]):  # does not count as activity
            return {"existe": server.path.exists(), "ouvert": self.has_session(), "delai": server.idle}
        if method == "POST" and parts in (["creer"], ["ouvrir"]):
            if parts == ["creer"]:
                vault = Vault.create(server.path, text("maitre"), server.kdf)
            else:
                vault = Vault.open(server.path, text("maitre"))
            self.cookie = f"safestream={server.start_session(vault)}; Path=/; HttpOnly; SameSite=Strict"
            return {"ouvert": True}

        if not self.has_session():
            raise Refused(401, "Le coffre est fermé.")
        server.last = time.monotonic()
        vault = server.vault
        match method, parts:
            case "POST", ["fermer"]:
                server.close_vault()
                self.cookie = "safestream=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict"
                return {"ouvert": False}
            case "GET", ["casiers"]:
                return {"casiers": self.summary(vault)}
            case "GET", ["casiers", box_id]:
                return vault.get(box_id)
            case "POST", ["casiers"]:
                return {"id": vault.add(body)["id"]}
            case "PUT", ["casiers", box_id]:
                return {"id": vault.update(box_id, body)["id"]}
            case "DELETE", ["casiers", box_id]:
                vault.remove(box_id)
                return {}
            case "POST", ["generer"]:
                return {"secret": generate(body.get("longueur", 20), body.get("symboles", True) is True)}
            case "POST", ["importer"]:
                return {"ajoutes": len(vault.add_many(read_csv(text("csv"))))}
            case "POST", ["maitre"]:
                vault.change_master(text("ancien"), text("nouveau"))
                return {}
        raise Refused(404, "Demande inconnue.")

    @staticmethod
    def summary(vault):
        """The wall: everything needed to draw it, without any password."""
        used = Counter(b["secret"] for b in vault.boxes if b["secret"])
        return [{k: b[k] for k in ("id", "numero", "nom", "identifiant")}
                | {"repete": used[b["secret"]] > 1, "faible": is_weak(b["secret"])}
                for b in sorted(vault.boxes, key=lambda b: b["numero"])]

    def send_file(self, path):
        file = (WEB / (path.lstrip("/") or "index.html")).resolve()
        if not file.is_relative_to(WEB) or not file.is_file() or file.suffix not in TYPES:
            raise Refused(404, "Page introuvable.")
        self.reply(200, TYPES[file.suffix], file.read_bytes())

    def send_json(self, status, data):
        self.reply(status, "application/json; charset=utf-8", json.dumps(data, ensure_ascii=False).encode())

    def reply(self, status, kind, content):
        self.send_response(status)
        for name, value in {
            "Content-Type": kind, "Content-Length": str(len(content)), "Cache-Control": "no-store",
            "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; "
                                       "img-src 'self'; connect-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'",
            "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
        }.items():
            self.send_header(name, value)
        if self.cookie:
            self.send_header("Set-Cookie", self.cookie)
        self.end_headers()
        self.wfile.write(content)

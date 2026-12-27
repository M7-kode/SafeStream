import http.client
import json
import threading
import time

import pytest

from safestream.serveur import Server

FAST = {"nom": "scrypt", "n": 2**10, "r": 8, "p": 1}
MASTER = "la lagune à marée basse"


class Client:
    def __init__(self, server):
        self.port, self.cookie = server.server_port, ""

    def __call__(self, method, path, body=None, **headers):
        link = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        origin = f"http://127.0.0.1:{self.port}"
        link.request(method, path, json.dumps(body) if body is not None else None,
                     {"Origin": origin, "Cookie": self.cookie} | headers)
        answer = link.getresponse()
        content = answer.read()
        if cookie := answer.getheader("Set-Cookie"):
            assert "HttpOnly" in cookie and "SameSite=Strict" in cookie
            self.cookie = cookie.split(";")[0]
        link.close()
        return answer.status, json.loads(content) if "json" in answer.getheader("Content-Type") else content


@pytest.fixture
def server(tmp_path):
    server = Server(tmp_path / "coffre.json", 0, 300, FAST)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
    thread.start()
    yield server
    server.shutdown()
    server.server_close()


@pytest.fixture
def owner(server):
    client = Client(server)
    assert client("POST", "/api/creer", {"maitre": MASTER})[0] == 200
    return client


def test_life_of_a_box(owner):
    box = owner("POST", "/api/casiers", {"nom": "Forum", "secret": "azerty"})[1]["id"]
    owner("POST", "/api/casiers", {"nom": "Autre", "secret": "azerty"})
    wall = owner("GET", "/api/casiers")[1]["casiers"]
    assert wall[0]["repete"] and wall[0]["faible"] and "azerty" not in json.dumps(wall)
    assert owner("PUT", f"/api/casiers/{box}", {"secret": "neuf"})[0] == 200
    assert owner("GET", f"/api/casiers/{box}")[1]["secret"] == "neuf"
    assert owner("DELETE", f"/api/casiers/{box}", {})[0] == 200
    assert owner("GET", f"/api/casiers/{box}")[0] == 400


def test_closed_without_the_session(server, owner):
    stranger = Client(server)
    for method, path in (("GET", "/api/casiers"), ("POST", "/api/casiers"), ("POST", "/api/maitre"), ("POST", "/api/importer")):
        assert stranger(method, path, {} if method == "POST" else None)[0] == 401
    assert stranger("GET", "/api/etat")[1]["ouvert"] is False
    assert stranger("POST", "/api/ouvrir", {"maitre": "faux"})[0] == 403
    assert owner("GET", "/api/casiers")[0] == 200


def test_other_websites_are_refused(owner):
    assert owner("POST", "/api/casiers", {"nom": "x"}, Origin="https://pirate.test")[0] == 403
    assert owner("GET", "/api/casiers", Host="pirate.test")[0] == 403


def test_closing_forgets_the_key(server, owner):
    old = owner.cookie
    owner("POST", "/api/fermer", {})
    owner.cookie = old
    assert server.vault is None and owner("GET", "/api/casiers")[0] == 401
    assert owner("POST", "/api/ouvrir", {"maitre": MASTER})[0] == 200


def test_closes_by_itself(server, owner):
    server.idle = 0.1
    time.sleep(0.4)
    assert server.vault is None


def test_files_stay_inside_the_web_folder(owner):
    assert b"<html" in owner("GET", "/")[1]
    for path in ("/../serveur.py", "/%2e%2e/serveur.py", "/../../pyproject.toml"):
        assert owner("GET", path)[0] == 404


@pytest.mark.parametrize("body", [[], "texte", 3])
def test_strange_bodies(owner, body):
    assert owner("POST", "/api/casiers", body)[0] == 400

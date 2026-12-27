import json
import stat

import pytest

from safestream.coffre import Vault, VaultError, WrongPassword, lock_file
from safestream.secrets_utiles import DIGITS, SYMBOLS, generate, is_weak, read_csv

FAST = {"nom": "scrypt", "n": 2**10, "r": 8, "p": 1}
MASTER = "la lagune à marée basse"


@pytest.fixture
def vault(tmp_path):
    return Vault.create(tmp_path / "coffre.json", MASTER, FAST)


def test_round_trip_and_nothing_readable_on_disk(vault):
    vault.add({"nom": "Messagerie", "identifiant": "awa", "secret": "S3cret-du-jour", "note": "é à ü"})
    raw = vault.path.read_text()
    for word in ("Messagerie", "awa", "S3cret-du-jour", MASTER):
        assert word not in raw
    assert Vault.open(vault.path, MASTER).boxes == vault.boxes
    assert stat.S_IMODE(vault.path.stat().st_mode) == 0o600
    assert [p.name for p in vault.path.parent.iterdir()] == ["coffre.json"]


def test_wrong_password_and_tampering_are_refused(vault):
    with pytest.raises(WrongPassword):
        Vault.open(vault.path, MASTER + "!")
    data = json.loads(vault.path.read_text())
    data["contenu"] = ("A" if data["contenu"][0] != "A" else "B") + data["contenu"][1:]
    vault.path.write_text(json.dumps(data))
    with pytest.raises(WrongPassword):
        Vault.open(vault.path, MASTER)


@pytest.mark.parametrize("content", ["", "{}", "[]", '{"format":"autre","kdf":{"n":16,"r":8,"p":1},"sel":"","nonce":"","contenu":""}',
                                     '{"format":"safestream-1","kdf":{"n":1099511627776,"r":8,"p":1},"sel":"","nonce":"","contenu":""}'])
def test_broken_files_give_a_clear_message(tmp_path, content):
    path = tmp_path / "coffre.json"
    path.write_text(content)
    with pytest.raises(VaultError, match="abîmé"):
        Vault.open(path, MASTER)


def test_creating_never_overwrites(vault):
    before = vault.path.read_bytes()
    with pytest.raises(VaultError):
        Vault.create(vault.path, MASTER, FAST)
    assert vault.path.read_bytes() == before


def test_each_save_uses_a_new_nonce(vault):
    first = json.loads(vault.path.read_text())["nonce"]
    vault.save()
    assert json.loads(vault.path.read_text())["nonce"] != first


def test_free_numbers_are_reused(vault):
    boxes = [vault.add({"nom": n}) for n in "abc"]
    vault.remove(boxes[1]["id"])
    assert vault.add({"nom": "d"})["numero"] == 2
    assert vault.add({"nom": "e", "numero": 9})["numero"] == 9
    assert vault.add({"nom": "f", "numero": 9})["numero"] == 4


def test_change_master(vault):
    vault.add({"nom": "a"})
    with pytest.raises(WrongPassword):
        vault.change_master("faux", "un autre long secret")
    vault.change_master(MASTER, "un autre long secret")
    assert Vault.open(vault.path, "un autre long secret").boxes[0]["nom"] == "a"
    with pytest.raises(WrongPassword):
        Vault.open(vault.path, MASTER)


def test_failed_write_changes_nothing(vault, monkeypatch):
    monkeypatch.setattr("os.replace", lambda *a: (_ for _ in ()).throw(OSError(28, "disque plein")))
    with pytest.raises(OSError):
        vault.add({"nom": "a"})
    assert vault.boxes == []
    assert [p.name for p in vault.path.parent.iterdir()] == ["coffre.json"]


@pytest.mark.parametrize("data", [{"nom": " "}, {"nom": 3}, {"nom": "a" * 81}, {"nom": "a", "adresse": "javascript:alert(1)"}])
def test_bad_boxes_are_refused(vault, data):
    with pytest.raises(VaultError):
        vault.add(data)


def test_only_one_program_per_vault(tmp_path):
    first = lock_file(tmp_path / "coffre.json")
    with pytest.raises(VaultError):
        lock_file(tmp_path / "coffre.json")
    first.close()
    lock_file(tmp_path / "coffre.json").close()


def test_generator():
    words = {generate(16) for _ in range(200)}
    assert len(words) == 200
    assert all(len(w) == 16 and set(w) & set(DIGITS) and set(w) & set(SYMBOLS) for w in words)
    assert not set(generate(40, symbols=False)) & set(SYMBOLS)
    for bad in (4, 100, "20"):
        with pytest.raises(VaultError):
            generate(bad)


def test_weakness():
    assert is_weak("azerty123") and is_weak("aaaaaaaaaaaaaaaaaaaa")
    assert not is_weak(generate(16)) and not is_weak("")


def test_csv_import():
    chrome = "name,url,username,password,note\nForum,https://forum.test/a,awa,p1,\n,https://b.test/x,kofi,p2,n\n"
    boxes = read_csv(chrome)
    assert [b["nom"] for b in boxes] == ["Forum", "b.test"] and boxes[1]["secret"] == "p2"
    firefox = '"url","username","password","httpRealm"\n"https://c.test","u","a,""b"""\n'
    assert read_csv(firefox)[0]["secret"] == 'a,"b"'
    assert read_csv("name,url,username,password\nAppli,android://xyz@app/,u,p\n")[0]["adresse"] == ""
    with pytest.raises(VaultError):
        read_csv("a,b\n1,2\n")

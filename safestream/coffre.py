"""The vault: one encrypted file, one master password.

The master password never leaves memory. scrypt turns it into a 256-bit key (slowly, on
purpose, to make guessing expensive), then AES-256-GCM encrypts all the boxes at once. GCM
also signs the content: a wrong password or a modified file is refused, never half-read.
"""
import base64
import json
import os
import secrets
import tempfile
import time
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

try:
    import fcntl
except ImportError:  # Windows
    fcntl = None

KDF = {"nom": "scrypt", "n": 2**17, "r": 8, "p": 1}  # about 128 MB of memory per attempt
MIN_MASTER = 12
FIELDS = {"nom": 80, "identifiant": 200, "secret": 1000, "adresse": 500, "note": 4000}


class VaultError(Exception):
    """An error whose message can be shown to the user."""


class WrongPassword(VaultError):
    pass


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _header(kdf: dict, salt: str) -> bytes:
    """Clear part of the file, signed so nobody can weaken the settings unnoticed."""
    return json.dumps({"format": "safestream-1", "kdf": kdf, "sel": salt}, sort_keys=True).encode()


def _derive(password: str, salt: bytes, kdf: dict) -> bytes:
    return Scrypt(salt=salt, length=32, n=kdf["n"], r=kdf["r"], p=kdf["p"]).derive(password.encode("utf-8"))


def check_master(password: str) -> None:
    if len(password) < MIN_MASTER:
        raise VaultError(f"Le mot de passe maître doit faire au moins {MIN_MASTER} caractères.")
    if len(set(password)) < 5:
        raise VaultError("Ce mot de passe maître répète trop les mêmes caractères.")


def clean(data: dict) -> dict:
    box = {}
    for field, limit in FIELDS.items():
        value = data.get(field, "")
        if not isinstance(value, str):
            raise VaultError(f"Le champ « {field} » doit être du texte.")
        value = value if field in ("secret", "note") else value.strip()
        if len(value) > limit:
            raise VaultError(f"Le champ « {field} » dépasse {limit} caractères.")
        box[field] = value
    if not box["nom"]:
        raise VaultError("Donne un nom au casier.")
    if box["adresse"] and not box["adresse"].lower().startswith(("https://", "http://")):
        if "://" in box["adresse"] or box["adresse"].lower().startswith(("javascript:", "data:")):
            raise VaultError("L'adresse doit commencer par https://")
        box["adresse"] = "https://" + box["adresse"]
    return box


class Vault:
    """An open vault. Use Vault.create() or Vault.open()."""

    def __init__(self, path: Path, key: bytes, salt: str, kdf: dict, boxes: list[dict]):
        self.path, self._key, self._salt, self._kdf, self.boxes = path, key, salt, kdf, boxes

    @classmethod
    def create(cls, path: Path, password: str, kdf: dict = KDF) -> "Vault":
        if path.exists():
            raise VaultError("Un coffre existe déjà ici.")
        check_master(password)
        salt = secrets.token_bytes(16)
        vault = cls(path, _derive(password, salt, kdf), _b64(salt), kdf, [])
        vault.save()
        return vault

    @classmethod
    def open(cls, path: Path, password: str) -> "Vault":
        try:
            raw = json.loads(path.read_text("utf-8"))
            kdf, salt = raw["kdf"], raw["sel"]
            nonce, content = base64.b64decode(raw["nonce"]), base64.b64decode(raw["contenu"])
            # Bounds: a booby-trapped file must not be able to eat all the memory.
            if raw["format"] != "safestream-1" or not (2**4 <= kdf["n"] <= 2**20 and kdf["r"] == 8 and 1 <= kdf["p"] <= 4):
                raise ValueError
            key = _derive(password, base64.b64decode(salt), kdf)
        except FileNotFoundError:
            raise VaultError("Aucun coffre à cet endroit.") from None
        except (ValueError, KeyError, TypeError):
            raise VaultError("Ce fichier n'est pas un coffre SafeStream, ou il est abîmé.") from None
        try:
            boxes = json.loads(AESGCM(key).decrypt(nonce, content, _header(kdf, salt)))
        except InvalidTag:
            raise WrongPassword("Mot de passe refusé, ou fichier modifié.") from None
        return cls(path, key, salt, kdf, boxes)

    def save(self) -> None:
        """Write next to the vault, then swap: a power cut never leaves half a file."""
        nonce = secrets.token_bytes(12)
        content = AESGCM(self._key).encrypt(
            nonce, json.dumps(self.boxes, ensure_ascii=False).encode(), _header(self._kdf, self._salt))
        document = json.dumps({"format": "safestream-1", "kdf": self._kdf, "sel": self._salt,
                               "nonce": _b64(nonce), "contenu": _b64(content)}, indent=1)
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd, temporary = tempfile.mkstemp(dir=self.path.parent, prefix=".coffre-")  # mode 0600
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as file:
                file.write(document)
                file.flush()
                os.fsync(file.fileno())
            os.replace(temporary, self.path)
        except BaseException:
            Path(temporary).unlink(missing_ok=True)
            raise

    def _commit(self, boxes: list[dict]) -> None:
        before, self.boxes = self.boxes, boxes
        try:
            self.save()
        except BaseException:
            self.boxes = before  # what is shown stays what is on disk
            raise

    def get(self, box_id: str) -> dict:
        for box in self.boxes:
            if box["id"] == box_id:
                return box
        raise VaultError("Ce casier n'existe pas.")

    def _new(self, data: dict, taken: set[int]) -> dict:
        number = data.get("numero")  # the free box that was clicked, if any
        if type(number) is not int or not 1 <= number <= max(taken, default=0) + 40 or number in taken:
            number = next(n for n in range(1, len(taken) + 2) if n not in taken)
        taken.add(number)
        return clean(data) | {"id": secrets.token_hex(8), "numero": number, "modifie": int(time.time())}

    def add(self, data: dict) -> dict:
        return self.add_many([data])[0]

    def add_many(self, items: list[dict]) -> list[dict]:
        taken = {b["numero"] for b in self.boxes}
        new = [self._new(item, taken) for item in items]
        self._commit(self.boxes + new)
        return new

    def update(self, box_id: str, data: dict) -> dict:
        old = self.get(box_id)
        new = old | clean(old | data) | {"modifie": int(time.time())}
        self._commit([new if b["id"] == box_id else b for b in self.boxes])
        return new

    def remove(self, box_id: str) -> None:
        self.get(box_id)
        self._commit([b for b in self.boxes if b["id"] != box_id])

    def change_master(self, old: str, new: str) -> None:
        if not secrets.compare_digest(_derive(old, base64.b64decode(self._salt), self._kdf), self._key):
            raise WrongPassword("L'ancien mot de passe est refusé.")
        check_master(new)
        previous = self._key, self._salt
        salt = secrets.token_bytes(16)
        self._key, self._salt = _derive(new, salt, self._kdf), _b64(salt)
        try:
            self.save()
        except BaseException:
            self._key, self._salt = previous
            raise


def lock_file(path: Path):
    """One SafeStream at a time per vault, otherwise each would erase the other's changes."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    handle = open(path.with_suffix(".verrou"), "w")
    if fcntl:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            handle.close()
            raise VaultError("Ce coffre est déjà ouvert par un autre SafeStream.") from None
    return handle

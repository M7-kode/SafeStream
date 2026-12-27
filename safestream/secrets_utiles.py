"""Password generator, rough strength estimate, and CSV import from browsers."""
import csv
import io
import math
import secrets
import string

from .coffre import VaultError

# No l, I, 1, O, 0: a password sometimes has to be copied by hand.
LETTERS = "abcdefghijkmnopqrstuvwxyz" + "ABCDEFGHJKLMNPQRSTUVWXYZ"
DIGITS = "23456789"
SYMBOLS = "!#$%&*+-=?@_"


def generate(length: int = 20, symbols: bool = True) -> str:
    if not isinstance(length, int) or not 12 <= length <= 64:
        raise VaultError("La longueur doit être entre 12 et 64.")
    alphabet = LETTERS + DIGITS + (SYMBOLS if symbols else "")
    while True:  # draw again until each family is present
        word = "".join(secrets.choice(alphabet) for _ in range(length))
        if (any(c.islower() for c in word) and any(c.isupper() for c in word) and any(c in DIGITS for c in word)
                and (not symbols or any(c in SYMBOLS for c in word))):
            return word


def is_weak(word: str) -> bool:
    """Optimistic estimate: it catches the obvious cases, it does not prove strength."""
    if not word:
        return False
    pool = sum(size for size, test in (
        (26, any(c in string.ascii_lowercase for c in word)), (26, any(c in string.ascii_uppercase for c in word)),
        (10, any(c in string.digits for c in word)),
        (32, any(c not in string.ascii_letters + string.digits for c in word))) if test)
    return min(len(word), len(set(word)) * 2) * math.log2(pool) < 55


COLUMNS = {"nom": ("name", "title", "nom"), "adresse": ("url", "login_uri", "adresse"),
           "identifiant": ("username", "login_username", "identifiant"),
           "secret": ("password", "login_password", "secret"), "note": ("note", "notes")}


def read_csv(text: str) -> list[dict]:
    """Chrome, Edge, Firefox and Bitwarden exports."""
    rows = csv.DictReader(io.StringIO(text.lstrip("\ufeff")))
    names = {(n or "").strip().lower(): n for n in rows.fieldnames or []}
    found = {field: next((names[c] for c in choices if c in names), None) for field, choices in COLUMNS.items()}
    if not found["secret"]:
        raise VaultError("Ce fichier n'a pas de colonne « password ».")
    boxes = []
    for row in rows:
        box = {field: (row.get(column) or "") if column else "" for field, column in found.items()}
        if not any(box.values()):
            continue
        if not box["nom"].strip():
            box["nom"] = box["adresse"].split("://")[-1].split("/")[0] or box["identifiant"] or "Sans nom"
        box["nom"] = box["nom"].strip()[:80]
        if "://" in box["adresse"] and not box["adresse"].startswith(("http://", "https://")):
            box["note"] = f"{box['note']}\n{box['adresse']}".strip()  # android://..., kept as a note
            box["adresse"] = ""
        boxes.append(box)
    if not boxes:
        raise VaultError("Ce fichier ne contient aucun identifiant.")
    return boxes

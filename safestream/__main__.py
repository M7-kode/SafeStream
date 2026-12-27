import argparse
import os
import sys
import webbrowser
from pathlib import Path

from .coffre import VaultError, lock_file
from .serveur import Server


def default_path() -> Path:
    base = os.environ.get("XDG_DATA_HOME") or Path.home() / ".local/share"
    return Path(base) / "safestream" / "coffre.json"


def main() -> int:
    parser = argparse.ArgumentParser(prog="safestream", description="Coffre-fort local pour tes identifiants.")
    parser.add_argument("--fichier", type=Path, default=default_path(), help="fichier du coffre (défaut : %(default)s)")
    parser.add_argument("--port", type=int, default=8421)
    parser.add_argument("--delai", type=int, default=5, help="minutes sans activité avant fermeture (défaut : 5)")
    parser.add_argument("--sans-navigateur", action="store_true", help="ne pas ouvrir le navigateur")
    args = parser.parse_args()
    if args.delai < 1:
        parser.error("--delai doit valoir au moins 1 minute")
    try:
        lock = lock_file(args.fichier)
        server = Server(args.fichier, args.port, args.delai * 60)
    except VaultError as error:
        print(error, file=sys.stderr)
        return 1
    except OSError as error:
        print(f"Impossible de démarrer sur le port {args.port} : {error.strerror}. Essaie --port 8422.", file=sys.stderr)
        return 1
    address = f"http://127.0.0.1:{server.server_port}/"
    print(f"SafeStream : {address}\nCoffre : {args.fichier}\nCtrl+C pour tout fermer.", flush=True)
    if not args.sans_navigateur:
        webbrowser.open(address)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nCoffre fermé.")
    finally:
        server.close_vault()
        server.server_close()
        lock.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())

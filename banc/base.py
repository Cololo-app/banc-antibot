"""Base SQLite des passages : une ligne par visite de la page de test.

Un passage garde ce que voit le serveur (IP, en-têtes masqués, observations) et ce que mesure
le navigateur (signaux, par groupe), puis le dernier verdict calculé. Les verdicts se
recalculent à la lecture : une règle corrigée s'applique aussi à l'historique.
"""

from __future__ import annotations

import json
import secrets
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional
from zoneinfo import ZoneInfo

PARIS = ZoneInfo("Europe/Paris")

SCHEMA = """
CREATE TABLE IF NOT EXISTS passages (
    id         TEXT PRIMARY KEY,
    cree_le    TEXT NOT NULL,
    maj_le     TEXT NOT NULL,
    etiquette  TEXT,
    ip         TEXT NOT NULL,
    user_agent TEXT,
    en_tetes   TEXT NOT NULL,
    serveur    TEXT NOT NULL,
    signaux    TEXT NOT NULL,
    verdicts   TEXT,
    statut     TEXT
);
CREATE INDEX IF NOT EXISTS passages_cree_le ON passages (cree_le);
"""

CHAMPS_JSON = ("en_tetes", "serveur", "signaux", "verdicts")


def maintenant() -> datetime:
    return datetime.now(timezone.utc)


def nouvel_id(quand: Optional[datetime] = None) -> str:
    """« 20261217-184501-a1b2c3 » : heure de Paris, puis 6 caractères au hasard."""
    quand = (quand or maintenant()).astimezone(PARIS)
    return f"{quand:%Y%m%d-%H%M%S}-{secrets.token_hex(3)}"


class Base:
    def __init__(self, chemin: Path) -> None:
        chemin.parent.mkdir(parents=True, exist_ok=True)
        self._verrou = threading.Lock()
        self._cx = sqlite3.connect(str(chemin), check_same_thread=False, timeout=10)
        self._cx.row_factory = sqlite3.Row
        with self._verrou:
            self._cx.execute("PRAGMA journal_mode=WAL")
            self._cx.executescript(SCHEMA)
            self._cx.commit()

    # -- lecture -----------------------------------------------------------------------------
    @staticmethod
    def _ligne(ligne: Optional[sqlite3.Row]) -> Optional[dict[str, Any]]:
        if ligne is None:
            return None
        p = dict(ligne)
        for champ in CHAMPS_JSON:
            p[champ] = json.loads(p[champ]) if p[champ] else None
        return p

    def lire(self, ident: str) -> Optional[dict[str, Any]]:
        with self._verrou:
            ligne = self._cx.execute("SELECT * FROM passages WHERE id = ?", (ident,)).fetchone()
        return self._ligne(ligne)

    def lister(self, limite: int = 200) -> list[dict[str, Any]]:
        with self._verrou:
            lignes = self._cx.execute(
                "SELECT * FROM passages ORDER BY cree_le DESC LIMIT ?", (limite,)).fetchall()
        return [self._ligne(ligne) for ligne in lignes]

    def compter(self) -> int:
        with self._verrou:
            return self._cx.execute("SELECT COUNT(*) FROM passages").fetchone()[0]

    # -- écriture ----------------------------------------------------------------------------
    def creer(self, p: dict[str, Any]) -> None:
        with self._verrou:
            self._cx.execute(
                "INSERT INTO passages (id, cree_le, maj_le, etiquette, ip, user_agent, en_tetes, serveur,"
                " signaux, verdicts, statut) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (p["id"], p["cree_le"], p["maj_le"], p.get("etiquette"), p["ip"], p.get("user_agent"),
                 json.dumps(p["en_tetes"], ensure_ascii=False), json.dumps(p["serveur"], ensure_ascii=False),
                 json.dumps(p["signaux"], ensure_ascii=False), None, None))
            self._cx.commit()

    def ajouter_signaux(self, ident: str, groupe: str, donnees: dict[str, Any], *, ip: str,
                        cookie_retour: bool, fin: bool) -> Optional[dict[str, Any]]:
        """Range les mesures d'un groupe et note ce que le serveur a vu de l'envoi. Rend le passage."""
        quand = maintenant().isoformat(timespec="milliseconds")
        with self._verrou:
            ligne = self._cx.execute("SELECT * FROM passages WHERE id = ?", (ident,)).fetchone()
            p = self._ligne(ligne)
            if p is None:
                return None
            p["signaux"][groupe] = donnees
            serveur = p["serveur"]
            serveur["envois"] = serveur.get("envois", 0) + 1
            if ip not in serveur.setdefault("ips_vues", []):
                serveur["ips_vues"].append(ip)
            # Le cookie posé à l'ouverture est-il revenu ? Vrai dès qu'un envoi l'a porté.
            serveur["cookie_retour"] = bool(serveur.get("cookie_retour")) or cookie_retour
            if fin and not serveur.get("fin_le"):
                serveur["fin_le"] = quand
            p["maj_le"] = quand
            self._cx.execute(
                "UPDATE passages SET signaux = ?, serveur = ?, maj_le = ? WHERE id = ?",
                (json.dumps(p["signaux"], ensure_ascii=False), json.dumps(serveur, ensure_ascii=False),
                 quand, ident))
            self._cx.commit()
        return p

    def enregistrer_verdicts(self, ident: str, verdicts: dict[str, Any]) -> None:
        with self._verrou:
            self._cx.execute("UPDATE passages SET verdicts = ?, statut = ? WHERE id = ?",
                             (json.dumps(verdicts, ensure_ascii=False), verdicts.get("statut"), ident))
            self._cx.commit()

    def purger(self, jours: int) -> int:
        limite = (maintenant() - timedelta(days=jours)).isoformat(timespec="milliseconds")
        with self._verrou:
            n = self._cx.execute("DELETE FROM passages WHERE cree_le < ?", (limite,)).rowcount
            self._cx.commit()
        return n

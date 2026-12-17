"""Fuseaux horaires par pays, d'après la base tz du système (/usr/share/zoneinfo).

- ``zone.tab`` : pays -> fuseaux (Europe/Paris pour FR) ;
- ``tzdata.zi`` : alias -> nom canonique (Asia/Calcutta -> Asia/Kolkata), car certains
  navigateurs rendent encore les anciens noms.
"""

from __future__ import annotations

from datetime import datetime
from functools import lru_cache
from pathlib import Path
from typing import Optional
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

ZONEINFO = Path("/usr/share/zoneinfo")


@lru_cache(maxsize=1)
def _tables() -> tuple[dict[str, set[str]], dict[str, str]]:
    pays: dict[str, set[str]] = {}
    try:
        for ligne in (ZONEINFO / "zone.tab").read_text().splitlines():
            if ligne.startswith("#") or not ligne.strip():
                continue
            champs = ligne.split("\t")
            if len(champs) >= 3:
                pays.setdefault(champs[0].upper(), set()).add(champs[2])
    except OSError:
        pass
    alias: dict[str, str] = {}
    try:
        for ligne in (ZONEINFO / "tzdata.zi").read_text().splitlines():
            if ligne.startswith("L "):
                _, cible, nom = ligne.split()[:3]
                alias[nom] = cible
    except OSError:
        pass
    return pays, alias


def canonique(fuseau: str) -> str:
    _, alias = _tables()
    vus = set()
    while fuseau in alias and fuseau not in vus:      # un alias peut pointer vers un alias
        vus.add(fuseau)
        fuseau = alias[fuseau]
    return fuseau


def fuseaux_du_pays(code_pays: str) -> set[str]:
    pays, _ = _tables()
    return pays.get((code_pays or "").upper(), set())


def decalage_js_attendu(fuseau: str, quand: datetime) -> Optional[int]:
    """Valeur que doit rendre ``new Date().getTimezoneOffset()`` dans ce fuseau (minutes, signe JS)."""
    try:
        decalage = quand.astimezone(ZoneInfo(fuseau)).utcoffset()
    except (ZoneInfoNotFoundError, ValueError):
        return None
    return -int(decalage.total_seconds() // 60) if decalage is not None else None

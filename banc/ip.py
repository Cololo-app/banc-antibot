"""Fiche d'une adresse IP : où elle est, à qui, de quel type, et sur quelles listes.

Sources, toutes interrogées par le serveur (jamais par la page) :
- DB-IP Lite (pays, région, ville, continent ; AS et opérateur), bases locales mises à jour
  chaque mois, licence CC BY 4.0 : le lien vers DB-IP est affiché sur les pages ;
- la liste officielle des sorties Tor, rechargée toutes les heures ;
- proxycheck.io (type d'IP : mobile « Wireless », box, entreprise, hébergeur ; proxy, VPN…),
  sans clé jusqu'à 100 requêtes par jour : réponses gardées 24 h par IP.
"""

from __future__ import annotations

import asyncio
import gzip
import ipaddress
import json
import logging
import os
import shutil
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

import httpx
import maxminddb

from . import config

log = logging.getLogger("banc.ip")

DOSSIER = config.BASE.parent / "geo"
URL_DBIP = "https://download.db-ip.com/free/dbip-{nom}-lite-{mois}.mmdb.gz"
URL_TOR = "https://check.torproject.org/torbulkexitlist"
URL_PROXYCHECK = "https://proxycheck.io/v3/{ip}"
DUREE_CACHE_PROXYCHECK = 24 * 3600

# --------------------------------------------------------------------------------------------
# Classement des réseaux (AS). Les opérateurs français mélangent souvent fixe et mobile dans un
# même AS : seul Free Mobile a le sien. Pour les autres, l'avis de proxycheck.io tranche.
# --------------------------------------------------------------------------------------------
AS_MOBILES = {51207: "Free Mobile"}
AS_FIXES = {12322: "Free (Freebox)"}
AS_MIXTES = {3215: "Orange", 15557: "SFR", 5410: "Bouygues Telecom"}
AS_HEBERGEURS = {
    16276: "OVH", 24940: "Hetzner", 12876: "Scaleway", 16509: "Amazon AWS", 14618: "Amazon AWS",
    15169: "Google", 396982: "Google Cloud", 8075: "Microsoft Azure", 14061: "DigitalOcean",
    63949: "Akamai Linode", 20473: "Vultr", 51167: "Contabo", 8560: "IONOS", 13335: "Cloudflare",
    31898: "Oracle Cloud", 45102: "Alibaba Cloud", 132203: "Tencent Cloud", 9009: "M247",
    60781: "Leaseweb", 16265: "Leaseweb", 197540: "netcup", 49981: "WorldStream", 53667: "FranTech",
    36352: "ColoCrossing", 212238: "Datacamp", 60068: "CDN77", 62240: "Clouvider", 206264: "Amarutu",
}
MOTS_HEBERGEUR = ("hosting", "cloud", "data center", "datacenter", "server", "vps", "colocation",
                  "dedicated")
TYPES_PROXYCHECK = {"wireless": "mobile", "residential": "fixe", "business": "entreprise",
                    "hosting": "hebergeur"}


def classer_as(numero: Optional[int], organisation: Optional[str]) -> str:
    """mobile, fixe, mixte (fixe ou mobile), hebergeur ou inconnu."""
    if numero in AS_MOBILES:
        return "mobile"
    if numero in AS_FIXES:
        return "fixe"
    if numero in AS_MIXTES:
        return "mixte"
    org = (organisation or "").lower()
    if numero in AS_HEBERGEURS or any(mot in org for mot in MOTS_HEBERGEUR):
        return "hebergeur"
    return "inconnu"


# --------------------------------------------------------------------------------------------
# Bases DB-IP et liste Tor
# --------------------------------------------------------------------------------------------
class Bases:
    def __init__(self, dossier: Path = DOSSIER) -> None:
        self.dossier = dossier
        self._lecteurs: dict[str, Any] = {}
        self._dates: dict[str, float] = {}
        self.tor: Optional[frozenset[str]] = None
        self.tor_date: Optional[float] = None
        self.ouvrir()

    def _chemin(self, nom: str) -> Path:
        return self.dossier / f"dbip-{nom}-lite.mmdb"

    def ouvrir(self) -> None:
        for nom in ("asn", "city"):
            chemin = self._chemin(nom)
            if chemin.exists() and self._dates.get(nom) != chemin.stat().st_mtime:
                ancien = self._lecteurs.get(nom)
                self._lecteurs[nom] = maxminddb.open_database(str(chemin), maxminddb.MODE_MMAP)
                self._dates[nom] = chemin.stat().st_mtime
                if ancien:
                    ancien.close()
        tor = self.dossier / "tor-sorties.txt"
        if tor.exists() and self.tor_date != tor.stat().st_mtime:
            self.tor = frozenset(l.strip() for l in tor.read_text().splitlines() if l.strip())
            self.tor_date = tor.stat().st_mtime

    def etat(self) -> dict[str, Any]:
        sortie = {}
        for nom, lecteur in self._lecteurs.items():
            sortie[f"dbip_{nom}"] = datetime.fromtimestamp(lecteur.metadata().build_epoch, timezone.utc).date().isoformat()
        sortie["tor"] = (f"{len(self.tor)} adresses, {datetime.fromtimestamp(self.tor_date).strftime('%d/%m %H:%M')}"
                         if self.tor is not None else None)
        return sortie

    def fiche_locale(self, ip: str) -> dict[str, Any]:
        """Ce que disent DB-IP et la liste Tor, sans réseau (quelques millisecondes)."""
        fiche: dict[str, Any] = {"ip": ip, "source": "DB-IP Lite"}
        try:
            adresse = ipaddress.ip_address(ip)
        except ValueError:
            return fiche | {"erreur": "adresse illisible"}
        fiche["version"] = adresse.version
        if not adresse.is_global:
            fiche["privee"] = True
        ville = self._lecteurs.get("city") and self._lecteurs["city"].get(ip)
        if ville:
            noms = lambda d: (d or {}).get("names", {})  # noqa: E731
            fiche |= {
                "pays_code": (ville.get("country") or {}).get("iso_code"),
                "pays": noms(ville.get("country")).get("fr") or noms(ville.get("country")).get("en"),
                "region": next((noms(s).get("fr") or noms(s).get("en") for s in ville.get("subdivisions", [])), None),
                "ville": noms(ville.get("city")).get("fr") or noms(ville.get("city")).get("en"),
                "continent": noms(ville.get("continent")).get("fr") or noms(ville.get("continent")).get("en"),
                "latitude": (ville.get("location") or {}).get("latitude"),
                "longitude": (ville.get("location") or {}).get("longitude"),
            }
        reseau = self._lecteurs.get("asn") and self._lecteurs["asn"].get(ip)
        if reseau:
            fiche["as"] = reseau.get("autonomous_system_number")
            fiche["operateur"] = reseau.get("autonomous_system_organization")
        fiche["classe_as"] = classer_as(fiche.get("as"), fiche.get("operateur"))
        fiche["bases"] = bool(self._lecteurs)
        fiche["tor"] = (ip in self.tor) if self.tor is not None else None
        return fiche

    # -- mises à jour (dans un fil, hors de la boucle) --------------------------------------
    def maj_dbip(self, forcer: bool = False) -> list[str]:
        """Télécharge la base du mois si la nôtre est d'un mois précédent. Rend ce qui a changé."""
        mois = datetime.now(timezone.utc).strftime("%Y-%m")
        faits = []
        self.dossier.mkdir(parents=True, exist_ok=True)
        for nom in ("asn", "city"):
            lecteur = self._lecteurs.get(nom)
            if lecteur and not forcer:
                construite = datetime.fromtimestamp(lecteur.metadata().build_epoch, timezone.utc).strftime("%Y-%m")
                if construite >= mois:
                    continue
            provisoire = self.dossier / f".dbip-{nom}.telechargement"
            try:
                with httpx.stream("GET", URL_DBIP.format(nom=nom, mois=mois), timeout=120,
                                  follow_redirects=True) as r:
                    if r.status_code == 404:          # base du mois pas encore publiée
                        continue
                    r.raise_for_status()
                    with open(provisoire, "wb") as f:
                        for morceau in r.iter_bytes(1 << 20):
                            f.write(morceau)
                with gzip.open(provisoire, "rb") as source, open(f"{provisoire}.mmdb", "wb") as cible:
                    shutil.copyfileobj(source, cible, 1 << 20)
                maxminddb.open_database(f"{provisoire}.mmdb").close()       # lisible avant de remplacer
                os.replace(f"{provisoire}.mmdb", self._chemin(nom))
                faits.append(f"{nom} {mois}")
            finally:
                for f in (provisoire, Path(f"{provisoire}.mmdb")):
                    f.unlink(missing_ok=True)
        if faits:
            self.ouvrir()
        return faits

    def maj_tor(self) -> int:
        r = httpx.get(URL_TOR, timeout=30)
        r.raise_for_status()
        adresses = [l.strip() for l in r.text.splitlines() if l.strip() and not l.startswith("#")]
        if len(adresses) < 100:                       # réponse anormale : on garde l'ancienne liste
            raise RuntimeError(f"liste Tor suspecte ({len(adresses)} adresses)")
        self.dossier.mkdir(parents=True, exist_ok=True)
        provisoire = self.dossier / ".tor.telechargement"
        provisoire.write_text("\n".join(adresses) + "\n")
        os.replace(provisoire, self.dossier / "tor-sorties.txt")
        self.ouvrir()
        return len(adresses)


async def boucle_mises_a_jour(bases: Bases) -> None:
    """Toutes les heures : liste Tor ; une fois par jour : base DB-IP du mois si besoin."""
    dernier_dbip = 0.0
    while True:
        try:
            if bases.tor_date is None or time.time() - bases.tor_date > 3600:
                n = await asyncio.to_thread(bases.maj_tor)
                log.info("liste Tor : %d sorties", n)
        except Exception as e:  # noqa: BLE001 — on réessaie à la prochaine heure
            log.warning("liste Tor non mise à jour : %s", e)
        try:
            if time.time() - dernier_dbip > 24 * 3600:
                dernier_dbip = time.time()
                faits = await asyncio.to_thread(bases.maj_dbip)
                if faits:
                    log.info("DB-IP mise à jour : %s", ", ".join(faits))
        except Exception as e:  # noqa: BLE001
            log.warning("DB-IP non mise à jour : %s", e)
        await asyncio.sleep(3600)


# --------------------------------------------------------------------------------------------
# proxycheck.io
# --------------------------------------------------------------------------------------------
_bloque_jusqua = 0.0


async def proxycheck(ip: str, client: httpx.AsyncClient) -> dict[str, Any]:
    """Avis de proxycheck.io sur l'IP : {ok, type, fournisseur, detections, fuseau} ou {ok: False, erreur}."""
    global _bloque_jusqua
    if time.time() < _bloque_jusqua:
        return {"ok": False, "erreur": "quota de proxycheck.io atteint (réessai dans moins d'une heure)"}
    params = {"key": config.PROXYCHECK_CLE} if config.PROXYCHECK_CLE else None
    try:
        r = await client.get(URL_PROXYCHECK.format(ip=ip), params=params, timeout=6)
        donnees = r.json()
    except (httpx.HTTPError, ValueError) as e:
        return {"ok": False, "erreur": f"{type(e).__name__}: {str(e)[:120]}"}
    info = donnees.get(ip) if isinstance(donnees, dict) else None
    if not isinstance(info, dict):
        message = str(donnees.get("message", "réponse sans fiche")) if isinstance(donnees, dict) else "réponse illisible"
        if "limit" in message.lower() or "quer" in message.lower() or r.status_code == 429:
            _bloque_jusqua = time.time() + 3600
        return {"ok": False, "erreur": f"{donnees.get('status', r.status_code) if isinstance(donnees, dict) else r.status_code} : {message[:160]}"}
    reseau = info.get("network") or {}
    lieu = info.get("location") or {}
    return {
        "ok": True,
        "type": reseau.get("type"),
        "classe": TYPES_PROXYCHECK.get(str(reseau.get("type", "")).lower(), "inconnu"),
        "fournisseur": reseau.get("provider"),
        "as": reseau.get("asn"),
        "pays_code": lieu.get("country_code"),
        "fuseau": lieu.get("timezone"),
        "detections": {k: (info.get("detections") or {}).get(k) for k in (
            "proxy", "vpn", "compromised", "scraper", "tor", "hosting", "anonymous", "risk", "confidence")},
        "appareils": info.get("device_estimate"),
    }


def json_court(d: Any) -> str:
    return json.dumps(d, ensure_ascii=False, separators=(",", ":"))

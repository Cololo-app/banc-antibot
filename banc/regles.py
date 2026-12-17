"""Les règles du banc : chaque critère de la boîte de synthèse, coche ou croix.

Les règles vivent ici seulement : la page envoie des mesures brutes, le serveur décide. Une
règle reçoit le passage (ce que le serveur a vu, ce que le navigateur a mesuré) et rend un
statut et une phrase qui dit pourquoi. VERSION change à chaque modification d'une règle.

Statuts : réussi (coche verte), échec (croix rouge), non mesuré (tiret gris, ni pour ni
contre), en attente (la mesure n'est pas encore arrivée).
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import asdict, dataclass
from datetime import datetime
from typing import Any, Callable, Optional

from . import config
from .base import maintenant

VERSION = 1

REUSSI, ECHEC, NON_MESURE, EN_ATTENTE = "reussi", "echec", "non_mesure", "en_attente"
AXES = (("anonymat", "Anonymat"), ("humanisation", "Humanisation"))

# En-têtes que Cloudflare et cloudflared ajoutent eux-mêmes : ils ne disent rien du visiteur.
AJOUTES_PAR_CLOUDFLARE = frozenset({
    "cf-connecting-ip", "cf-connecting-ipv6", "cf-ipcountry", "cf-ray", "cf-visitor", "cdn-loop",
    "cf-warp-tag-id", "cf-ew-via", "cf-worker", "cf-pseudo-ipv4", "x-forwarded-proto",
})

# En-têtes qu'ajoutent les proxys (transparents ou mal réglés) et certains outils de scraping.
EN_TETES_PROXY = frozenset({
    "via", "forwarded", "forwarded-for", "x-forwarded", "x-forwarded-host", "x-forwarded-server",
    "x-real-ip", "client-ip", "x-client-ip", "x-originating-ip", "x-remote-ip", "x-remote-addr",
    "x-proxy-id", "proxy-connection", "x-proxyuser-ip", "x-cluster-client-ip", "true-client-ip",
    "x-bluecoat-via", "proxy-authorization", "x-coming-from", "coming-from", "x-host",
})


@dataclass(frozen=True)
class Verdict:
    code: str
    axe: str
    titre: str
    statut: str
    detail: str


Regle = Callable[[dict[str, Any], datetime], tuple[str, str]]


def _age(p: dict[str, Any], quand: datetime) -> float:
    return (quand - datetime.fromisoformat(p["cree_le"])).total_seconds()


def _surveillee(adresse: str) -> Optional[str]:
    """Nom de l'adresse surveillée (hub, VPS des sites…) qui contient `adresse`, sinon None."""
    try:
        ip = ipaddress.ip_address(adresse.strip().strip("[]"))
    except ValueError:
        return None
    for nom, reseau in config.ADRESSES_SURVEILLEES:
        if ip.version == reseau.version and ip in reseau:
            return nom
    return None


_JETON_IP = re.compile(r"[0-9A-Fa-f:.]{7,45}")


def _adresses_dans(texte: str) -> list[str]:
    sortie = []
    for jeton in _JETON_IP.findall(texte or ""):
        try:
            sortie.append(str(ipaddress.ip_address(jeton)))
        except ValueError:
            continue
    return sortie


# --------------------------------------------------------------------------------------------
# Les critères
# --------------------------------------------------------------------------------------------
def a5_en_tetes_proxy(p: dict[str, Any], quand: datetime) -> tuple[str, str]:
    trouves = []
    cf_ip = None
    xff: list[str] = []
    for nom, valeur in p["en_tetes"]:
        n = nom.lower()
        if n == "cf-connecting-ip":
            cf_ip = valeur.strip()
        elif n == "x-forwarded-for":
            xff += [x.strip() for x in valeur.split(",") if x.strip()]
        elif n in EN_TETES_PROXY:
            trouves.append(f"{nom}: {valeur[:80]}")
    # Cloudflare pose lui-même X-Forwarded-For = IP du visiteur, et l'ajoute au bout d'un
    # X-Forwarded-For déjà présent : toute autre valeur vient du visiteur ou de son proxy.
    if xff and (cf_ip is None or xff != [cf_ip]):
        envoye = xff[:-1] if cf_ip is not None and xff[-1:] == [cf_ip] else xff
        trouves.append(f"X-Forwarded-For: {', '.join(envoye)[:80]}")
    if trouves:
        return ECHEC, "En-têtes de proxy reçus : " + " ; ".join(trouves) + "."
    return REUSSI, "Aucun en-tête de proxy dans la requête (Via, Forwarded, X-Forwarded-For…)."


def a6_adresses_surveillees(p: dict[str, Any], quand: datetime) -> tuple[str, str]:
    if not config.ADRESSES_SURVEILLEES:
        return NON_MESURE, "Aucune adresse à surveiller n'est réglée (BANC_ADRESSES_SURVEILLEES)."
    vues = []
    nom = _surveillee(p["ip"])
    if nom:
        vues.append(f"la connexion vient de « {nom} » ({p['ip']})")
    for entete, valeur in p["en_tetes"]:
        for adresse in _adresses_dans(valeur):
            nom = _surveillee(adresse)
            if nom and adresse != p["ip"]:
                vues.append(f"l'en-tête {entete} contient « {nom} » ({adresse})")
    if vues:
        texte = " ; ".join(dict.fromkeys(vues))
        return ECHEC, texte[0].upper() + texte[1:] + "."
    noms = ", ".join(nom for nom, _ in config.ADRESSES_SURVEILLEES)
    return REUSSI, f"Aucune adresse surveillée ({noms}) dans l'IP de la connexion ni dans les en-têtes."


def h1_navigateur_actif(p: dict[str, Any], quand: datetime) -> tuple[str, str]:
    s = (p.get("signaux") or {}).get("socle")
    if not s:
        if _age(p, quand) < config.DELAI_JS:
            return EN_ATTENTE, "En attente des mesures du JavaScript."
        return ECHEC, (f"Aucun JavaScript exécuté en {config.DELAI_JS:.0f} s : client sans navigateur "
                       "(curl, requests…) ou JavaScript bloqué.")
    manques = []
    if not (p.get("serveur") or {}).get("cookie_retour"):
        manques.append("le cookie posé par le serveur n'est pas revenu")
    if s.get("cookie_actif") is not True:
        manques.append("navigator.cookieEnabled est faux")
    if s.get("cookie_js") is not True:
        manques.append("un cookie écrit en JavaScript ne se relit pas")
    for cle, nom in (("local_storage", "localStorage"), ("session_storage", "sessionStorage"),
                     ("indexed_db", "IndexedDB")):
        valeur = s.get(cle)
        if valeur is not True:
            manques.append(f"{nom} inutilisable" + (f" ({str(valeur)[:40]})" if valeur not in (None, False) else ""))
    if manques:
        return ECHEC, "JavaScript exécuté, mais " + ", ".join(manques) + "."
    return REUSSI, ("JavaScript exécuté ; cookies (serveur et JavaScript), localStorage, sessionStorage "
                    "et IndexedDB fonctionnent.")


# Ordre d'affichage dans la boîte de synthèse.
CRITERES: tuple[tuple[str, str, str, Regle], ...] = (
    ("A5", "anonymat", "Aucun en-tête de proxy", a5_en_tetes_proxy),
    ("A6", "anonymat", "Aucune adresse du hub ni du VPS des sites", a6_adresses_surveillees),
    ("H1", "humanisation", "JavaScript, cookies et stockage acceptés", h1_navigateur_actif),
)


# --------------------------------------------------------------------------------------------
# Synthèse
# --------------------------------------------------------------------------------------------
def evaluer(p: dict[str, Any], quand: Optional[datetime] = None) -> dict[str, Any]:
    quand = quand or maintenant()
    fini = bool((p.get("serveur") or {}).get("fin_le")) or _age(p, quand) >= config.DELAI_JS
    verdicts = []
    for code, axe, titre, regle in CRITERES:
        try:
            statut, detail = regle(p, quand)
        except Exception as e:  # noqa: BLE001 — une règle cassée ne doit pas casser la page
            statut, detail = NON_MESURE, f"Règle en erreur : {type(e).__name__}: {e}"[:200]
        if statut == EN_ATTENTE and fini:
            statut, detail = NON_MESURE, "La mesure n'est pas arrivée."
        verdicts.append(Verdict(code, axe, titre, statut, detail))

    niveaux = {}
    for axe, libelle in AXES:
        du_axe = [v for v in verdicts if v.axe == axe]
        reussis = sum(v.statut == REUSSI for v in du_axe)
        mesures = sum(v.statut in (REUSSI, ECHEC) for v in du_axe)
        niveaux[axe] = {"libelle": libelle, "reussis": reussis, "mesures": mesures}
    echecs = [v for v in verdicts if v.statut == ECHEC]
    non_mesures = [v for v in verdicts if v.statut == NON_MESURE]

    if any(v.statut == EN_ATTENTE for v in verdicts):
        statut, libelle = "en_cours", "Mesures en cours…"
    elif echecs:
        statut = "robot"
        libelle = f"Repérable comme robot : {len(echecs)} critère{'s' if len(echecs) > 1 else ''} en échec"
    else:
        statut, libelle = "humain", "Passe pour un humain"
    resume_niveaux = " · ".join(f"{n['libelle']} {n['reussis']}/{n['mesures']}" for n in niveaux.values())
    if non_mesures:
        resume_niveaux += f" · {len(non_mesures)} non mesuré{'s' if len(non_mesures) > 1 else ''}"
    return {
        "version": VERSION,
        "calcule_le": quand.isoformat(timespec="seconds"),
        "statut": statut,
        "libelle": libelle,
        "niveaux": niveaux,
        "resume_niveaux": resume_niveaux,
        "echecs": [v.code for v in echecs],
        "criteres": [asdict(v) for v in verdicts],
    }

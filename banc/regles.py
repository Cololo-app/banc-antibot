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
from .fuseaux import canonique, decalage_js_attendu, fuseaux_du_pays
from .navigateur import (OSCPU_FIREFOX, PLATEFORMES, PLATEFORMES_CH, PRODUCT_SUB, VENDORS, decoder,
                         majeure)

VERSION = 9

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


adresse_surveillee = _surveillee
PLAGE_PARTAGEE = ipaddress.ip_network("100.64.0.0/10")          # CGNAT des opérateurs, Tailscale


def adresse_publique(adresse: Any) -> bool:
    try:
        return ipaddress.ip_address(str(adresse).strip("[]")).is_global
    except ValueError:
        return False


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
    for c in _candidats(p):
        for adresse in (c.get("adresse"), c.get("adresse_liee")):
            nom = _surveillee(str(adresse or ""))
            if nom:
                vues.append(f"WebRTC annonce l'adresse de « {nom} » ({adresse})")
    for s in _sources_utiles(p):
        nom = _surveillee(s.get("ip", ""))
        if nom and s["ip"] != p["ip"]:
            vues.append(f"l'UDP de WebRTC part de « {nom} » ({s['ip']}), vu par notre serveur STUN")
    for x in (p.get("serveur") or {}).get("resolveurs") or []:
        nom = _surveillee(x.get("ip", ""))
        if nom:
            vues.append(f"la résolution DNS passe par « {nom} » ({x['ip']})")
    reseau = (p.get("signaux") or {}).get("reseau")
    if isinstance(reseau, dict):
        for temoin, cle in (("Cloudflare (trace TLS)", "trace"), ("proxydetect.live", "proxydetect")):
            adresse = str((reseau.get(cle) or {}).get("ip") or "") if isinstance(reseau.get(cle), dict) else ""
            nom = _surveillee(adresse)
            if nom and adresse != p["ip"]:
                vues.append(f"{temoin} voit la connexion venir de « {nom} » ({adresse})")
    for fichier, r in ((p.get("serveur") or {}).get("ressources") or {}).items():
        nom = _surveillee(str(r.get("ip") or ""))
        if nom and r["ip"] != p["ip"]:
            vues.append(f"la ressource {fichier} est chargée depuis « {nom} » ({r['ip']})")
    if vues:
        texte = " ; ".join(dict.fromkeys(vues))
        return ECHEC, texte[0].upper() + texte[1:] + "."
    noms = ", ".join(nom for nom, _ in config.ADRESSES_SURVEILLEES)
    lieux = "l'IP de la connexion et les en-têtes"
    if (p.get("signaux") or {}).get("webrtc"):
        lieux += ", WebRTC et les résolveurs DNS"
    return REUSSI, f"Aucune adresse surveillée ({noms}) dans {lieux}."


# --------------------------------------------------------------------------------------------
# Lot 5 : WebRTC et DNS
# --------------------------------------------------------------------------------------------
MEME_OPERATEUR = ({12322, 51207}, {3215, 5511}, {15557, 8228}, {5410})     # Free, Orange, SFR, Bouygues


def _webrtc(p: dict[str, Any]) -> Optional[dict[str, Any]]:
    w = (p.get("signaux") or {}).get("webrtc")
    return w if isinstance(w, dict) else None


def _recherche(p: dict[str, Any]) -> dict[str, Any]:
    """Recherche auprès des STUN publics (les passages d'avant le 17/12 22 h n'en avaient qu'une)."""
    w = _webrtc(p) or {}
    publics = w.get("publics")
    return publics if isinstance(publics, dict) else w


def _candidats(p: dict[str, Any]) -> list[dict[str, Any]]:
    return [c for c in _recherche(p).get("candidats") or [] if isinstance(c, dict)]


def _sources_utiles(p: dict[str, Any]) -> list[dict[str, Any]]:
    """Sources UDP vues par notre STUN qui prouvent quelque chose : pas celles de la machine du banc,
    qu'un navigateur lancé ici joint en direct, sans passer par son proxy."""
    return [s for s in _reseau_webrtc(p).get("sources") or [] if not s.get("machine_du_banc") or s["ip"] == p["ip"]]


def _reseau_webrtc(p: dict[str, Any]) -> dict[str, Any]:
    return (p.get("serveur") or {}).get("reseau_webrtc") or {}


def meme_operateur(a: Any, b: Any, nom_a: Optional[str] = None, nom_b: Optional[str] = None) -> bool:
    if a and b and (a == b or any(a in g and b in g for g in MEME_OPERATEUR)):
        return True
    premier = lambda n: (n or "").split()[0].lower() if (n or "").split() else ""  # noqa: E731
    return bool(premier(nom_a)) and premier(nom_a) == premier(nom_b)


def _classer_webrtc(p: dict[str, Any], adresse: str) -> str:
    """connexion, double_pile (IPv6/IPv4 du même opérateur), partagee, locale, autre, masquee ou illisible."""
    if adresse.endswith(".local"):
        return "masquee"
    try:
        a, connexion = ipaddress.ip_address(adresse.strip("[]")), ipaddress.ip_address(p["ip"])
    except ValueError:
        return "illisible"
    if a == connexion:
        return "connexion"
    if a.is_unspecified or a.is_loopback:
        return "nulle"
    if a.version == 4 and a in PLAGE_PARTAGEE:
        return "partagee"
    if not a.is_global:
        return "locale"
    f, moi = (_reseau_webrtc(p).get("fiches") or {}).get(adresse) or {}, _fiche(p)
    if a.version != connexion.version and meme_operateur(f.get("as"), moi.get("as"), f.get("operateur"), moi.get("operateur")):
        return "double_pile"
    return "autre"


def _nom_adresse(p: dict[str, Any], adresse: str) -> str:
    f = (_reseau_webrtc(p).get("fiches") or {}).get(adresse) or {}
    return f"{adresse} ({f['operateur']})" if f.get("operateur") else adresse


def a7_webrtc_sans_fuite(p: dict[str, Any], quand: datetime) -> tuple[str, str]:
    w = _webrtc(p)
    if w is None:
        return _attente_js(p, quand, "le test WebRTC")
    if w.get("absent"):
        return REUSSI, "WebRTC est absent de ce navigateur : aucune fuite possible."
    fuites = []
    for c in _candidats(p):
        adresse = str(c.get("adresse") or "")
        classe = _classer_webrtc(p, adresse) if adresse else "nulle"
        if classe == "autre":
            fuites.append(f"WebRTC annonce {_nom_adresse(p, adresse)}, qui n'est pas l'IP de la connexion")
        elif classe == "partagee":
            fuites.append(f"WebRTC annonce {adresse}, une plage partagée (opérateur ou Tailscale)")
        elif classe == "locale":
            fuites.append(f"adresse du réseau local exposée : {adresse}")
        elif classe == "illisible":
            fuites.append(f"adresse illisible annoncée ({adresse[:40]})")
        liee = str(c.get("adresse_liee") or "")
        if liee and _classer_webrtc(p, liee) in ("locale", "autre", "partagee"):
            fuites.append(f"adresse locale exposée par un candidat public : {liee}")
    for s in _sources_utiles(p):
        if _classer_webrtc(p, s["ip"]) not in ("connexion", "double_pile"):
            fuites.append(f"notre serveur STUN voit l'UDP partir de {_nom_adresse(p, s['ip'])}, pas de l'IP de la connexion")
    if fuites:
        return ECHEC, _phrase(list(dict.fromkeys(fuites))[:3])
    masquees = sum(_classer_webrtc(p, str(c.get("adresse") or "")) == "masquee" for c in _candidats(p))
    reste = f" ; {masquees} adresse(s) locale(s) masquée(s) par un nom .local" if masquees else ""
    if _recherche(p).get("erreur"):
        return NON_MESURE, f"Le test WebRTC a échoué ({_recherche(p)['erreur']})."
    return REUSSI, f"Aucune adresse étrangère à la connexion parmi {len(_candidats(p))} trouvée(s){reste}."


def a8_webrtc_comme_un_abonne(p: dict[str, Any], quand: datetime) -> tuple[str, str]:
    w = _webrtc(p)
    if w is None:
        return _attente_js(p, quand, "le test WebRTC")
    if w.get("absent"):
        return ECHEC, "WebRTC est absent, alors que tous les navigateurs courants l'ont."
    if _recherche(p).get("erreur"):
        return NON_MESURE, f"Le test WebRTC a échoué ({_recherche(p)['erreur']})."
    r = _reseau_webrtc(p)
    leurre, annoncees = r.get("leurre"), r.get("annoncees_pour_le_leurre") or []
    reecrites = [a for a in annoncees if a != leurre]
    if leurre and reecrites:
        return ECHEC, (f"Le navigateur réécrit ses adresses WebRTC : notre serveur STUN lui a répondu {leurre}, "
                       f"il annonce {reecrites[0]}.")
    publics = [c for c in _candidats(p) if c.get("type") in ("srflx", "prflx") and adresse_publique(c.get("adresse"))]
    if not publics:
        udp = any(c.get("protocole") == "udp" for c in _candidats(p))
        pourquoi = ("aucun serveur STUN ne répond" if udp else "il n'essaie même pas l'UDP, comme un navigateur "
                    "forcé de passer par son proxy")
        return ECHEC, f"WebRTC muet : {pourquoi}, alors que chez un abonné il trouve l'adresse publique en une fraction de seconde."
    bonnes = [c for c in publics if _classer_webrtc(p, c["adresse"]) in ("connexion", "double_pile")]
    if not bonnes:
        return ECHEC, f"L'adresse publique trouvée ({publics[0]['adresse']}) n'est pas celle de la connexion ({p['ip']})."
    sources = _sources_utiles(p)
    if sources and not any(_classer_webrtc(p, s["ip"]) in ("connexion", "double_pile") for s in sources):
        return ECHEC, (f"Adresse annoncée {bonnes[0]['adresse']}, mais notre serveur STUN voit l'UDP partir de "
                       f"{_nom_adresse(p, sources[0]['ip'])}.")
    meilleure = min(bonnes, key=lambda c: c.get("delai_ms") if isinstance(c.get("delai_ms"), int) else 10**9)
    temps = f" en {meilleure['delai_ms']} ms" if isinstance(meilleure.get("delai_ms"), int) else ""
    if sources:
        suite = " ; notre serveur STUN voit bien l'UDP partir de cette adresse"
    elif r.get("sources"):
        suite = " ; adresses annoncées sans réécriture (notre serveur, sur la même machine que ce navigateur, est joint en direct)"
    else:
        suite = " ; notre serveur STUN n'a rien reçu" if r.get("stun_actif") else ""
    return REUSSI, f"Adresse publique {meilleure['adresse']} trouvée{temps}, celle de la connexion{suite}."


def _resolveurs(p: dict[str, Any]) -> Optional[list[dict[str, Any]]]:
    return (p.get("serveur") or {}).get("resolveurs")


def _liste_operateurs(resolveurs: list[dict[str, Any]]) -> str:
    comptes: dict[str, int] = {}
    for x in resolveurs:
        comptes[x.get("operateur") or "opérateur inconnu"] = comptes.get(x.get("operateur") or "opérateur inconnu", 0) + 1
    return ", ".join(f"{nom} ({n})" for nom, n in sorted(comptes.items(), key=lambda c: -c[1])[:3])


def a9_dns_sans_fuite(p: dict[str, Any], quand: datetime) -> tuple[str, str]:
    if not (p.get("signaux") or {}).get("dns"):
        return _attente_js(p, quand, "les résolveurs DNS")
    resolveurs = _resolveurs(p) or []
    if not resolveurs:
        return NON_MESURE, "Aucun résolveur DNS vu : ipleak.net n'a pas répondu à temps."
    fuites = [x for x in resolveurs if x.get("surveillee") or x.get("as") in config.AS_A_NOUS]
    if fuites:
        return ECHEC, (f"La résolution DNS passe par {fuites[0].get('operateur') or 'notre hébergeur'} ({fuites[0]['ip']}) : "
                       "c'est chez nous, les noms sont résolus par le hub et non par le modem.")
    return REUSSI, f"{len(resolveurs)} résolveur(s) DNS vu(s), aucun chez nous : {_liste_operateurs(resolveurs)}."


def a10_dns_operateur(p: dict[str, Any], quand: datetime) -> tuple[str, str]:
    if not (p.get("signaux") or {}).get("dns"):
        return _attente_js(p, quand, "les résolveurs DNS")
    resolveurs = _resolveurs(p) or []
    if not resolveurs:
        return NON_MESURE, "Aucun résolveur DNS vu : ipleak.net n'a pas répondu à temps."
    f = _fiche(p)
    if not f.get("as"):
        return NON_MESURE, "Opérateur de la connexion inconnu : rien à comparer."
    siens = [x for x in resolveurs if meme_operateur(x.get("as"), f.get("as"), x.get("operateur"), f.get("operateur"))]
    if siens:
        return REUSSI, f"Résolveur DNS de l'opérateur : {siens[0].get('operateur')} ({siens[0]['ip']})."
    return ECHEC, (f"Résolveurs DNS chez {_liste_operateurs(resolveurs)}, pas chez {f.get('operateur')} : "
                   "le téléphone ou la box d'un abonné prend d'ordinaire ceux de son opérateur.")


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


# --------------------------------------------------------------------------------------------
# Lot 2 : IP et géographie
# --------------------------------------------------------------------------------------------
# Langues plausibles en première position selon le pays de l'IP (sous-étiquette principale).
LANGUES_PAYS = {
    "FR": {"fr"}, "MC": {"fr"}, "BE": {"fr", "nl", "de"}, "LU": {"fr", "de", "lb"},
    "CH": {"de", "fr", "it", "rm"}, "CA": {"en", "fr"}, "US": {"en", "es"}, "GB": {"en"},
    "IE": {"en", "ga"}, "DE": {"de"}, "AT": {"de"}, "ES": {"es", "ca", "eu", "gl"}, "IT": {"it"},
    "PT": {"pt"}, "BR": {"pt"}, "NL": {"nl"}, "PL": {"pl"},
}


def _fiche(p: dict[str, Any]) -> dict[str, Any]:
    return (p.get("serveur") or {}).get("ip_info") or {}


def _avis(p: dict[str, Any]) -> Optional[dict[str, Any]]:
    return (p.get("serveur") or {}).get("proxycheck")


def _operateur(f: dict[str, Any]) -> str:
    if f.get("operateur"):
        return f"{f['operateur']} (AS{f.get('as')})"
    return "opérateur inconnu"


def _utc(decalage_js: int) -> str:
    minutes = -decalage_js
    signe = "+" if minutes >= 0 else "-"
    h, m = divmod(abs(minutes), 60)
    return "UTC" if minutes == 0 else f"UTC{signe}{h}" + (f":{m:02d}" if m else "")


def _phrase(morceaux: list[str]) -> str:
    """Morceaux reliés par « ; », majuscule au début sauf si le texte commence par du code."""
    texte = " ; ".join(morceaux)
    premier = texte.split(" ", 1)[0]
    if "." not in premier and "(" not in premier:
        texte = texte[:1].upper() + texte[1:]
    return texte + "."


def _attente_js(p: dict[str, Any], quand: datetime, quoi: str) -> tuple[str, str]:
    if _age(p, quand) < config.DELAI_JS and not (p.get("serveur") or {}).get("fin_le"):
        return EN_ATTENTE, f"En attente : {quoi}."
    return NON_MESURE, f"Non reçu : {quoi} (pas de JavaScript ?)."


def a1_ip_mobile(p: dict[str, Any], quand: datetime) -> tuple[str, str]:
    f = _fiche(p)
    if f.get("privee"):
        return NON_MESURE, f"Adresse locale ou privée ({p['ip']}) : essai hors Internet."
    if not f.get("bases"):
        return NON_MESURE, "Base DB-IP absente : type d'IP inconnu."
    avis = _avis(p)
    classe = f.get("classe_as")
    classe_avis = avis.get("classe") if avis and avis.get("ok") else None
    if avis and avis.get("ok") and (avis.get("detections") or {}).get("hosting"):
        classe_avis = "hebergeur"
    texte_avis = f" ; proxycheck.io : {avis.get('type')}" if classe_avis else ""
    operateur = _operateur(f)
    if "hebergeur" in (classe, classe_avis):
        return ECHEC, f"IP d'hébergeur : {operateur}{texte_avis}."
    if "mobile" in (classe, classe_avis):
        return REUSSI, f"IP mobile : {operateur}{texte_avis}."
    if "fixe" in (classe, classe_avis):
        return ECHEC, f"IP de box fixe : {operateur}{texte_avis}."
    if classe_avis == "entreprise":
        return ECHEC, f"IP de réseau d'entreprise : {operateur}{texte_avis}."
    if avis is None:
        return EN_ATTENTE, f"En attente de l'avis de proxycheck.io sur {operateur}."
    if not avis.get("ok"):
        return NON_MESURE, f"{operateur} : type indéterminé, proxycheck.io indisponible ({avis.get('erreur')})."
    return NON_MESURE, f"Type d'IP inconnu : {operateur}{texte_avis}."


def a2_listes(p: dict[str, Any], quand: datetime) -> tuple[str, str]:
    f = _fiche(p)
    if f.get("privee"):
        return NON_MESURE, "Adresse locale ou privée : pas de liste à consulter."
    avis = _avis(p)
    raisons = []
    if f.get("tor"):
        raisons.append("sortie Tor (liste officielle)")
    risque = None
    if avis and avis.get("ok"):
        d = avis.get("detections") or {}
        for cle, nom in (("proxy", "proxy"), ("vpn", "VPN"), ("tor", "Tor"), ("compromised", "machine compromise"),
                         ("scraper", "scraper"), ("anonymous", "anonymiseur")):
            if d.get(cle):
                raisons.append(f"{nom} selon proxycheck.io")
        risque = d.get("risk")
        if isinstance(risque, (int, float)) and risque >= 67:
            raisons.append(f"risque {risque}/100 selon proxycheck.io")
    if raisons:
        return ECHEC, "IP listée : " + ", ".join(raisons) + "."
    tor = {True: "sortie Tor", False: "absente de la liste Tor", None: "liste Tor indisponible"}[f.get("tor")]
    if avis is None:
        return EN_ATTENTE, f"En attente de proxycheck.io ({tor})."
    if not avis.get("ok"):
        return NON_MESURE, f"proxycheck.io indisponible ({avis.get('erreur')}) ; {tor}."
    return REUSSI, f"Ni proxy, ni VPN, ni Tor selon proxycheck.io (risque {risque}/100) ; {tor}."


def a3_pays_fuseau(p: dict[str, Any], quand: datetime) -> tuple[str, str]:
    f = _fiche(p)
    if f.get("privee"):
        return NON_MESURE, "Adresse locale ou privée : pas de pays."
    if not f.get("pays_code"):
        return NON_MESURE, "Pays de l'IP inconnu (base DB-IP absente ou adresse inconnue)."
    g = (p.get("signaux") or {}).get("geo")
    if not g:
        return _attente_js(p, quand, "le fuseau du navigateur")
    pays, nom_pays = f["pays_code"], f.get("pays") or f["pays_code"]
    problemes = []
    if pays != config.PAYS_ATTENDU:
        problemes.append(f"IP en {nom_pays} ({pays}), attendu {config.PAYS_ATTENDU}")
    fuseau = str(g.get("fuseau") or "")
    attendus = fuseaux_du_pays(pays)
    decalage = g.get("decalage_min")
    if not fuseau:
        problemes.append("le navigateur ne donne pas de fuseau")
    elif attendus and canonique(fuseau) not in attendus:
        problemes.append(f"fuseau du navigateur {fuseau}, hors du pays de l'IP ({', '.join(sorted(attendus))[:60]})")
    attendu = decalage_js_attendu(canonique(fuseau), quand) if fuseau else None
    if isinstance(decalage, int) and attendu is not None and decalage != attendu:
        problemes.append(f"décalage {_utc(decalage)} incohérent avec {fuseau} ({_utc(attendu)})")
    ecart = (p.get("serveur") or {}).get("horloge_ecart_ms")
    if isinstance(ecart, (int, float)) and abs(ecart) > config.ECART_HORLOGE_MAX_S * 1000:
        problemes.append(f"horloge du navigateur décalée de {ecart / 1000:+.0f} s")
    if problemes:
        return ECHEC, _phrase(problemes)
    lieu = ", ".join(x for x in (f.get("ville"), nom_pays) if x)
    horloge = f" ; horloge à {abs(ecart) / 1000:.1f} s près".replace(".", ",") if isinstance(ecart, (int, float)) else ""
    return REUSSI, f"IP en {lieu} ; fuseau {fuseau} ({_utc(decalage) if isinstance(decalage, int) else '?'}) cohérent{horloge}."


def _accept_language(p: dict[str, Any]) -> str:
    return next((v for n, v in p.get("en_tetes") or [] if n.lower() == "accept-language"), "")


def a4_langues(p: dict[str, Any], quand: datetime) -> tuple[str, str]:
    g = (p.get("signaux") or {}).get("geo")
    if not g:
        return _attente_js(p, quand, "les langues du navigateur")
    langues = [str(x) for x in (g.get("langues") or [])]
    entete = _accept_language(p)
    tags = [t.split(";")[0].strip() for t in entete.split(",") if t.strip()]
    problemes = []
    if not langues:
        problemes.append("navigator.languages est vide (signe classique de robot)")
    elif g.get("langue") and str(g["langue"]).lower() != langues[0].lower():
        problemes.append(f"navigator.language ({g['langue']}) n'est pas la première de navigator.languages ({langues[0]})")
    if not tags:
        problemes.append("aucun en-tête Accept-Language")
    elif langues and [t.lower() for t in tags] != [l.lower() for l in langues[:len(tags)]]:
        problemes.append(f"en-tête Accept-Language ({entete[:60]}) différent de navigator.languages ({', '.join(langues)[:60]})")
    f = _fiche(p)
    premiere = (langues or tags or [""])[0].split("-")[0].lower()
    plausibles = LANGUES_PAYS.get(f.get("pays_code") or "")
    if plausibles and premiere and premiere not in plausibles:
        problemes.append(f"langue principale « {premiere} » peu probable pour une IP en {f.get('pays') or f.get('pays_code')}")
    if problemes:
        return ECHEC, _phrase(problemes)
    pays = f" et cohérentes avec une IP en {f.get('pays')}" if plausibles else ""
    return REUSSI, f"Langues {', '.join(langues)} : identiques à l'en-tête Accept-Language{pays}."


# --------------------------------------------------------------------------------------------
# Lot 3 : User-Agent et identité
# --------------------------------------------------------------------------------------------
def _identite(p: dict[str, Any]) -> Optional[dict[str, Any]]:
    ident = (p.get("signaux") or {}).get("identite")
    return ident if isinstance(ident, dict) else None


def _moteur_reel(m: dict[str, Any]) -> Optional[str]:
    if m.get("gecko") is True:
        return "Gecko"
    if m.get("blink") is True:
        return "Blink"
    if m.get("webkit") is True:
        return "WebKit"
    return None


def _en_tete(p: dict[str, Any], nom: str) -> Optional[str]:
    return next((v for n, v in p.get("en_tetes") or [] if n.lower() == nom), None)


def h2_user_agent(p: dict[str, Any], quand: datetime) -> tuple[str, str]:
    ua = p.get("user_agent") or ""
    d = decoder(ua)
    problemes = []
    if d["robot"]:
        problemes.append(f"le User-Agent annonce un robot ou un navigateur sans affichage ({d['navigateur'] or ua[:40] or 'vide'})")
    ident = _identite(p)
    if not ident:
        if problemes:
            return ECHEC, _phrase(problemes)
        return _attente_js(p, quand, "l'identité du navigateur")
    nav = ident.get("navigateur") or {}
    moteur = ident.get("moteur") or {}
    ch = ident.get("client_hints")
    if nav.get("ua") != ua:
        problemes.append("le User-Agent de l'en-tête diffère de navigator.userAgent")
    reel = _moteur_reel(moteur)
    if d["moteur"] and reel and reel != d["moteur"]:
        problemes.append(f"moteur réel {reel}, alors que le User-Agent annonce {d['navigateur']} ({d['moteur']})")
    longueur = moteur.get("eval_longueur")
    attendue = {"Blink": 33, "Gecko": 37, "WebKit": 37}.get(d["moteur"] or "")
    if attendue and isinstance(longueur, int) and longueur != attendue:
        problemes.append(f"eval.toString() fait {longueur} caractères, {attendue} attendus pour {d['moteur']}")
    plateforme = nav.get("platform")
    attendues = PLATEFORMES.get(d["systeme"] or "")
    if attendues and plateforme not in attendues:
        problemes.append(f"navigator.platform « {plateforme} » incohérent avec {d['systeme']}")
    if d["moteur"] == "Gecko":
        oscpu, motif = nav.get("oscpu"), OSCPU_FIREFOX.get(d["systeme"] or "")
        if oscpu is None:
            problemes.append("navigator.oscpu absent, alors que Firefox le donne toujours")
        elif motif and not re.match(motif, str(oscpu)):
            problemes.append(f"navigator.oscpu « {oscpu} » incohérent avec {d['systeme']}")
    elif nav.get("oscpu") is not None:
        problemes.append(f"navigator.oscpu présent (propre à Firefox), alors que le User-Agent annonce {d['navigateur']}")
    if d["moteur"] in VENDORS and nav.get("vendor") not in VENDORS[d["moteur"]]:
        problemes.append(f"navigator.vendor « {nav.get('vendor')} » incohérent avec {d['moteur']}")
    if d["moteur"] in PRODUCT_SUB and nav.get("product_sub") not in (None, PRODUCT_SUB[d["moteur"]]):
        problemes.append(f"navigator.productSub « {nav.get('product_sub')} » incohérent avec {d['moteur']}")
    ios = d["systeme"] in ("iOS", "iPadOS")
    sec_ch = _en_tete(p, "sec-ch-ua")
    if d["moteur"] == "Blink" and not ios:
        if not isinstance(ch, dict):
            problemes.append("pas de Client Hints (navigator.userAgentData), alors que le User-Agent annonce Chromium")
        else:
            plateforme_ch = PLATEFORMES_CH.get(d["systeme"] or "")
            if plateforme_ch and ch.get("plateforme") != plateforme_ch:
                problemes.append(f"Client Hints : plateforme « {ch.get('plateforme')} » au lieu de « {plateforme_ch} »")
            if isinstance(ch.get("mobile"), bool) and ch["mobile"] != (d["appareil"] == "mobile"):
                problemes.append("Client Hints : drapeau mobile contraire au User-Agent")
            majeures = {majeure(str(m).rsplit(" ", 1)[-1]) for m in ch.get("marques") or []
                        if re.search(r"Chrom|Edge|Opera", str(m))}
            if majeure(d["version"]) and majeures and majeure(d["version"]) not in majeures:
                problemes.append(f"Client Hints : version {sorted(m for m in majeures if m)} au lieu de {majeure(d['version'])}")
        if sec_ch is None:
            problemes.append("pas d'en-tête Sec-CH-UA, alors que Chromium l'envoie toujours en HTTPS")
    else:
        if isinstance(ch, dict):
            problemes.append(f"Client Hints présents (propres à Chromium), alors que le User-Agent annonce {d['navigateur']}")
        if sec_ch is not None:
            problemes.append(f"en-tête Sec-CH-UA (propre à Chromium), alors que le User-Agent annonce {d['navigateur']}")
    if problemes:
        return ECHEC, _phrase(problemes)
    systeme = " ".join(x for x in (d["systeme"], d["version_systeme"]) if x)
    return REUSSI, (f"{d['navigateur']} {majeure(d['version'])} sur {systeme} : en-tête, JavaScript, moteur réel "
                    f"({reel}), plateforme ({plateforme}) et Client Hints cohérents.")


def h3_mensonges(p: dict[str, Any], quand: datetime) -> tuple[str, str]:
    ident = _identite(p)
    if not ident:
        return _attente_js(p, quand, "les contrôles de mensonges")
    controle = ident.get("mensonges")
    if not isinstance(controle, dict) or "verifies" not in controle:
        return NON_MESURE, "Le contrôle des mensonges n'a pas pu tourner."
    problemes = [str(x) for x in controle.get("mensonges") or []]
    nav = ident.get("navigateur") or {}
    ecran = ident.get("ecran") or {}
    fuseau = ((p.get("signaux") or {}).get("geo") or {}).get("fuseau")
    page = {"ua": nav.get("ua"), "platform": nav.get("platform"), "langues": nav.get("langues"),
            "coeurs": nav.get("coeurs"), "memoire": nav.get("memoire"), "webdriver": nav.get("webdriver"),
            "ecran": [ecran.get("largeur"), ecran.get("hauteur")], "fuseau": fuseau}
    absents = []
    for nom, contexte, champs in (("iframe", ident.get("iframe"), ("ua", "platform", "langues", "coeurs", "memoire", "webdriver", "ecran", "fuseau")),
                                  ("Worker", ident.get("worker"), ("ua", "platform", "langues", "coeurs", "memoire", "fuseau"))):
        if not isinstance(contexte, dict) or contexte.get("erreur"):
            absents.append(f"{nom} : {contexte.get('erreur') if isinstance(contexte, dict) else 'absent'}")
            continue
        for champ in champs:
            if champ not in contexte or (champ == "fuseau" and page["fuseau"] is None):
                continue
            if contexte[champ] != page[champ]:
                problemes.append(f"{nom} : {champ} différent ({str(contexte[champ])[:40]} au lieu de {str(page[champ])[:40]})")
    if problemes:
        reste = f" (+{len(problemes) - 4} autres)" if len(problemes) > 4 else ""
        return ECHEC, _phrase(problemes[:4])[:-1] + reste + "."
    contextes = "iframe et Worker identiques à la page" if not absents else "; ".join(absents)
    return REUSSI, (f"Aucun mensonge : {controle['verifies']} propriétés et fonctions natives vérifiées ; "
                    f"{contextes}.")


def h4_ecran_materiel(p: dict[str, Any], quand: datetime) -> tuple[str, str]:
    ident = _identite(p)
    if not ident:
        return _attente_js(p, quand, "l'écran et le matériel")
    e = ident.get("ecran") or {}
    nav = ident.get("navigateur") or {}
    perms = ident.get("permissions") or {}
    appareil = decoder(p.get("user_agent"))["appareil"]
    nombre = lambda x: isinstance(x, (int, float)) and not isinstance(x, bool)  # noqa: E731
    problemes = []
    largeur, hauteur = e.get("largeur"), e.get("hauteur")
    if not (nombre(largeur) and nombre(hauteur)) or not largeur or not hauteur:
        problemes.append("écran de taille nulle ou illisible")
    elif (largeur, hauteur) == (800, 600):
        pass                                   # taille par défaut des navigateurs sans affichage : H8
    elif appareil == "bureau" and (largeur < 1024 or hauteur < 600):
        problemes.append(f"écran de {largeur}×{hauteur}, trop petit pour un ordinateur")
    ext = e.get("exterieur") or [None, None]
    inte = e.get("interieur") or [None, None]
    if all(nombre(x) for x in ext) and (ext[0] == 0 or ext[1] == 0):
        pass                                   # fenêtre de taille nulle : H8
    elif all(nombre(x) for x in ext + inte) and (inte[0] > ext[0] + 1 or inte[1] > ext[1] + 1):
        problemes.append("page plus grande que la fenêtre qui la contient")
    if nombre(largeur) and all(nombre(x) for x in ext) and largeur and ext[0] > largeur * 1.1 + 20:
        problemes.append(f"fenêtre de {ext[0]} px de large sur un écran de {largeur} px")
    dispo = (e.get("largeur_dispo"), e.get("hauteur_dispo"))
    if all(nombre(x) for x in dispo) and nombre(largeur) and nombre(hauteur) and (dispo[0] > largeur or dispo[1] > hauteur):
        problemes.append("zone utile plus grande que l'écran")
    if not nombre(e.get("ratio")) or not 0 < e["ratio"] <= 6:
        problemes.append(f"rapport de pixels impossible ({e.get('ratio')})")
    if e.get("profondeur") not in (24, 30, 32, 48):
        problemes.append(f"profondeur de couleur inhabituelle ({e.get('profondeur')} bits)")
    coeurs = nav.get("coeurs")
    if not nombre(coeurs) or not 1 <= coeurs <= 256:
        problemes.append(f"nombre de cœurs impossible ({coeurs})")
    points = nav.get("points_tactiles")
    if appareil in ("mobile", "tablette"):
        if points == 0:
            problemes.append("appareil mobile sans écran tactile (maxTouchPoints = 0)")
        if e.get("pointeur_fin") is True and e.get("pointeur_grossier") is False:
            problemes.append("appareil mobile piloté par une souris (pointeur fin)")
    elif appareil == "bureau" and e.get("pointeur_fin") is False and e.get("pointeur_grossier") is True:
        problemes.append("ordinateur sans souris ni pavé tactile (pointeur grossier seulement)")
    for nom, lisible in (("geolocation", "géolocalisation"), ("camera", "caméra"), ("microphone", "micro")):
        if perms.get(nom) == "granted":
            problemes.append(f"{lisible} déjà autorisée alors que ce site ne l'a jamais demandée")
    if problemes:
        return ECHEC, _phrase(problemes)
    barre = (" ; pas de barre des tâches" if nombre(hauteur) and dispo[1] == hauteur and appareil == "bureau" else "")
    return REUSSI, (f"Écran {largeur}×{hauteur} (zone utile {dispo[0]}×{dispo[1]}), fenêtre {ext[0]}×{ext[1]}, "
                    f"{coeurs} cœurs, {points} point(s) tactile(s), permissions par défaut{barre}.")


# --------------------------------------------------------------------------------------------
# Lot 4 : empreinte
# --------------------------------------------------------------------------------------------
VERDICTS_EMPREINTE = {
    "brouille": "brouillé : les valeurs relues ne sont pas celles qui ont été dessinées (bruit ajouté)",
    "instable": "instable : deux lectures identiques donnent des résultats différents",
    "bloque": "bloqué par le navigateur",
    "absent": "absent",
}
MOTIF_CARTE_LOGICIELLE = re.compile(
    r"SwiftShader|llvmpipe|softpipe|Basic Render|OffScreen|VMware|VirtualBox|Parallels|virtio|Bochs", re.I)
POLICES_MAC_FORTES = {"Menlo", "Monaco", "Geneva", "PingFang SC", "Apple Color Emoji", "Hiragino Sans",
                      "Lucida Grande", "Skia", "Zapfino"}


def _empreinte(p: dict[str, Any]) -> Optional[dict[str, Any]]:
    e = (p.get("signaux") or {}).get("empreinte")
    return e if isinstance(e, dict) else None


def h5_empreinte_lisible(p: dict[str, Any], quand: datetime) -> tuple[str, str]:
    e = _empreinte(p)
    if not e:
        return _attente_js(p, quand, "l'empreinte (canvas, WebGL, audio)")
    problemes = []
    for nom, cle in (("Canvas", "canvas"), ("WebGL", "webgl"), ("Audio", "audio")):
        v = e.get(cle) if isinstance(e.get(cle), dict) else {}
        verdict = v.get("verdict", "absent")
        if verdict != "lu":
            problemes.append(f"{nom} {VERDICTS_EMPREINTE.get(verdict, verdict)}"
                             + (f" ({v['erreur']})" if v.get("erreur") else ""))
    # WebGL 2 : son absence ne compte pas, mais un bruit ou un blocage oui.
    v2 = e.get("webgl2") if isinstance(e.get("webgl2"), dict) else {}
    if v2.get("verdict") in ("brouille", "instable"):
        problemes.append(f"WebGL 2 {VERDICTS_EMPREINTE[v2['verdict']]}")
    if problemes:
        return ECHEC, _phrase(problemes)
    return REUSSI, ("Canvas, WebGL et audio rendent exactement les valeurs dessinées, deux fois de suite "
                    f"(empreinte {str(e.get('instantane') or '?')[:12]}).")


def h6_systeme(p: dict[str, Any], quand: datetime) -> tuple[str, str]:
    e = _empreinte(p)
    if not e:
        return _attente_js(p, quand, "les polices, la carte graphique et les voix")
    d = decoder(p.get("user_agent"))
    systeme = d["systeme"]
    problemes, details = [], []

    presentes = (e.get("polices") or {}).get("presentes") or {}
    nombre = {os: len(liste) for os, liste in presentes.items()}
    if systeme == "Windows":
        details.append(f"{nombre.get('Windows', 0)} polices Windows sur 25")
        if nombre.get("Windows", 0) < 5:
            problemes.append(f"presque aucune police de Windows ({nombre.get('Windows', 0)} sur 25 : "
                             f"{', '.join(presentes.get('Windows', [])) or 'aucune'})")
        if len(POLICES_MAC_FORTES & set(presentes.get("macOS", []))) >= 3:
            problemes.append("polices propres à macOS sur un Windows annoncé")
    elif systeme == "macOS":
        details.append(f"{nombre.get('macOS', 0)} polices macOS sur 15")
        if nombre.get("macOS", 0) < 5:
            problemes.append(f"presque aucune police de macOS ({nombre.get('macOS', 0)} sur 15)")
        if nombre.get("Windows", 0) >= 10:
            problemes.append("polices propres à Windows sur un macOS annoncé")
    elif systeme == "Linux" and nombre.get("Windows", 0) >= 10:
        problemes.append("polices propres à Windows sur un Linux annoncé")

    g = e.get("webgl") if isinstance(e.get("webgl"), dict) else {}
    carte, vendeur = str(g.get("carte") or ""), str(g.get("vendeur") or "")
    if carte:
        details.append(carte[:70])
        if MOTIF_CARTE_LOGICIELLE.search(carte):
            pass                               # rendu logiciel ou machine virtuelle : H8
        elif systeme == "Windows" and not re.search(r"Direct3D|D3D", carte):
            problemes.append(f"carte graphique « {carte[:60]} » sans Direct3D, sur un Windows annoncé")
        elif systeme in ("macOS", "iOS", "iPadOS") and re.search(r"Direct3D|Mesa", carte):
            problemes.append(f"carte graphique « {carte[:60]} » impossible sur {systeme}")
        elif systeme in ("Linux", "Android", "ChromeOS") and re.search(r"Direct3D|Metal", carte):
            problemes.append(f"carte graphique « {carte[:60]} » impossible sur {systeme}")
        marque = re.search(r"\(([^()]+)\)", vendeur)
        if marque and "ANGLE" in carte and marque.group(1).split()[0].lower() not in carte.lower():
            problemes.append(f"vendeur « {vendeur} » contredit par la carte « {carte[:50]} »")
        w = e.get("carte_worker") if isinstance(e.get("carte_worker"), dict) else {}
        if w.get("carte") and (w["carte"] != g.get("carte") or w.get("vendeur") != g.get("vendeur")):
            problemes.append(f"carte graphique différente dans un Worker ({str(w['carte'])[:60]})")

    voix = e.get("voix") if isinstance(e.get("voix"), dict) else {}
    noms = [str(n) for n in voix.get("noms") or []]
    if systeme in ("Windows", "macOS"):
        if not voix.get("nombre"):
            problemes.append(f"aucune voix de synthèse, alors que {systeme} en a toujours")
        elif systeme == "Windows" and not any(n.startswith("Microsoft") for n in noms):
            problemes.append(f"aucune voix de Microsoft parmi {len(noms)} ({', '.join(noms[:2])}…)")
        elif systeme == "Windows":
            details.append(f"{sum(n.startswith('Microsoft') for n in noms)} voix Microsoft")
    if systeme in ("macOS", "Linux") and any(n.startswith("Microsoft") for n in noms):
        problemes.append(f"voix de Microsoft sur un {systeme} annoncé")

    if problemes:
        return ECHEC, _phrase(problemes)
    if systeme not in ("Windows", "macOS", "Linux"):
        return REUSSI, f"Carte graphique plausible pour {systeme or 'ce système'} : {carte[:70] or 'non lue'}."
    return REUSSI, f"Cohérent avec {systeme} : {' ; '.join(details) or 'polices et voix'}."


# --------------------------------------------------------------------------------------------
# Lot 6 : automatisation, navigateur sans affichage, détecteurs libres, ressources
# --------------------------------------------------------------------------------------------
def _automatisation(p: dict[str, Any]) -> Optional[dict[str, Any]]:
    a = (p.get("signaux") or {}).get("automatisation")
    return a if isinstance(a, dict) else None


def _pieges(p: dict[str, Any]) -> list[dict[str, Any]]:
    pieges = (p.get("signaux") or {}).get("pieges") or {}
    return [t for t in pieges.get("traces") or [] if isinstance(t, dict)] if isinstance(pieges, dict) else []


def h7_automatisation(p: dict[str, Any], quand: datetime) -> tuple[str, str]:
    a = _automatisation(p)
    pieges = [t for t in _pieges(p) if t.get("outil")]
    if not a and not pieges:
        return _attente_js(p, quand, "les traces d'automatisation")
    a = a or {}
    problemes = []
    w = a.get("webdriver") if isinstance(a.get("webdriver"), dict) else {}
    if w.get("page") is True:
        problemes.append("navigator.webdriver vaut true : navigateur piloté par WebDriver (Selenium, Puppeteer, Playwright…)")
    else:
        for nom in ("iframe", "worker"):
            if w.get(nom) is True:
                lieu = "un iframe" if nom == "iframe" else "un Worker"
                problemes.append(f"navigator.webdriver vaut true dans {lieu}, alors que la page le cache")
    if w and w.get("dans_prototype") is False and decoder(p.get("user_agent"))["moteur"] in ("Blink", "Gecko", "WebKit"):
        problemes.append("propriété navigator.webdriver supprimée, maquillage connu des outils d'automatisation")
    if w.get("propre") is True:
        problemes.append("navigator.webdriver redéfini sur l'objet navigator lui-même")
    par_outil: dict[str, list[str]] = {}
    for trace in a.get("traces") or []:
        if isinstance(trace, dict):
            par_outil.setdefault(str(trace.get("outil")), []).append(f"{trace.get('nom')}")
    for outil, noms in par_outil.items():
        problemes.append(f"traces de {outil} dans la page ({', '.join(noms[:3])})")
    c = a.get("cdp") if isinstance(a.get("cdp"), dict) else {}
    if c.get("pile") is True or c.get("getter") is True:
        problemes.append("le journal de la console est lu par un programme : protocole de pilotage actif "
                         "(CDP de Chrome ou équivalent), ou outils de développement ouverts")
    for outil in dict.fromkeys(t["outil"] for t in pieges):
        appels = ", ".join(dict.fromkeys(str(t.get("appel")) for t in pieges if t["outil"] == outil))
        problemes.append(f"script de {outil} exécuté dans la page ({appels[:80]})")
    if problemes:
        return ECHEC, _phrase(problemes)
    if not a:
        return _attente_js(p, quand, "les traces d'automatisation")
    return REUSSI, ("Aucune trace d'automatisation : navigator.webdriver faux (page, iframe, Worker), ni Selenium, "
                    "ni Puppeteer, ni Playwright, et personne ne lit le journal de la console.")


def h8_sans_affichage(p: dict[str, Any], quand: datetime) -> tuple[str, str]:
    ident, e, a = _identite(p), _empreinte(p), _automatisation(p)
    if not ident:
        return _attente_js(p, quand, "les indices d'affichage")
    d = decoder(p.get("user_agent"))
    bureau = d["appareil"] == "bureau"
    nombre = lambda x: isinstance(x, (int, float)) and not isinstance(x, bool)  # noqa: E731
    ecran, nav, perms = ident.get("ecran") or {}, ident.get("navigateur") or {}, ident.get("permissions") or {}
    problemes = []
    ext, inte = ecran.get("exterieur") or [None, None], ecran.get("interieur") or [None, None]
    if all(nombre(x) for x in ext) and (ext[0] == 0 or ext[1] == 0):
        problemes.append("fenêtre de taille nulle")
    elif bureau and all(nombre(x) for x in ext + inte) and list(ext) == list(inte):
        problemes.append(f"fenêtre sans barre d'onglets ni d'adresse (fenêtre extérieure = page, {ext[0]}×{ext[1]})")
    if (ecran.get("largeur"), ecran.get("hauteur")) == (800, 600):
        problemes.append("écran de 800×600, la taille par défaut des navigateurs sans affichage")
    if perms.get("notification") == "denied" and perms.get("notifications") == "prompt":
        problemes.append("notifications incohérentes (Notification « denied » mais permissions « prompt »)")
    carte = str(((e or {}).get("webgl") or {}).get("carte") or "")
    if MOTIF_CARTE_LOGICIELLE.search(carte):
        problemes.append(f"carte graphique logicielle ou virtuelle ({carte[:80]})")
    marques = " ".join(str(m) for m in ((ident.get("client_hints") or {}).get("marques") or []))
    if re.search(r"Headless", marques + " " + (_en_tete(p, "sec-ch-ua") or ""), re.I):
        problemes.append("les Client Hints annoncent HeadlessChrome")
    if bureau and d["moteur"] in ("Blink", "Gecko") and nav.get("plugins") == 0:
        problemes.append("aucun plugin, pas même le lecteur PDF intégré")
    if bureau and d["moteur"] == "Blink" and a and a.get("chrome_objet") == "undefined":
        problemes.append("objet window.chrome absent, alors que Chrome l'a toujours")
    if problemes:
        return ECHEC, _phrase(problemes)
    if not e or not a:
        return _attente_js(p, quand, "la carte graphique et l'objet window.chrome")
    fenetre = f"fenêtre {ext[0]}×{ext[1]} pour une page de {inte[0]}×{inte[1]}" if all(nombre(x) for x in ext + inte) else "fenêtre lue"
    return REUSSI, (f"Aucun indice de navigateur sans affichage : {fenetre}, carte graphique matérielle, "
                    f"{nav.get('plugins')} plugin(s), notifications cohérentes.")


def h9_detecteurs_libres(p: dict[str, Any], quand: datetime) -> tuple[str, str]:
    a = _automatisation(p)
    if not a:
        return _attente_js(p, quand, "l'avis de BotD et de fpscanner")
    botd = a.get("botd") if isinstance(a.get("botd"), dict) else {}
    fps = a.get("fpscanner") if isinstance(a.get("fpscanner"), dict) else {}
    problemes, lus, erreurs = [], [], []
    if "robot" in botd and not botd.get("erreur"):
        lus.append(f"BotD ({botd.get('detecteurs', '?')} détecteurs)")
        if botd["robot"]:
            problemes.append(f"BotD : robot « {botd.get('type') or 'inconnu'} » "
                             f"({', '.join(str(x) for x in botd.get('detections') or [])[:120]})")
    else:
        erreurs.append(f"BotD : {botd.get('erreur') or 'absent'}")
    if "robot" in fps and not fps.get("erreur"):
        lus.append(f"fpscanner ({fps.get('regles', '?')} règles)")
        if fps["robot"]:
            noms = [f"{x.get('nom')} ({x.get('gravite')})" for x in fps.get("detections") or [] if isinstance(x, dict)]
            problemes.append(f"fpscanner : {', '.join(noms)[:160] or 'robot'}")
    else:
        erreurs.append(f"fpscanner : {fps.get('erreur') or 'absent'}")
    if problemes:
        return ECHEC, " ; ".join(problemes) + "."              # « fpscanner » garde sa minuscule
    if not lus:
        return NON_MESURE, "BotD et fpscanner n'ont pas pu tourner (" + " ; ".join(erreurs) + ")."
    return REUSSI, (" et ".join(lus) + " : pas un robot" + (f" ; {' ; '.join(erreurs)}" if erreurs else "") + ".")


TEMOINS = (("style.css", "feuille de style", "style"), ("image.png", "image", "image"),
           ("police.woff", "police", "font"), ("favicon.svg", "favicon", "image"))


def h10_ressources(p: dict[str, Any], quand: datetime) -> tuple[str, str]:
    serveur = p.get("serveur") or {}
    if not serveur.get("temoins"):
        return NON_MESURE, "Passage d'avant le lot 6 : la page ne proposait pas encore de ressources témoins."
    vues = serveur.get("ressources") or {}
    js = bool((p.get("signaux") or {}).get("socle"))
    en_cours = _age(p, quand) < config.DELAI_JS and not serveur.get("fin_le")
    if not vues:
        if en_cours:
            return EN_ATTENTE, "En attente des ressources de la page."
        if js:
            return ECHEC, ("JavaScript exécuté, mais aucune ressource de la page chargée (feuille de style, image, "
                           "police, favicon) : chargements bloqués.")
        return ECHEC, "Aucune ressource de la page chargée : client sans moteur de rendu (curl, requests…)."
    problemes = []
    manquantes = [libelle for nom, libelle, _ in TEMOINS[:3] if nom not in vues]
    if manquantes:
        if en_cours:
            return EN_ATTENTE, f"En attente : {', '.join(manquantes)}."
        problemes.append(f"{', '.join(manquantes)} non chargée{'s' if len(manquantes) > 1 else ''} (chargement bloqué)")
    entetes_page = _en_tete(p, "sec-fetch-dest") is not None
    for nom, libelle, dest in TEMOINS:
        r = vues.get(nom)
        if not isinstance(r, dict):
            continue
        if r.get("dest") and r["dest"] != dest:
            problemes.append(f"{libelle} demandée comme « {r['dest']} » au lieu de « {dest} » (par un script ?)")
        elif entetes_page and not r.get("dest"):
            problemes.append(f"{libelle} demandée sans les en-têtes Sec-Fetch que la page portait")
        if r.get("ua_identique") is False:
            problemes.append(f"{libelle} demandée avec un autre User-Agent que la page")
        if r.get("autre_ip"):
            problemes.append(f"{libelle} chargée depuis une autre adresse ({r.get('ip')})")
    if problemes:
        return ECHEC, _phrase(problemes)
    chargees = [libelle for nom, libelle, _ in TEMOINS if nom in vues]
    delai = max(int(vues[nom].get("ms") or 0) for nom, _, _ in TEMOINS[:3] if nom in vues)
    favicon = "" if "favicon.svg" in vues else " ; favicon pas (encore) demandée"
    return REUSSI, (f"{', '.join(chargees).capitalize()} chargées par le moteur du navigateur, moins de {delai} ms "
                    f"après la page, avec les en-têtes d'un navigateur{favicon}.")


# --------------------------------------------------------------------------------------------
# Lot 7 : comportement. La visite continue après le verdict final : la page renvoie son résumé
# à chaque nouveauté et les règles relisent tout. Rien d'observé = non mesuré, jamais un échec.
# --------------------------------------------------------------------------------------------
TRAJET_JUGE = (8, 150)          # au moins 8 positions et 150 px entre le début et la fin
ECART_LIGNE_DROITE_PX = 0.75    # aucun humain ne suit une règle à moins d'un pixel sur 150 px
RAFALE_MS = 2.0                 # positions plus serrées : injectées d'un bloc, sans vrai temps
VITESSE_CONSTANTE_CV = 0.12
CAUSES_DEFILEMENT = {"molette": "la molette", "clavier": "le clavier", "toucher": "le toucher",
                     "souris": "la souris (barre de défilement, sélection, clic du milieu)",
                     "redimension": "un redimensionnement de la fenêtre"}


def _comportement(p: dict[str, Any]) -> Optional[dict[str, Any]]:
    c = (p.get("signaux") or {}).get("comportement")
    return c if isinstance(c, dict) else None


def _nombre(x: Any, decimales: int = 0) -> str:
    return f"{x:.{decimales}f}".replace(".", ",") if isinstance(x, (int, float)) else "?"


def _mediane(valeurs: list[Any]) -> Optional[float]:
    v = sorted(x for x in valeurs if isinstance(x, (int, float)) and not isinstance(x, bool))
    if not v:
        return None
    m = len(v) // 2
    return float(v[m]) if len(v) % 2 else (v[m - 1] + v[m]) / 2


def _variation(valeurs: list[Any]) -> Optional[float]:
    v = [x for x in valeurs if isinstance(x, (int, float)) and not isinstance(x, bool)]
    if len(v) < 3 or sum(v) <= 0:
        return None
    moyenne = sum(v) / len(v)
    return (sum((x - moyenne) ** 2 for x in v) / len(v)) ** 0.5 / moyenne


def c1_premier_plan(p: dict[str, Any], quand: datetime) -> tuple[str, str]:
    c = _comportement(p)
    if not c:
        return _attente_js(p, quand, "la visibilité de la page")
    vue = c.get("visibilite") if isinstance(c.get("visibilite"), dict) else {}
    focus = c.get("focus") if isinstance(c.get("focus"), dict) else {}
    problemes = []
    if vue.get("a_ete_visible") is False:
        problemes.append("page restée cachée (onglet en arrière-plan ou fenêtre réduite)")
    elif focus.get("a_eu_focus") is False:
        problemes.append("fenêtre jamais au premier plan (la page n'a jamais eu le focus)")
    if (c.get("pendant_cachee") or 0) >= 3:
        problemes.append(f"{c['pendant_cachee']} événements de souris ou de clavier reçus pendant que la page était cachée")
    if (c.get("touches_sans_focus") or 0) > 0:
        problemes.append("touches reçues alors que la fenêtre n'avait pas le focus")
    if problemes:
        return ECHEC, _phrase(problemes)
    cachee = vue.get("cachee_ms") or 0
    return REUSSI, ("Page visible et au premier plan" + (f" (cachée {_nombre(cachee / 1000, 1)} s pendant la visite)" if cachee else "")
                    + ".")


def c2_souris(p: dict[str, Any], quand: datetime) -> tuple[str, str]:
    c = _comportement(p)
    if not c:
        return _attente_js(p, quand, "les mouvements de souris")
    s = c.get("souris") if isinstance(c.get("souris"), dict) else {}
    points = s.get("points") or 0
    if not points:
        if decoder(p.get("user_agent"))["appareil"] in ("mobile", "tablette"):
            return NON_MESURE, "Appareil tactile : pas de souris à juger."
        return NON_MESURE, "Aucun mouvement de souris pendant la visite (pour l'instant)."
    traits = [x for x in s.get("traits") or [] if isinstance(x, dict)]
    juges = [x for x in traits if (x.get("n") or 0) >= TRAJET_JUGE[0] and (x.get("corde") or 0) >= TRAJET_JUGE[1]]
    problemes = []
    sauts = [x for x in s.get("sauts") or [] if isinstance(x, dict)]
    if sauts:
        plus_grand = max(x.get("distance") or 0 for x in sauts)
        problemes.append(f"curseur téléporté {len(sauts)} fois (jusqu'à {plus_grand} px d'un coup, sans position "
                         "entre les deux)")
    droits = [x for x in juges if isinstance(x.get("ecart_max"), (int, float)) and x["ecart_max"] < ECART_LIGNE_DROITE_PX]
    if droits:
        problemes.append(f"{len(droits)} trajet(s) en ligne droite parfaite (moins de {_nombre(ECART_LIGNE_DROITE_PX, 2)} px "
                         f"d'écart sur {max(x.get('corde') or 0 for x in droits)} px)")
    rafales = [x for x in traits if (x.get("n") or 0) >= TRAJET_JUGE[0] and isinstance(x.get("dt_median"), (int, float))
               and x["dt_median"] < RAFALE_MS]
    if rafales:
        problemes.append(f"positions envoyées en rafale ({_nombre(min(x['dt_median'] for x in rafales), 1)} ms entre deux "
                         "positions, injectées d'un bloc)")
    constants = [x for x in juges if isinstance(x.get("cv_vitesse"), (int, float)) and x["cv_vitesse"] < VITESSE_CONSTANTE_CV]
    if constants:
        problemes.append("vitesse constante, sans accélération ni freinage")
    if problemes:
        return ECHEC, _phrase(problemes)
    if not juges:
        if points < 20:
            return NON_MESURE, f"Trop peu de mouvements de souris pour juger ({points} positions)."
        return REUSSI, f"{points} positions, aucun saut du curseur ; trajets trop courts pour juger leur forme."
    return REUSSI, (f"{points} positions en {len(traits)} trajet(s) : courbes (rectitude médiane "
                    f"{_nombre(_mediane([x.get('rectitude') for x in juges]), 3)}, écart médian à la ligne droite "
                    f"{_nombre(_mediane([x.get('ecart_max') for x in juges]), 1)} px), vitesse variable, aucun saut du curseur.")


def c3_defilement(p: dict[str, Any], quand: datetime) -> tuple[str, str]:
    c = _comportement(p)
    if not c:
        return _attente_js(p, quand, "les défilements")
    d = c.get("defilement") if isinstance(c.get("defilement"), dict) else {}
    if not d.get("evenements"):
        return NON_MESURE, "Aucun défilement pendant la visite (pour l'instant)."
    if d.get("script"):
        gestes = [x for x in d.get("gestes_script") or [] if isinstance(x, dict)]
        exemple = f", par exemple de {gestes[0].get('de')} à {gestes[0].get('a')} px" if gestes else ""
        return ECHEC, (f"{len(gestes) or d['script']} défilement(s) sans molette, clavier, toucher ni souris : la page a été "
                       f"déplacée par un script (window.scrollTo…){exemple}.")
    causes = d.get("causes") if isinstance(d.get("causes"), dict) else {}
    liste = ", ".join(f"{CAUSES_DEFILEMENT.get(k, k)} ({n})" for k, n in sorted(causes.items(), key=lambda x: -x[1]))
    return REUSSI, f"{d['evenements']} défilements, tous causés par {liste or 'une entrée du visiteur'}."


def c4_evenements(p: dict[str, Any], quand: datetime) -> tuple[str, str]:
    c = _comportement(p)
    if not c:
        return _attente_js(p, quand, "les événements de la page")
    nf = c.get("non_fiables") if isinstance(c.get("non_fiables"), dict) else {}
    s = c.get("souris") if isinstance(c.get("souris"), dict) else {}
    clics = [x for x in c.get("clics") or [] if isinstance(x, dict)]
    a_la_souris = [x for x in clics if not x.get("clavier")]
    problemes = []
    fabriques = {k: v for k, v in nf.items() if isinstance(v, (int, float)) and v > 0}
    if fabriques:
        problemes.append(f"{int(sum(fabriques.values()))} événement(s) fabriqué(s) par un script (isTrusted faux : "
                         f"{', '.join(sorted(fabriques))[:80]})")
    sans_position = [x for x in a_la_souris if "ecart_curseur" in x and x["ecart_curseur"] is None]
    if sans_position:
        problemes.append(f"{len(sans_position)} clic(s) sans que la souris ait jamais bougé sur la page")
    deplaces = [x for x in a_la_souris if isinstance(x.get("ecart_curseur"), (int, float)) and x["ecart_curseur"] > 3]
    if deplaces:
        problemes.append(f"clic à {_nombre(max(x['ecart_curseur'] for x in deplaces))} px de la dernière position du curseur")
    # page.click() vise le centre de l'élément (Firefox arrondit au pixel inférieur : moins d'1 px),
    # juste après un saut du curseur ; un humain y arrive par un trajet, et rarement au centre exact.
    centres = [x for x in a_la_souris if isinstance(x.get("centre_ecart"), list) and len(x["centre_ecart"]) == 2
               and all(isinstance(v, (int, float)) and abs(v) < 1 for v in x["centre_ecart"])
               and isinstance(x.get("taille"), list) and (x["taille"][0] or 0) >= 20 and (x["taille"][1] or 0) >= 12]
    vises = [x for x in centres if x.get("apres_saut") is True
             or (isinstance(x.get("mouvements_avant"), int) and x["mouvements_avant"] <= 2)]
    if vises or len(centres) >= 2:
        problemes.append(f"{len(vises or centres)} clic(s) au centre exact de l'élément"
                         + (", juste après un saut du curseur (comme page.click())" if vises else ""))
    if problemes:
        return ECHEC, _phrase(problemes)
    d = c.get("defilement") if isinstance(c.get("defilement"), dict) else {}
    frappe = c.get("frappe") if isinstance(c.get("frappe"), dict) else {}
    if not ((s.get("points") or 0) or clics or ((d.get("molette") or {}).get("n") or 0) or (frappe.get("touches") or 0)):
        return NON_MESURE, "Aucune interaction pendant la visite (pour l'instant)."
    detail_clics = (f" ; {len(a_la_souris)} clic(s) précédé(s) d'un mouvement, hors du centre exact" if a_la_souris
                    else " ; aucun clic")
    return REUSSI, "Tous les événements viennent du navigateur (isTrusted)" + detail_clics + "."


def c5_frappe(p: dict[str, Any], quand: datetime) -> tuple[str, str]:
    c = _comportement(p)
    if not c:
        return _attente_js(p, quand, "la frappe")
    f = c.get("frappe") if isinstance(c.get("frappe"), dict) else {}
    touches = f.get("touches") or 0
    sans = f.get("insertions_sans_touche") or 0
    if not touches and not sans:
        return NON_MESURE, ("Texte collé dans le champ d'essai : rythme non jugé." if f.get("colles")
                            else "Le champ d'essai n'a pas servi (facultatif).")
    problemes = []
    if sans and ((f.get("bloc_max_sans_touche") or 0) >= 2 or (sans >= 2 and sans > (f.get("insertions_avec_touche") or 0))):
        problemes.append(f"texte inséré sans frappe ({sans} insertion(s) sans aucune touche, jusqu'à "
                         f"{f.get('bloc_max_sans_touche') or 1} caractères d'un bloc : page.fill, insertText)")
    appui = _mediane(f.get("appuis_ms") or [])
    intervalles = [x for x in f.get("intervalles_ms") or [] if isinstance(x, (int, float))]
    intervalle = _mediane(intervalles)
    if len(f.get("appuis_ms") or []) >= 5 and appui is not None and appui < 12:
        problemes.append(f"touches relâchées aussitôt enfoncées (appui médian {_nombre(appui, 1)} ms ; 50 à 150 ms chez un humain)")
    if len(intervalles) >= 5 and intervalle is not None and intervalle < 25:
        problemes.append(f"frappe trop rapide ({_nombre(intervalle, 1)} ms entre deux touches)")
    elif len(intervalles) >= 8 and (_variation(intervalles) if _variation(intervalles) is not None else 1) < 0.12:
        problemes.append(f"rythme de métronome (une touche toutes les {_nombre(intervalle)} ms, variation "
                         f"{_nombre(_variation(intervalles), 2)})")
    if problemes:
        return ECHEC, _phrase(problemes)
    if touches < 5:
        return NON_MESURE, f"Trop peu de touches pour juger le rythme ({touches})."
    return REUSSI, (f"{touches} touches : appui médian {_nombre(appui)} ms, intervalle médian {_nombre(intervalle)} ms, "
                    f"rythme variable (variation {_nombre(_variation(intervalles), 2)}).")


# --------------------------------------------------------------------------------------------
# Lot 8 : réseau. Derrière Cloudflare, notre serveur ne voit ni le TLS ni le TCP : la trace de
# Cloudflare (/cdn-cgi/trace) et le test passif de proxydetect.live les voient à sa place.
# --------------------------------------------------------------------------------------------
GROUPES_SYSTEME = {"Windows": "Windows", "macOS": "Apple", "iOS": "Apple", "iPadOS": "Apple",
                   "Linux": "Linux", "Android": "Linux", "ChromeOS": "Linux"}
GROUPES_ZARDAXT = {"Windows": "Windows", "Mac OS": "Apple", "iOS": "Apple", "Linux": "Linux"}
NOMS_GROUPES = {"Windows": "Windows", "Apple": "macOS ou iOS", "Linux": "Linux ou Android"}
SEUIL_RELAIS = 0.8          # seuil du modèle de Zardaxt (incolumitas, proxydetect.live)
HYBRIDE = re.compile(r"MLKEM|Kyber", re.I)


def _reseau(p: dict[str, Any]) -> Optional[dict[str, Any]]:
    r = (p.get("signaux") or {}).get("reseau")
    return r if isinstance(r, dict) else None


def _proxydetect(p: dict[str, Any]) -> tuple[Optional[dict[str, Any]], Optional[str]]:
    """(mesures de proxydetect.live, raison de leur absence)."""
    r = _reseau(p) or {}
    pd = r.get("proxydetect")
    if not isinstance(pd, dict):
        return None, "proxydetect.live n'a pas répondu"
    if pd.get("erreur"):
        return None, f"proxydetect.live injoignable ({str(pd['erreur'])[:60]})"
    return pd, None


def _ms(x: Any) -> str:
    """Millisecondes : une décimale sous 100 ms si elle n'est pas nulle (48,2 ; 49 ; 140)."""
    if isinstance(x, (int, float)) and x < 100 and round(x, 1) != round(x):
        return _nombre(x, 1)
    return _nombre(x)


def a11_syn_tcp(p: dict[str, Any], quand: datetime) -> tuple[str, str]:
    if not _reseau(p):
        return _attente_js(p, quand, "l'empreinte TCP (proxydetect.live)")
    pd, absent = _proxydetect(p)
    if not pd:
        return NON_MESURE, absent[:1].upper() + absent[1:] + "."
    syn = (((pd.get("tests") or {}).get("tcpip_fp") or {}).get("info") or {})
    scores = syn.get("avg_score_os_class") if isinstance(syn.get("avg_score_os_class"), dict) else {}
    if not scores:
        return NON_MESURE, "proxydetect.live n'a pas vu le SYN de cette connexion."
    d = decoder(p.get("user_agent"))
    annonce = GROUPES_SYSTEME.get(d["systeme"] or "")
    if not annonce:
        return NON_MESURE, f"Système annoncé inconnu ({d['systeme'] or 'aucun'}) : rien à comparer."
    groupes: dict[str, float] = {}
    for os_, score in scores.items():
        g = GROUPES_ZARDAXT.get(os_)
        if g and isinstance(score, (int, float)):
            groupes[g] = max(groupes.get(g, 0.0), float(score))
    if not groupes:
        return NON_MESURE, "Scores du SYN illisibles."
    vu = max(groupes, key=groupes.get)
    detail_scores = ", ".join(f"{NOMS_GROUPES[g]} {_nombre(s, 1)}" for g, s in sorted(groupes.items(), key=lambda x: -x[1]))
    relais = syn.get("relayProbability")
    problemes = []
    if vu != annonce:
        problemes.append(f"le SYN TCP ressemble à {NOMS_GROUPES[vu]}, pas à {d['systeme']} annoncé ({detail_scores})")
    # Le modèle de relais est fiable pour Windows et Apple ; il prend des Linux directs pour des relais.
    if annonce != "Linux" and isinstance(relais, (int, float)) and relais >= SEUIL_RELAIS:
        problemes.append(f"probabilité de relais {_nombre(relais, 2)} (seuil {_nombre(SEUIL_RELAIS, 1)}) : le SYN ne vient pas "
                         "de la machine du navigateur")
    if problemes:
        return ECHEC, _phrase(problemes)
    note_relais = (f" ; probabilité de relais {_nombre(relais, 3)}" if isinstance(relais, (int, float)) else "")
    if annonce == "Linux":
        note_relais += " (non jugée pour Linux et Android : le modèle s'y trompe)"
    return REUSSI, f"SYN TCP de {NOMS_GROUPES[vu]}, comme le User-Agent ({detail_scores}){note_relais}."


def a12_relais(p: dict[str, Any], quand: datetime) -> tuple[str, str]:
    if not _reseau(p):
        return _attente_js(p, quand, "les latences (proxydetect.live)")
    pd, absent = _proxydetect(p)
    if not pd:
        return NON_MESURE, absent[:1].upper() + absent[1:] + "."
    tests = pd.get("tests") or {}
    tls = tests.get("tls_rtt") if isinstance(tests.get("tls_rtt"), dict) else {}
    h2 = tests.get("h2_ping") if isinstance(tests.get("h2_ping"), dict) else {}
    if not tls and not h2:
        return NON_MESURE, "proxydetect.live n'a pas mesuré les latences."
    ti, hi = tls.get("info") or {}, h2.get("info") or {}
    tcp = ti.get("tcpRtt", hi.get("tcpRtt"))
    problemes = []
    if tls.get("is_proxy") is True:
        problemes.append(f"poignée de main TLS en {_ms(ti.get('tlsMs'))} ms pour un aller-retour TCP de {_ms(tcp)} ms "
                         f"(rapport {_nombre(ti.get('ratio'), 2)}) : le TCP s'arrête à un relais")
    if h2.get("is_proxy") is True:
        problemes.append(f"PING HTTP/2 en {_ms(hi.get('h2Med'))} ms pour un aller-retour TCP de {_ms(tcp)} ms (rapport "
                         f"{_nombre(hi.get('ratio'), 2)}, seuil {_nombre(hi.get('threshold'), 2)}) : le TCP s'arrête à un relais")
    ip_tiers = str(pd.get("ip") or "")
    autres = ((p.get("serveur") or {}).get("reseau_ips") or {})
    if ip_tiers and ip_tiers != p["ip"] and adresse_publique(p["ip"]):
        f, autre = _fiche(p), autres.get(ip_tiers) or {}
        if not meme_operateur(f.get("as"), autre.get("as"), f.get("operateur"), autre.get("operateur")):
            problemes.append(f"proxydetect.live voit l'adresse {ip_tiers} ({autre.get('operateur') or 'opérateur inconnu'}), "
                             f"notre serveur {p['ip']} : les requêtes ne sortent pas toutes par le même chemin")
    if problemes:
        return ECHEC, _phrase(problemes)
    avis = (pd.get("proxy") or {}).get("avis")
    mesures = []
    if hi:
        mesures.append(f"PING HTTP/2 en {_ms(hi.get('h2Med'))} ms pour un aller-retour TCP de {_ms(tcp)} ms (rapport "
                       f"{_nombre(hi.get('ratio'), 2)})")
    if ti:
        mesures.append(f"poignée de main TLS en {_ms(ti.get('tlsMs'))} ms")
    return REUSSI, ("Aucun relais visible aux latences : " + " ; ".join(mesures)
                    + (f" (avis général de proxydetect.live : {avis})" if avis else "") + ".")


def _version_moteur(ua: str, motif: str) -> Optional[int]:
    m = re.search(motif, ua or "")
    return int(m.group(1)) if m else None


def h11_tls(p: dict[str, Any], quand: datetime) -> tuple[str, str]:
    r = _reseau(p)
    if not r:
        return _attente_js(p, quand, "la trace TLS de Cloudflare")
    tr = r.get("trace") if isinstance(r.get("trace"), dict) else {}
    if tr.get("erreur") or not tr.get("tls"):
        return NON_MESURE, f"Trace de Cloudflare illisible ({str(tr.get('erreur') or 'vide')[:60]})."
    ua = p.get("user_agent") or ""
    d = decoder(ua)
    problemes = []
    if tr["tls"] != "TLSv1.3":
        problemes.append(f"{tr['tls']} au lieu de TLS 1.3, que tout navigateur récent négocie")
    http = tr.get("http") or ""
    if http not in ("http/2", "http/3"):
        problemes.append(f"{http or 'version HTTP inconnue'} au lieu de HTTP/2 ou HTTP/3")
    kex = tr.get("kex") or ""
    chrome, firefox = _version_moteur(ua, r"Chrome/(\d+)"), _version_moteur(ua, r"Firefox/(\d+)")
    hybride_attendu = (d["moteur"] == "Blink" and chrome is not None and chrome >= 124) or \
                      (d["moteur"] == "Gecko" and firefox is not None and firefox >= 145)
    if hybride_attendu and not HYBRIDE.search(kex):
        problemes.append(f"échange de clés {kex or 'inconnu'}, alors que {d['navigateur']} {majeure(d['version'])} négocie "
                         "X25519MLKEM768 (hybride post-quantique) : la connexion TLS ne vient pas de ce navigateur "
                         "(bibliothèque TLS d'un robot, ou logiciel qui déchiffre le HTTPS)")
    if problemes:
        return ECHEC, _phrase(problemes)
    sni = {"encrypted": "chiffré (ECH)", "plaintext": "en clair"}.get(tr.get("sni") or "", tr.get("sni") or "?")
    return REUSSI, (f"TLS 1.3, {http.upper().replace('HTTP/', 'HTTP/')}, échange de clés {kex or '?'}"
                    + (" (hybride post-quantique)" if HYBRIDE.search(kex) else "") + f" ; SNI {sni}.")


# --------------------------------------------------------------------------------------------
# Lot 9 : avis extérieurs. Les jetons sont vérifiés par le serveur auprès de Cloudflare et de
# Google (siteverify) ; une configuration absente ou un service injoignable donne « non mesuré ».
# --------------------------------------------------------------------------------------------
def _propose(p: dict[str, Any], nom: str) -> Optional[bool]:
    proposes = (p.get("serveur") or {}).get("avis_proposes")
    return proposes.get(nom) if isinstance(proposes, dict) else None


def _avis_exterieur(p: dict[str, Any], nom: str) -> tuple[Optional[dict[str, Any]], Optional[dict[str, Any]]]:
    """(ce que la page a vu, ce que Cloudflare ou Google a répondu au serveur)."""
    a = (p.get("signaux") or {}).get("avis")
    client = a.get(nom) if isinstance(a, dict) and isinstance(a.get(nom), dict) else None
    verif = (p.get("serveur") or {}).get(nom)
    return client, verif if isinstance(verif, dict) else None


def _secondes(bloc: dict[str, Any]) -> str:
    a, b = bloc.get("debut_ms"), bloc.get("fin_ms")
    return f"{_nombre((b - a) / 1000, 1)} s" if isinstance(a, (int, float)) and isinstance(b, (int, float)) else "?"


def e1_turnstile(p: dict[str, Any], quand: datetime) -> tuple[str, str]:
    propose = _propose(p, "turnstile")
    if propose is None:
        return NON_MESURE, "Passage d'avant le lot 9 : pas de Turnstile."
    if not propose:
        return NON_MESURE, "Turnstile n'est pas encore configuré (clés absentes)."
    if not isinstance((p.get("signaux") or {}).get("avis"), dict):
        return _attente_js(p, quand, "la réponse de Turnstile")
    t, v = _avis_exterieur(p, "turnstile")
    if not t:
        return NON_MESURE, "Turnstile n'a pas tourné."
    problemes = []
    if t.get("interactif"):
        problemes.append("Turnstile a exigé un défi interactif (case à cocher) : il ne croit pas ce navigateur sans "
                         "interaction")
    code = str(t.get("code") or "")
    if code.startswith(("300", "600")):
        problemes.append(f"Turnstile a refusé le navigateur (code {code} : défi échoué, comportement jugé non humain)")
    elif code.startswith("1105"):
        problemes.append(f"navigateur que Turnstile ne prend pas en charge (code {code})")
    elif code in ("110600", "110620"):
        problemes.append(f"défi de Turnstile non résolu à temps (code {code})")
    elif code:
        return NON_MESURE, f"Erreur de Turnstile (code {code}) : clé ou nom d'hôte à revoir, rien contre le navigateur."
    if v and v.get("ok") and not v.get("succes"):
        codes = [str(c) for c in v.get("codes") or []]
        if "timeout-or-duplicate" in codes and not problemes:
            return NON_MESURE, "Jeton de Turnstile expiré ou déjà utilisé : rien à juger."
        if "timeout-or-duplicate" not in codes:
            problemes.append(f"jeton refusé par Cloudflare ({', '.join(codes) or 'sans raison'})")
    if v and v.get("ok") and v.get("succes") and v.get("cdata_ok") is False:
        problemes.append("jeton obtenu pour un autre passage (rejoué)")
    if problemes:
        return ECHEC, _phrase(problemes)
    if not v:
        if t.get("etat") == "script":
            return NON_MESURE, f"Script de Turnstile bloqué ou injoignable ({str(t.get('erreur'))[:60]})."
        if t.get("etat") == "délai dépassé":
            return NON_MESURE, "Pas de réponse de Turnstile en 9,5 s."
        return NON_MESURE, "Jeton de Turnstile non vérifié."
    if not v.get("ok"):
        return NON_MESURE, f"Vérification de Turnstile impossible ({v.get('erreur')})."
    return REUSSI, (f"Turnstile validé sans défi interactif en {_secondes(t)}, jeton vérifié par Cloudflare"
                    + (" (clés d'essai)" if v.get("essai") else "") + ".")


def e2_recaptcha(p: dict[str, Any], quand: datetime) -> tuple[str, str]:
    propose = _propose(p, "recaptcha")
    if propose is None:
        return NON_MESURE, "Passage d'avant le lot 9 : pas de reCAPTCHA."
    if not propose:
        return NON_MESURE, "reCAPTCHA n'est pas encore configuré (clés absentes)."
    if not isinstance((p.get("signaux") or {}).get("avis"), dict):
        return _attente_js(p, quand, "le score de reCAPTCHA")
    r, v = _avis_exterieur(p, "recaptcha")
    if not r:
        return NON_MESURE, "reCAPTCHA n'a pas tourné."
    if r.get("erreur"):
        return NON_MESURE, f"Pas de jeton reCAPTCHA ({str(r['erreur'])[:60]})."
    if not v:
        return NON_MESURE, "Jeton reCAPTCHA non vérifié."
    if not v.get("ok"):
        return NON_MESURE, f"Vérification de reCAPTCHA impossible ({v.get('erreur')})."
    if not v.get("succes"):
        return NON_MESURE, f"Jeton refusé par Google ({', '.join(str(c) for c in v.get('codes') or []) or 'sans raison'})."
    if v.get("quota"):
        return NON_MESURE, "Quota gratuit de reCAPTCHA dépassé ce mois-ci : le score n'a plus de valeur."
    if v.get("action") not in (None, "banc"):
        return NON_MESURE, f"Jeton d'une autre action ({v.get('action')})."
    score = v.get("score")
    if not isinstance(score, (int, float)):
        return NON_MESURE, "Pas de score : la clé n'est pas une clé à score (v3) ?"
    seuil = config.SEUIL_RECAPTCHA
    if score >= seuil:
        return REUSSI, (f"Score reCAPTCHA {_nombre(score, 1)} sur 1 : Google le croit humain (seuil {_nombre(seuil, 1)} ; "
                        "4 niveaux en gratuit : 0,1, 0,3, 0,7, 0,9).")
    return ECHEC, f"Score reCAPTCHA {_nombre(score, 1)} sur 1 : Google le prend pour un robot probable (seuil {_nombre(seuil, 1)})."


# Ordre d'affichage dans la boîte de synthèse.
CRITERES: tuple[tuple[str, str, str, Regle], ...] = (
    ("A1", "anonymat", "IP d'un opérateur mobile", a1_ip_mobile),
    ("A2", "anonymat", "IP absente des listes de proxys, VPN et Tor", a2_listes),
    ("A3", "anonymat", "Pays, fuseau et horloge cohérents", a3_pays_fuseau),
    ("A4", "anonymat", "Langues cohérentes", a4_langues),
    ("A5", "anonymat", "Aucun en-tête de proxy", a5_en_tetes_proxy),
    ("A6", "anonymat", "Aucune adresse du hub ni du VPS des sites", a6_adresses_surveillees),
    ("A7", "anonymat", "WebRTC sans fuite d'adresse", a7_webrtc_sans_fuite),
    ("A8", "anonymat", "WebRTC répond comme chez un abonné", a8_webrtc_comme_un_abonne),
    ("A9", "anonymat", "DNS : aucune résolution par nos serveurs", a9_dns_sans_fuite),
    ("A10", "anonymat", "DNS : résolveur de l'opérateur", a10_dns_operateur),
    ("A11", "anonymat", "SYN TCP du système annoncé", a11_syn_tcp),
    ("A12", "anonymat", "Aucun relais visible aux latences", a12_relais),
    ("H1", "humanisation", "JavaScript, cookies et stockage acceptés", h1_navigateur_actif),
    ("H2", "humanisation", "User-Agent cohérent", h2_user_agent),
    ("H3", "humanisation", "Aucun mensonge détectable", h3_mensonges),
    ("H4", "humanisation", "Écran, matériel et permissions plausibles", h4_ecran_materiel),
    ("H5", "humanisation", "Canvas, WebGL et audio lus sans bruit", h5_empreinte_lisible),
    ("H6", "humanisation", "Polices, carte graphique et voix cohérentes", h6_systeme),
    ("H7", "humanisation", "Aucune trace d'automatisation", h7_automatisation),
    ("H8", "humanisation", "Aucun indice de navigateur sans affichage", h8_sans_affichage),
    ("H9", "humanisation", "BotD et fpscanner : pas un robot", h9_detecteurs_libres),
    ("H10", "humanisation", "Ressources chargées comme un navigateur", h10_ressources),
    ("H11", "humanisation", "TLS et HTTP d'un navigateur récent", h11_tls),
    ("C1", "humanisation", "Page visible et au premier plan", c1_premier_plan),
    ("C2", "humanisation", "Souris : trajets humains", c2_souris),
    ("C3", "humanisation", "Défilement à la molette ou au clavier", c3_defilement),
    ("C4", "humanisation", "Événements authentiques", c4_evenements),
    ("C5", "humanisation", "Frappe au rythme humain", c5_frappe),
    ("E1", "humanisation", "Cloudflare Turnstile sans défi", e1_turnstile),
    ("E2", "humanisation", "reCAPTCHA v3 : score d'humain", e2_recaptcha),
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

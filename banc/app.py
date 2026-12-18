"""Appli web du banc anti-bot : la page de test, la réception des mesures, l'historique.

- ``/``                         page de test : ouvre un passage, pose un cookie, affiche la boîte
- ``/api/passages/{id}/signaux`` mesures du navigateur (JSON, ou texte pour sendBeacon)
- ``/r/{id}/{fichier}``         ressources témoins du passage (feuille de style, image, police,
                                favicon) : le serveur note lesquelles le navigateur charge (H10)
- ``/passages/``                historique (mot de passe), ``/passages/{id}`` et ``{id}.json``
- ``/passages.json``            derniers passages en JSON (mot de passe), ``?etiquette=`` pour filtrer
- ``/sante``                    état du service, pour la recette

Le service écoute sur 127.0.0.1 : seul cloudflared lui parle, et l'IP du visiteur est alors
dans CF-Connecting-IP.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import contextlib
import hashlib
import hmac
import json
import logging
import re
import time
from collections import defaultdict, deque
from datetime import datetime
from typing import Any, Optional

import httpx
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, PlainTextResponse, RedirectResponse, Response
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles
from starlette.templating import Jinja2Templates

from . import config, ip as fiches_ip, navigateur, regles, stun
from .base import PARIS, Base, maintenant, nouvel_id

log = logging.getLogger("banc")

DOSSIER = config.RACINE / "banc"
ID_PASSAGE = re.compile(r"^\d{8}-\d{6}-[0-9a-f]{6}$")
GROUPE = re.compile(r"^[a-z_]{1,30}$")
COOKIE = "banc_id"

base = Base(config.BASE)
bases_ip = fiches_ip.Bases()
templates = Jinja2Templates(directory=str(DOSSIER / "templates"))
client_http: Optional[httpx.AsyncClient] = None
taches_ip: dict[str, asyncio.Task] = {}          # avis de proxycheck.io en cours, par passage
serveur_stun: Optional[stun.ServeurSTUN] = None


def _version_statique() -> str:
    """Empreinte des fichiers statiques, pour que les navigateurs reprennent la dernière version."""
    h = hashlib.sha256()
    for f in sorted(p for p in (DOSSIER / "static").rglob("*") if p.is_file()):
        h.update(f.name.encode() + f.read_bytes())
    return h.hexdigest()[:10]


VERSION_STATIQUE = _version_statique()


def _heure_paris(iso: Optional[str]) -> str:
    if not iso:
        return ""
    return datetime.fromisoformat(iso).astimezone(PARIS).strftime("%d/%m/%Y %H:%M:%S")


templates.env.filters["heure_paris"] = _heure_paris
templates.env.globals["v_statique"] = VERSION_STATIQUE
templates.env.globals["AJOUTES_PAR_CLOUDFLARE"] = regles.AJOUTES_PAR_CLOUDFLARE
templates.env.globals["JOURS"] = config.JOURS


# --------------------------------------------------------------------------------------------
# Outils
# --------------------------------------------------------------------------------------------
def ip_client(request: Request) -> str:
    pair = request.client.host if request.client else ""
    if pair in ("127.0.0.1", "::1"):
        cf = request.headers.get("cf-connecting-ip", "").strip()
        if cf:
            return cf
    return pair


def en_tetes_masques(request: Request) -> list[list[str]]:
    """En-têtes dans l'ordre reçu ; valeurs des secrets masquées (mot de passe, cookies)."""
    sortie = []
    for brut_nom, brut_valeur in request.headers.raw:
        nom, valeur = brut_nom.decode("latin-1"), brut_valeur.decode("latin-1")
        n = nom.lower()
        if n in ("authorization", "proxy-authorization"):
            valeur = valeur.split(" ", 1)[0] + " (masqué)"
        elif n == "cookie":
            noms = [c.split("=", 1)[0].strip() for c in valeur.split(";") if c.strip()]
            valeur = ", ".join(noms) + " (valeurs masquées)"
        sortie.append([nom, valeur[:2000]])
    return sortie


class Limiteur:
    """Au plus N événements par minute et par (catégorie, IP)."""

    def __init__(self) -> None:
        self._vus: dict[tuple[str, str], deque] = defaultdict(deque)

    def depasse(self, categorie: str, ip: str, limite: int) -> bool:
        t = time.monotonic()
        file = self._vus[(categorie, ip)]
        while file and t - file[0] > 60:
            file.popleft()
        if len(file) >= limite:
            return True
        file.append(t)
        if len(self._vus) > 10_000:          # ménage des adresses silencieuses
            for cle in [c for c, f in self._vus.items() if not f or t - f[-1] > 60]:
                del self._vus[cle]
        return False


limiteur = Limiteur()
_dernier_menage = 0.0


def _menage() -> None:
    global _dernier_menage
    if time.monotonic() - _dernier_menage > 3600:
        _dernier_menage = time.monotonic()
        n = base.purger(config.JOURS)
        if n:
            log.info("ménage : %d passage(s) de plus de %d jours supprimé(s)", n, config.JOURS)


def _verifier_mot_de_passe(request: Request) -> Optional[Response]:
    """None si l'accès est accordé, sinon la réponse à renvoyer."""
    if not config.MOT_DE_PASSE:
        return PlainTextResponse("Historique fermé : BANC_MOT_DE_PASSE n'est pas réglé.", status_code=503)
    ip = ip_client(request)
    entete = request.headers.get("authorization", "")
    if entete.startswith("Basic "):
        try:
            utilisateur, _, mot = base64.b64decode(entete[6:]).decode("utf-8").partition(":")
        except (binascii.Error, UnicodeDecodeError):
            utilisateur, mot = "", ""
        if (hmac.compare_digest(utilisateur.encode(), config.UTILISATEUR.encode())
                and hmac.compare_digest(mot.encode(), config.MOT_DE_PASSE.encode())):
            return None
        if limiteur.depasse("mot_de_passe", ip, 10):
            return PlainTextResponse("Trop d'essais : attendez une minute.", status_code=429)
    return Response("Mot de passe requis.", status_code=401,
                    headers={"WWW-Authenticate": 'Basic realm="Banc anti-bot", charset="UTF-8"'})


def _court_ua(ua: Optional[str]) -> str:
    """« Firefox 159 · Windows » à partir du User-Agent, pour la liste des passages."""
    if not ua:
        return "(aucun User-Agent)"
    navigateur = "?"
    for motif, nom in ((r"Edg/(\d+)", "Edge"), (r"OPR/(\d+)", "Opera"), (r"Firefox/(\d+)", "Firefox"),
                       (r"HeadlessChrome/(\d+)", "Chrome headless"), (r"Chrome/(\d+)", "Chrome"),
                       (r"Version/(\d+)[\d.]* .*Safari/", "Safari"), (r"curl/([\d.]+)", "curl"),
                       (r"python-requests/([\d.]+)", "python-requests"), (r"python-httpx/([\d.]+)", "httpx")):
        m = re.search(motif, ua)
        if m:
            navigateur = f"{nom} {m.group(1)}"
            break
    systeme = next((nom for motif, nom in (("Windows", "Windows"), ("Android", "Android"), ("iPhone", "iOS"),
                                            ("iPad", "iPadOS"), ("Mac OS X", "macOS"), ("Linux", "Linux"))
                    if motif in ua), "")
    return f"{navigateur} · {systeme}" if systeme else navigateur


templates.env.filters["court_ua"] = _court_ua


# --------------------------------------------------------------------------------------------
# Fiche IP : DB-IP et Tor tout de suite, proxycheck.io en tâche de fond
# --------------------------------------------------------------------------------------------
async def completer_ip(ident: str, ip: str, privee: bool) -> None:
    try:
        if privee:
            avis = {"ok": False, "erreur": "adresse locale ou privée"}
        else:
            avis = base.cache_lire(ip, "proxycheck", fiches_ip.DUREE_CACHE_PROXYCHECK)
            if avis is not None:
                avis = avis | {"cache": True}
            else:
                if client_http is not None:
                    avis = await fiches_ip.proxycheck(ip, client_http)
                else:
                    async with httpx.AsyncClient() as client:
                        avis = await fiches_ip.proxycheck(ip, client)
                if avis.get("ok"):
                    base.cache_ecrire(ip, "proxycheck", avis)
                else:
                    log.warning("proxycheck.io pour %s : %s", ip, avis.get("erreur"))
        base.completer_serveur(ident, {"proxycheck": avis})
    except Exception as e:  # noqa: BLE001 — la fiche IP ne doit jamais casser un passage
        log.warning("fiche IP de %s incomplète : %s: %s", ident, type(e).__name__, e)
        base.completer_serveur(ident, {"proxycheck": {"ok": False, "erreur": f"{type(e).__name__}"}})


def lancer_completer_ip(ident: str, ip: str, privee: bool) -> None:
    tache = asyncio.create_task(completer_ip(ident, ip, privee))
    taches_ip[ident] = tache
    tache.add_done_callback(lambda _t: taches_ip.pop(ident, None))


async def attendre_fiche_ip(ident: str, delai: float = 6.0) -> None:
    tache = taches_ip.get(ident)
    if tache is not None and not tache.done():
        with contextlib.suppress(asyncio.TimeoutError, Exception):
            await asyncio.wait_for(asyncio.shield(tache), timeout=delai)


def fiche_ip(p: dict[str, Any]) -> dict[str, Any]:
    """Ce que le serveur a vu du passage, renvoyé à la page après chaque envoi pour l'affichage."""
    serveur = p.get("serveur") or {}
    return {"ip_info": serveur.get("ip_info"), "proxycheck": serveur.get("proxycheck"),
            "horloge_ecart_ms": serveur.get("horloge_ecart_ms"),
            "reseau_webrtc": serveur.get("reseau_webrtc"), "resolveurs": serveur.get("resolveurs"),
            "ressources": serveur.get("ressources"),
            "avis": {"turnstile": serveur.get("turnstile"), "recaptcha": serveur.get("recaptcha")}}


# --------------------------------------------------------------------------------------------
# WebRTC et DNS : ce que notre STUN a vu, et à qui sont les adresses
# --------------------------------------------------------------------------------------------
def _noter_udp(ident: str, ip: str, port: int) -> None:
    try:
        base.ajouter_source_udp(ident, ip, port)
    except Exception as e:  # noqa: BLE001 — un paquet UDP ne doit jamais faire tomber le service
        log.warning("source UDP de %s non notée : %s", ident, e)


def _fiche_courte(ip: str) -> dict[str, Any]:
    f = bases_ip.fiche_locale(ip)
    return {"ip": ip, "as": f.get("as"), "operateur": f.get("operateur"), "pays_code": f.get("pays_code"),
            "surveillee": regles.adresse_surveillee(ip)}


def observer_webrtc(p: dict[str, Any], donnees: dict[str, Any]) -> dict[str, Any]:
    """Sources UDP vues par notre STUN pour ce passage, et fiches des adresses publiques trouvées."""
    publics = [c for c in (donnees.get("publics") or donnees).get("candidats") or [] if isinstance(c, dict)]
    chez_nous = [c for c in (donnees.get("notre") or {}).get("candidats") or [] if isinstance(c, dict)]
    sources = [dict(s) for s in (p.get("serveur") or {}).get("udp") or []]
    if serveur_stun is not None:
        ports = {c.get("port") for c in chez_nous if c.get("type") in ("srflx", "prflx") and isinstance(c.get("port"), int)}
        ouvert = datetime.fromisoformat(p["cree_le"]).timestamp()
        for ip, port in serveur_stun.sources_recentes(ports, ouvert):
            if not any(s["ip"] == ip and s["port"] == port for s in sources):
                sources.append({"ip": ip, "port": port, "preuve": "port du candidat"})
    for s in sources:
        s["machine_du_banc"] = stun.est_locale(s["ip"])
    adresses = [c.get("adresse") for c in publics] + [c.get("adresse_liee") for c in publics] + [s["ip"] for s in sources]
    fiches = {}
    for adresse in dict.fromkeys(str(x) for x in adresses if x):
        if regles.adresse_publique(adresse) and len(fiches) < 20:
            fiches[adresse] = _fiche_courte(adresse)
    annoncees = sorted({str(c.get("adresse")) for c in chez_nous if c.get("type") in ("srflx", "prflx") and c.get("adresse")})
    return {"stun_actif": serveur_stun is not None, "sources": sources, "fiches": fiches,
            "leurre": stun.LEURRE, "annoncees_pour_le_leurre": annoncees}


def observer_reseau(donnees: dict[str, Any]) -> dict[str, Any]:
    """Fiches des adresses vues par Cloudflare (trace) et par proxydetect.live (A6, A12)."""
    sortie = {}
    for cle in ("trace", "proxydetect"):
        bloc = donnees.get(cle)
        ip = str(bloc.get("ip") or "") if isinstance(bloc, dict) else ""
        if ip and ip not in sortie and (regles.adresse_publique(ip) or regles.adresse_surveillee(ip)):
            sortie[ip] = _fiche_courte(ip)
    return sortie


def observer_dns(donnees: dict[str, Any]) -> list[dict[str, Any]]:
    resolveurs = donnees.get("resolveurs") if isinstance(donnees.get("resolveurs"), dict) else {}
    sortie = []
    for ip, nombre in list(resolveurs.items())[:60]:
        if regles.adresse_publique(ip) or regles.adresse_surveillee(ip):
            sortie.append(_fiche_courte(ip) | {"nombre": nombre if isinstance(nombre, int) else 1})
    return sortie


# --------------------------------------------------------------------------------------------
# Page de test
# --------------------------------------------------------------------------------------------
async def page_test(request: Request) -> Response:
    if request.method == "HEAD":          # sondes de disponibilité : pas de passage
        return Response(media_type="text/html; charset=utf-8", headers={"Cache-Control": "no-store"})
    ip = ip_client(request)
    if limiteur.depasse("passage", ip, config.LIMITE_PASSAGES_MINUTE):
        return PlainTextResponse("Trop de passages depuis cette adresse : réessayez dans une minute.",
                                 status_code=429)
    _menage()
    quand = maintenant()
    etiquette = re.sub(r"[^\w.\-]", "", request.query_params.get("etiquette", ""))[:40] or None
    chemin = request.url.path + (f"?{request.url.query}" if request.url.query else "")
    passage = {
        "id": nouvel_id(quand),
        "cree_le": quand.isoformat(timespec="milliseconds"),
        "maj_le": quand.isoformat(timespec="milliseconds"),
        "etiquette": etiquette,
        "ip": ip,
        "user_agent": request.headers.get("user-agent"),
        "en_tetes": en_tetes_masques(request),
        "serveur": {"chemin": chemin[:300], "envois": 0, "ips_vues": [], "cookie_retour": False,
                    "ip_info": bases_ip.fiche_locale(ip), "temoins": True,
                    "avis_proposes": {"turnstile": avis_turnstile(), "recaptcha": avis_recaptcha()}},
        "signaux": {},
    }
    base.creer(passage)
    lancer_completer_ip(passage["id"], ip, bool(passage["serveur"]["ip_info"].get("privee")))
    verdicts = regles.evaluer(passage, quand)
    base.enregistrer_verdicts(passage["id"], verdicts)
    log.info("passage %s ouvert : ip=%s étiquette=%s ua=%s", passage["id"], ip, etiquette,
             _court_ua(passage["user_agent"]))
    reponse = templates.TemplateResponse(request, "page.html", {"p": passage, "v": verdicts,
                                                                 "f": passage["serveur"]["ip_info"],
                                                                 "u": navigateur.decoder(passage["user_agent"]),
                                                                 "stun": config.STUN if serveur_stun else "",
                                                                 "avis_actifs": avis_turnstile() or avis_recaptcha()})
    https = request.headers.get("x-forwarded-proto") == "https" or request.url.scheme == "https"
    reponse.set_cookie(COOKIE, passage["id"], max_age=3600, path="/", secure=https, httponly=True,
                       samesite="lax")
    reponse.headers["Cache-Control"] = "no-store"
    return reponse


async def recevoir_signaux(request: Request) -> Response:
    ident = request.path_params["id"]
    if not ID_PASSAGE.match(ident):
        return JSONResponse({"erreur": "passage inconnu"}, status_code=404)
    ip = ip_client(request)
    if limiteur.depasse("envoi", ip, config.LIMITE_ENVOIS_MINUTE):
        return JSONResponse({"erreur": "trop d'envois"}, status_code=429)
    corps = await request.body()
    if len(corps) > config.TAILLE_MAX_ENVOI:
        return JSONResponse({"erreur": "envoi trop gros"}, status_code=413)
    try:
        message = json.loads(corps)
    except ValueError:
        return JSONResponse({"erreur": "JSON illisible"}, status_code=400)
    groupe = message.get("groupe") if isinstance(message, dict) else None
    donnees = message.get("donnees") if isinstance(message, dict) else None
    if not isinstance(groupe, str) or not GROUPE.match(groupe) or not isinstance(donnees, dict):
        return JSONResponse({"erreur": "attendu : {groupe, donnees, fin}"}, status_code=400)
    p = base.lire(ident)
    if p is None:
        return JSONResponse({"erreur": "passage inconnu"}, status_code=404)
    if (maintenant() - datetime.fromisoformat(p["cree_le"])).total_seconds() > config.DUREE_MAX_PASSAGE:
        return JSONResponse({"erreur": "passage clos"}, status_code=410)
    observations = {}
    if groupe == "geo" and isinstance(donnees.get("horloge_ms"), (int, float)):
        # Écart entre l'horloge du navigateur et celle du serveur (le trajet ajoute quelques centaines de ms).
        observations["horloge_ecart_ms"] = round(donnees["horloge_ms"] - time.time() * 1000)
    if groupe == "webrtc":
        observations["reseau_webrtc"] = observer_webrtc(p, donnees)
    elif groupe == "dns":
        observations["resolveurs"] = observer_dns(donnees)
    elif groupe == "reseau":
        observations["reseau_ips"] = observer_reseau(donnees)
    elif groupe == "avis":
        observations.update(await verifier_avis(p, donnees))
    fin = bool(message.get("fin"))
    if fin:
        await attendre_fiche_ip(ident)
    p = base.ajouter_signaux(ident, groupe, donnees, ip=ip, cookie_retour=request.cookies.get(COOKIE) == ident,
                             fin=fin, observations=observations)
    verdicts = regles.evaluer(p)
    base.enregistrer_verdicts(ident, verdicts)
    if fin:
        log.info("passage %s : %s (%s)", ident, verdicts["statut"], ", ".join(verdicts["echecs"]) or "aucun échec")
    return JSONResponse(verdicts | {"fiche_ip": fiche_ip(p)}, headers={"Cache-Control": "no-store"})


# --------------------------------------------------------------------------------------------
# Avis extérieurs (E1, E2) : jetons vérifiés auprès de Cloudflare et de Google, jamais gardés
# --------------------------------------------------------------------------------------------
TURNSTILE_VERIF = "https://challenges.cloudflare.com/turnstile/v0/siteverify"
RECAPTCHA_VERIF = "https://www.google.com/recaptcha/api/siteverify"


def avis_turnstile() -> bool:
    return bool(config.TURNSTILE_SITE and config.TURNSTILE_SECRET)


def avis_recaptcha() -> bool:
    return bool(config.RECAPTCHA_SITE and config.RECAPTCHA_SECRET)


async def _siteverify(adresse: str, secret: str, jeton: str, ip: str) -> dict[str, Any]:
    client = client_http or httpx.AsyncClient()
    try:
        r = await client.post(adresse, data={"secret": secret, "response": jeton[:4096], "remoteip": ip}, timeout=8)
        return r.json()
    finally:
        if client is not client_http:
            await client.aclose()


async def verifier_turnstile(jeton: str, p: dict[str, Any]) -> dict[str, Any]:
    if not avis_turnstile():
        return {"ok": False, "erreur": "clés absentes"}
    try:
        d = await _siteverify(TURNSTILE_VERIF, config.TURNSTILE_SECRET, jeton, p["ip"])
    except Exception as e:  # noqa: BLE001 — Cloudflare injoignable : non mesuré, pas un échec
        return {"ok": False, "erreur": f"Cloudflare injoignable ({type(e).__name__})"}
    return {"ok": True, "succes": d.get("success") is True, "codes": list(d.get("error-codes") or [])[:5],
            "nom_hote": d.get("hostname"), "action": d.get("action"),
            "cdata_ok": (d.get("cdata") == p["id"]) if "cdata" in d else None, "quand": d.get("challenge_ts"),
            "essai": bool((d.get("metadata") or {}).get("result_with_testing_key"))}


async def verifier_recaptcha(jeton: str, p: dict[str, Any]) -> dict[str, Any]:
    if not avis_recaptcha():
        return {"ok": False, "erreur": "clés absentes"}
    try:
        d = await _siteverify(RECAPTCHA_VERIF, config.RECAPTCHA_SECRET, jeton, p["ip"])
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "erreur": f"Google injoignable ({type(e).__name__})"}
    connus = {"success", "score", "action", "hostname", "error-codes", "challenge_ts"}
    return {"ok": True, "succes": d.get("success") is True, "score": d.get("score"), "action": d.get("action"),
            "nom_hote": d.get("hostname"), "codes": list(d.get("error-codes") or [])[:5], "quand": d.get("challenge_ts"),
            # Au-delà du quota gratuit, Google laisse passer avec un score fixe et un message de quota.
            "quota": "quota" in json.dumps(d).lower(),
            "autres": {k: str(v)[:160] for k, v in d.items() if k not in connus}}


async def cadre_avis(request: Request) -> Response:
    """Le cadre où tournent Turnstile et reCAPTCHA : ainsi, la page du banc n'a jamais leurs éléments,
    que les robots guettent comme signe d'un mur de captcha (le MCP Camoucat change alors d'IP)."""
    ident = request.path_params["id"]
    if not ID_PASSAGE.match(ident):
        return PlainTextResponse("Introuvable.", status_code=404)
    if limiteur.depasse("envoi", ip_client(request), config.LIMITE_ENVOIS_MINUTE):
        return PlainTextResponse("Trop de demandes depuis cette adresse.", status_code=429)
    reponse = templates.TemplateResponse(request, "avis.html", {
        "ident": ident, "turnstile": config.TURNSTILE_SITE if avis_turnstile() else "",
        "recaptcha": config.RECAPTCHA_SITE if avis_recaptcha() else ""})
    reponse.headers["Cache-Control"] = "no-store"
    return reponse


async def verifier_avis(p: dict[str, Any], donnees: dict[str, Any]) -> dict[str, Any]:
    """Vérifie les jetons reçus, puis les retire des mesures (un jeton n'a rien à faire dans la base)."""
    observations = {}
    for nom, verifier in (("turnstile", verifier_turnstile), ("recaptcha", verifier_recaptcha)):
        bloc = donnees.get(nom)
        if isinstance(bloc, dict) and isinstance(bloc.get("jeton"), str) and bloc["jeton"]:
            observations[nom] = await verifier(bloc["jeton"], p)
            bloc["jeton"] = True
        elif isinstance(bloc, dict):
            bloc["jeton"] = bool(bloc.get("jeton"))
    return observations


# --------------------------------------------------------------------------------------------
# Ressources témoins (H10) : une adresse propre au passage, jamais en cache
# --------------------------------------------------------------------------------------------
TEMOINS = {"style.css": "text/css", "image.png": "image/png", "police.woff": "font/woff",
           "favicon.svg": "image/svg+xml"}
FICHIERS_TEMOINS = {"image.png": (DOSSIER / "temoins" / "image.png").read_bytes(),
                    "police.woff": (DOSSIER / "temoins" / "police.woff").read_bytes(),
                    "favicon.svg": (DOSSIER / "static" / "favicon.svg").read_bytes()}


def feuille_temoin(ident: str) -> bytes:
    """La police témoin s'applique au titre, avec repli sur la police système : le navigateur la
    télécharge pour savoir quels caractères elle couvre, sans rien changer à l'affichage."""
    return (f"/* Feuille témoin du passage {ident} (critère H10). */\n"
            f'@font-face {{ font-family: "Banc Temoin"; src: url("/r/{ident}/police.woff") format("woff"); '
            "font-display: swap; }\n"
            'h1 { font-family: "Banc Temoin", system-ui, -apple-system, "Segoe UI", Roboto, "Helvetica Neue", '
            "Arial, sans-serif; }\n").encode()


async def ressource_temoin(request: Request) -> Response:
    ident, nom = request.path_params["id"], request.path_params["nom"]
    if not ID_PASSAGE.match(ident) or nom not in TEMOINS:
        return PlainTextResponse("Introuvable.", status_code=404)
    ip = ip_client(request)
    if limiteur.depasse("envoi", ip, config.LIMITE_ENVOIS_MINUTE):
        return PlainTextResponse("Trop de demandes depuis cette adresse.", status_code=429)
    if request.method == "GET":
        h = request.headers
        base.noter_ressource(ident, nom, {
            "ip": ip, "dest": h.get("sec-fetch-dest"), "mode": h.get("sec-fetch-mode"), "site": h.get("sec-fetch-site"),
            "accept": (h.get("accept") or "")[:100], "user_agent": h.get("user-agent"),
            "cookie": request.cookies.get(COOKIE) == ident})
    corps = feuille_temoin(ident) if nom == "style.css" else FICHIERS_TEMOINS[nom]
    return Response(corps, media_type=TEMOINS[nom], headers={"Cache-Control": "no-store"})


# --------------------------------------------------------------------------------------------
# Historique
# --------------------------------------------------------------------------------------------
async def vers_liste(request: Request) -> Response:
    return RedirectResponse("/passages/", status_code=308)


async def liste_passages(request: Request) -> Response:
    refus = _verifier_mot_de_passe(request)
    if refus:
        return refus
    passages = base.lister(200)
    quand = maintenant()
    lignes = [{"p": p, "v": regles.evaluer(p, quand)} for p in passages]
    return templates.TemplateResponse(request, "passages.html", {"lignes": lignes, "total": base.compter()},
                                      headers={"Cache-Control": "no-store"})


async def liste_json(request: Request) -> Response:
    """Derniers passages en JSON (recette, agents) ; ?etiquette= pour filtrer, ?limite= (≤ 200)."""
    refus = _verifier_mot_de_passe(request)
    if refus:
        return refus
    etiquette = request.query_params.get("etiquette")
    try:
        limite = max(1, min(200, int(request.query_params.get("limite", "50"))))
    except ValueError:
        limite = 50
    quand = maintenant()
    sortie = []
    for p in base.lister(200):
        if etiquette and p.get("etiquette") != etiquette:
            continue
        v = regles.evaluer(p, quand)
        sortie.append({"id": p["id"], "cree_le": p["cree_le"], "etiquette": p.get("etiquette"), "ip": p["ip"],
                       "navigateur": _court_ua(p.get("user_agent")), "statut": v["statut"],
                       "echecs": v["echecs"], "resume_niveaux": v["resume_niveaux"]})
        if len(sortie) >= limite:
            break
    return JSONResponse(sortie, headers={"Cache-Control": "no-store"})


async def detail_passage(request: Request) -> Response:
    refus = _verifier_mot_de_passe(request)
    if refus:
        return refus
    p = base.lire(request.path_params["id"])
    if p is None:
        return PlainTextResponse("Passage inconnu.", status_code=404)
    v = regles.evaluer(p)
    return templates.TemplateResponse(
        request, "passage.html",
        {"p": p, "v": v, "signaux_json": json.dumps(p["signaux"], ensure_ascii=False, indent=2),
         "serveur_json": json.dumps(p["serveur"], ensure_ascii=False, indent=2)},
        headers={"Cache-Control": "no-store"})


async def json_passage(request: Request) -> Response:
    refus = _verifier_mot_de_passe(request)
    if refus:
        return refus
    p = base.lire(request.path_params["id"])
    if p is None:
        return JSONResponse({"erreur": "passage inconnu"}, status_code=404)
    p["verdicts"] = regles.evaluer(p)
    return JSONResponse(p, headers={"Cache-Control": "no-store"})


# --------------------------------------------------------------------------------------------
# Divers
# --------------------------------------------------------------------------------------------
async def sante(request: Request) -> Response:
    return JSONResponse({"ok": True, "passages": base.compter(), "version_regles": regles.VERSION,
                         "statique": VERSION_STATIQUE, "bases": bases_ip.etat()},
                        headers={"Cache-Control": "no-store"})


async def robots(request: Request) -> Response:
    return PlainTextResponse("User-agent: *\nDisallow: /\n")


ENTETES_SECURITE = [
    (b"content-security-policy",
     b"default-src 'self'; img-src 'self' data:; style-src 'self'; "
     b"script-src 'self' https://challenges.cloudflare.com https://www.google.com/recaptcha/ https://www.gstatic.com/recaptcha/; "
     b"frame-src 'self' https://challenges.cloudflare.com https://www.google.com/recaptcha/ https://recaptcha.google.com/recaptcha/; "
     b"connect-src 'self' https://*.ipleak.net https://engine.proxydetect.live; "
     b"worker-src 'self' blob:; frame-ancestors 'self'; base-uri 'none'; form-action 'self'"),
    (b"referrer-policy", b"no-referrer"),
    (b"x-content-type-options", b"nosniff"),
    (b"x-robots-tag", b"noindex, nofollow"),
]


class StatiquesVersionnes(StaticFiles):
    """Sert /static/<version>/banc.js comme /static/banc.js : la version change à chaque déploiement.

    Cloudflare impose au navigateur un cache de 4 h sur les .js, même si l'on demande « no-cache »,
    et les modules importés (./outils.js) ne peuvent pas porter de « ?v= » : c'est donc le dossier
    qui porte la version. Une adresse versionnée ne change jamais : cache d'un an.
    """

    def get_path(self, scope) -> str:
        chemin = super().get_path(scope)
        premier, _, reste = chemin.partition("/")
        return reste if re.fullmatch(r"[0-9a-f]{10}", premier) and reste else chemin


class EnTetesSecurite:
    """Ajoute les en-têtes de sécurité à toutes les réponses (middleware ASGI pur)."""

    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        statique = None
        if scope["path"].startswith("/static/"):
            versionne = re.match(r"^/static/[0-9a-f]{10}/", scope["path"])
            statique = b"public, max-age=31536000, immutable" if versionne else b"no-cache"

        async def envoyer(message) -> None:
            if message["type"] == "http.response.start":
                deja = {nom.lower() for nom, _ in message.get("headers", [])}
                message.setdefault("headers", [])
                message["headers"] = list(message["headers"]) + [
                    (nom, valeur) for nom, valeur in ENTETES_SECURITE if nom not in deja]
                if statique and message["status"] == 200:
                    message["headers"].append((b"cache-control", statique))
            await send(message)

        await self.app(scope, receive, envoyer)


routes = [
    Route("/", page_test),
    Route("/api/passages/{id}/signaux", recevoir_signaux, methods=["POST"]),
    Route("/r/{id}/avis", cadre_avis),
    Route("/r/{id}/{nom}", ressource_temoin, methods=["GET", "HEAD"]),
    Route("/passages", vers_liste),
    Route("/passages/", liste_passages),
    Route("/passages.json", liste_json),
    Route("/passages/{id}.json", json_passage),
    Route("/passages/{id}", detail_passage),
    Route("/sante", sante),
    Route("/robots.txt", robots),
    Mount("/static", StatiquesVersionnes(directory=str(DOSSIER / "static")), name="static"),
]

@contextlib.asynccontextmanager
async def cycle_de_vie(_app):
    global client_http, serveur_stun
    client_http = httpx.AsyncClient(headers={"User-Agent": "banc-antibot/1"})
    boucle = asyncio.create_task(fiches_ip.boucle_mises_a_jour(bases_ip)) if config.MISES_A_JOUR else None
    transport_stun = None
    if config.STUN:
        try:
            transport_stun, serveur_stun = await stun.ouvrir(config.STUN, _noter_udp)
        except OSError as e:          # la page marche sans : le critère A8 le dira
            log.warning("serveur STUN non ouvert sur %s : %s", config.STUN, e)
    try:
        yield
    finally:
        if transport_stun:
            transport_stun.close()
        if boucle:
            boucle.cancel()
        await client_http.aclose()


logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s : %(message)s")
logging.getLogger("httpx").setLevel(logging.WARNING)       # une ligne par appel à proxycheck.io : trop
app = EnTetesSecurite(Starlette(routes=routes, lifespan=cycle_de_vie))

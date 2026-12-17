"""Appli web du banc anti-bot : la page de test, la réception des mesures, l'historique.

- ``/``                         page de test : ouvre un passage, pose un cookie, affiche la boîte
- ``/api/passages/{id}/signaux`` mesures du navigateur (JSON, ou texte pour sendBeacon)
- ``/passages/``                historique (mot de passe), ``/passages/{id}`` et ``{id}.json``
- ``/passages.json``            derniers passages en JSON (mot de passe), ``?etiquette=`` pour filtrer
- ``/sante``                    état du service, pour la recette

Le service écoute sur 127.0.0.1 : seul cloudflared lui parle, et l'IP du visiteur est alors
dans CF-Connecting-IP.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import logging
import re
import time
from collections import defaultdict, deque
from datetime import datetime
from typing import Any, Optional

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, PlainTextResponse, RedirectResponse, Response
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles
from starlette.templating import Jinja2Templates

from . import config, regles
from .base import PARIS, Base, maintenant, nouvel_id

log = logging.getLogger("banc")

DOSSIER = config.RACINE / "banc"
ID_PASSAGE = re.compile(r"^\d{8}-\d{6}-[0-9a-f]{6}$")
GROUPE = re.compile(r"^[a-z_]{1,30}$")
COOKIE = "banc_id"

base = Base(config.BASE)
templates = Jinja2Templates(directory=str(DOSSIER / "templates"))


def _version_statique() -> str:
    """Empreinte des fichiers statiques, pour que les navigateurs reprennent la dernière version."""
    h = hashlib.sha256()
    for f in sorted((DOSSIER / "static").glob("*")):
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
        "serveur": {"chemin": chemin[:300], "envois": 0, "ips_vues": [], "cookie_retour": False},
        "signaux": {},
    }
    base.creer(passage)
    verdicts = regles.evaluer(passage, quand)
    base.enregistrer_verdicts(passage["id"], verdicts)
    log.info("passage %s ouvert : ip=%s étiquette=%s ua=%s", passage["id"], ip, etiquette,
             _court_ua(passage["user_agent"]))
    reponse = templates.TemplateResponse(request, "page.html", {"p": passage, "v": verdicts})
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
    p = base.ajouter_signaux(ident, groupe, donnees, ip=ip, cookie_retour=request.cookies.get(COOKIE) == ident,
                             fin=bool(message.get("fin")))
    verdicts = regles.evaluer(p)
    base.enregistrer_verdicts(ident, verdicts)
    if message.get("fin"):
        log.info("passage %s : %s (%s)", ident, verdicts["statut"], ", ".join(verdicts["echecs"]) or "aucun échec")
    return JSONResponse(verdicts, headers={"Cache-Control": "no-store"})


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
                         "statique": VERSION_STATIQUE}, headers={"Cache-Control": "no-store"})


async def robots(request: Request) -> Response:
    return PlainTextResponse("User-agent: *\nDisallow: /\n")


ENTETES_SECURITE = [
    (b"content-security-policy",
     b"default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; "
     b"worker-src 'self' blob:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"),
    (b"referrer-policy", b"no-referrer"),
    (b"x-content-type-options", b"nosniff"),
    (b"x-robots-tag", b"noindex, nofollow"),
]


class EnTetesSecurite:
    """Ajoute les en-têtes de sécurité à toutes les réponses (middleware ASGI pur)."""

    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def envoyer(message) -> None:
            if message["type"] == "http.response.start":
                deja = {nom.lower() for nom, _ in message.get("headers", [])}
                message.setdefault("headers", [])
                message["headers"] = list(message["headers"]) + [
                    (nom, valeur) for nom, valeur in ENTETES_SECURITE if nom not in deja]
            await send(message)

        await self.app(scope, receive, envoyer)


routes = [
    Route("/", page_test),
    Route("/api/passages/{id}/signaux", recevoir_signaux, methods=["POST"]),
    Route("/passages", vers_liste),
    Route("/passages/", liste_passages),
    Route("/passages.json", liste_json),
    Route("/passages/{id}.json", json_passage),
    Route("/passages/{id}", detail_passage),
    Route("/sante", sante),
    Route("/robots.txt", robots),
    Mount("/static", StaticFiles(directory=str(DOSSIER / "static")), name="static"),
]

logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s : %(message)s")
app = EnTetesSecurite(Starlette(routes=routes))

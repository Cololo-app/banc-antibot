"""Recette du banc anti-bot, sur le vrai système : service, URL publique, vrais navigateurs.

    ./.venv/bin/python recette/recette.py              # complète, environ 1 min 30
    ./.venv/bin/python recette/recette.py --sans-mcp   # sans le passage du MCP Camoucat

Chaque contrôle passe par le vrai service systemd, l'URL publique (Cloudflare) et de vrais
clients : un client sans JavaScript, le Chrome du hub sans fenêtre, et le MCP Camoucat derrière
un modem Free (connecteur « Navigateur + proxy », appelé sur 127.0.0.1:8110). Chaque lot ajoute
ses contrôles. Résultat dans var/recette/derniere.json.

Attendus (lots 1 à 9) :
- client sans JavaScript, depuis le hub : robot, en échec sur H1 (pas de JavaScript), H2 (User-Agent
  de robot), H10 (aucune ressource chargée), A1 (IP d'hébergeur OVH) et A6 (hub) ;
- Chrome du hub sans fenêtre : H1, A5, A8, H3, H5, H10, A11 et H11 réussis (un vrai Chrome ne ment
  pas, n'ajoute pas de bruit, charge ses ressources, envoie un SYN Linux comme son User-Agent,
  négocie TLS 1.3 avec un échange de clés hybride, et notre STUN voit son UDP), A1, A6, A9 (DNS résolu
  par OVH), H2 (« HeadlessChrome »), H7 (webdriver, protocole CDP), H8 (pas de barre d'onglets,
  carte SwiftShader) et H9 (BotD et fpscanner) en échec ; puis il lit la page par un script
  (page.evaluate) : les pièges doivent nommer Playwright dans H7 ; puis il agit comme un robot
  ordinaire (curseur téléporté, ligne droite, window.scrollTo, page.click, page.fill, frappe
  instantanée) : C1 réussi, C2 à C5 en échec ;
- humain simulé : un Chrome avec fenêtre dans un écran virtuel (Xvfb), mené par de vrais
  événements du système (xdotool : trajets courbes, molette, clics de 70 à 130 ms, frappe
  irrégulière) : C1 à C5 réussis (contrôle des fausses alertes du lot 7) ;
- avis extérieurs (lot 9) : sur le passage du Chrome du hub, Turnstile (E1) et reCAPTCHA (E2) sont
  vraiment mesurés (coche ou croix) : clés valides et jetons vérifiés auprès de Cloudflare et Google ;
- MCP Camoucat : IP Free Mobile, et le bot lit le verdict dans la page. Son verdict est une
  mesure, pas la santé du banc : « humain » = OK ; « robot » = À SURVEILLER, avec les critères en
  échec (à corriger côté MCP ou proxys, pas dans le banc).
"""

from __future__ import annotations

import argparse
import asyncio
import json
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Optional

import httpx

RACINE = Path(__file__).resolve().parent.parent
ECRAN_VIRTUEL = ":98"
PUBLIC = "https://antibot.naturef.fr"
LOCAL = "http://127.0.0.1:8023"
MCP = "http://127.0.0.1:8110/mcp"
CHROME = "/usr/bin/google-chrome"
OK, SURVEILLER, ECHEC = "OK", "À SURVEILLER", "ÉCHEC"
# Ce que le MCP Camoucat prend pour un mur de captcha (challenge.py) : si la page en contient, il
# change d'IP. La recette ne lui envoie donc jamais une page qui en porte (relevé sur le Chrome du hub).
MARQUES_DE_MUR = ("g-recaptcha", "cf-chl-widget", "_cf_chl_opt", "challenge-error-text", "captcha-delivery")
marques_vues: list[str] = []


def lire_env() -> dict[str, str]:
    env = {}
    chemin = RACINE / ".env"
    if chemin.exists():
        for ligne in chemin.read_text().splitlines():
            if "=" in ligne and not ligne.lstrip().startswith("#"):
                cle, _, valeur = ligne.partition("=")
                env[cle.strip()] = valeur.strip()
    return env


ENV = lire_env()
AUTH = ("bastien", ENV.get("BANC_MOT_DE_PASSE", ""))
DELAI_JS = float(ENV.get("BANC_DELAI_JS", "30"))
resultats: list[dict[str, str]] = []


def noter(controle: str, statut: str, detail: str) -> None:
    resultats.append({"controle": controle, "statut": statut, "detail": detail})
    print(f"  {statut:<13} {controle} : {detail}", flush=True)


def controle(nom: str):
    """Décorateur : un contrôle qui lève une exception est noté en échec, la recette continue."""
    def envelopper(f: Callable[..., Any]):
        def lancer(*args, **kwargs):
            try:
                return f(*args, **kwargs)
            except Exception as e:  # noqa: BLE001
                noter(nom, ECHEC, f"{type(e).__name__}: {str(e)[:200]}")
                return None
        return lancer
    return envelopper


def passages(etiquette: str) -> list[dict[str, Any]]:
    r = httpx.get(f"{PUBLIC}/passages.json", params={"etiquette": etiquette}, auth=AUTH, timeout=20)
    r.raise_for_status()
    return r.json()


def attendre_passage(etiquette: str, delai: float = 20) -> dict[str, Any]:
    fin = time.monotonic() + delai
    while True:
        liste = passages(etiquette)
        if liste and liste[0]["statut"] != "en_cours":
            return liste[0]
        if time.monotonic() > fin:
            raise RuntimeError(f"aucun passage « {etiquette} » terminé (vus : {liste[:1]})")
        time.sleep(2)


def resume(p: dict[str, Any]) -> str:
    return f"{p['id']} · {p['ip']} · {p['navigateur']} · {p['statut']} ({p['resume_niveaux']}) · échecs {p['echecs'] or 'aucun'}"


# ------------------------------------------------------------------------------------------
# Contrôles
# ------------------------------------------------------------------------------------------
@controle("tests hors ligne")
def tests_hors_ligne() -> None:
    r = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-t", "."],
                       cwd=RACINE, capture_output=True, text=True, timeout=120)
    derniere = (r.stderr.strip().splitlines() or ["?"])[-1]
    compte = next((l for l in r.stderr.splitlines() if l.startswith("Ran ")), "")
    noter("tests hors ligne", OK if r.returncode == 0 else ECHEC, f"{compte} : {derniere}")


@controle("service systemd")
def service() -> None:
    etat = subprocess.run(["systemctl", "is-active", "banc-antibot"], capture_output=True, text=True).stdout.strip()
    noter("service systemd", OK if etat == "active" else ECHEC, f"banc-antibot.service : {etat}")


@controle("santé locale et publique")
def sante() -> None:
    local = httpx.get(f"{LOCAL}/sante", timeout=10).json()
    public = httpx.get(f"{PUBLIC}/sante", timeout=20)
    ok = local.get("ok") and public.status_code == 200 and public.json().get("ok")
    noter("santé locale et publique", OK if ok else ECHEC,
          f"local {local} ; public HTTP {public.status_code}, règles v{public.json().get('version_regles')}")


@controle("bases IP (DB-IP, Tor)")
def bases_ip() -> None:
    bases = httpx.get(f"{LOCAL}/sante", timeout=10).json().get("bases") or {}
    ok = bool(bases.get("dbip_asn") and bases.get("dbip_city") and bases.get("tor"))
    noter("bases IP (DB-IP, Tor)", OK if ok else ECHEC,
          f"DB-IP AS {bases.get('dbip_asn')}, ville {bases.get('dbip_city')} ; Tor : {bases.get('tor')}")


def detail(ident: str) -> dict[str, Any]:
    r = httpx.get(f"{PUBLIC}/passages/{ident}.json", auth=AUTH, timeout=20)
    r.raise_for_status()
    return {c["code"]: c for c in r.json()["verdicts"]["criteres"]}


@controle("fichiers statiques versionnés")
def statiques() -> None:
    version = httpx.get(f"{PUBLIC}/sante", timeout=20).json()["statique"]
    r = httpx.get(f"{PUBLIC}/static/{version}/mesures/empreinte.js", timeout=20)
    page = httpx.get(f"{PUBLIC}/?etiquette=recette-statiques", timeout=20).text
    botd = httpx.get(f"{PUBLIC}/static/{version}/vendor/botd-2.0.0.esm.js", timeout=20)
    fps = httpx.get(f"{PUBLIC}/static/{version}/vendor/fpscanner-1.0.8.es.js", timeout=20)
    ok = (r.status_code == 200 and "mesurerEmpreinte" in r.text and f"/static/{version}/banc.js" in page
          and "BotD v2.0.0" in botd.text and "fastBotDetection" in fps.text)
    noter("fichiers statiques versionnés", OK if ok else ECHEC,
          f"/static/{version}/ : HTTP {r.status_code}, {len(r.text)} octets ; la page charge cette version : "
          f"{'oui' if f'/static/{version}/banc.js' in page else 'NON'} ; BotD HTTP {botd.status_code}, "
          f"fpscanner HTTP {fps.status_code}")


@controle("notre serveur STUN")
def stun_local() -> None:
    """Une demande Binding depuis le hub. L'ouverture du pare-feu est prouvée par le passage du MCP."""
    import ipaddress
    import os
    import socket
    import struct
    adresse = ENV.get("BANC_STUN", "")
    if not adresse:
        noter("notre serveur STUN", SURVEILLER, "BANC_STUN vide : serveur désactivé")
        return
    hote, _, port = adresse.rpartition(":")
    transaction = os.urandom(12)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(3)
        s.connect((hote, int(port)))
        s.send(struct.pack("!HHI", 0x0001, 0, 0x2112A442) + transaction)
        r = s.recv(200)
        moi = s.getsockname()
    masque = struct.pack("!I", 0x2112A442)
    ip = str(ipaddress.ip_address(bytes(a ^ b for a, b in zip(r[28:32], masque))))
    port_vu = (r[26] << 8 | r[27]) ^ 0x2112
    ok = r[:2] == b"\x01\x01" and r[8:20] == transaction and ip == "203.0.113.77" and port_vu == moi[1]
    noter("notre serveur STUN", OK if ok else ECHEC, f"{adresse} répond l'adresse leurre {ip} et mon vrai port {port_vu}")


@controle("historique protégé")
def historique() -> None:
    sans = httpx.get(f"{PUBLIC}/passages/", timeout=20).status_code
    avec = httpx.get(f"{PUBLIC}/passages/", auth=AUTH, timeout=20).status_code
    noter("historique protégé", OK if (sans, avec) == (401, 200) else ECHEC,
          f"sans mot de passe → {sans}, avec → {avec}")


def ouvrir_sans_js(etiquette: str) -> float:
    r = httpx.get(f"{PUBLIC}/?etiquette={etiquette}", timeout=20)
    r.raise_for_status()
    return time.monotonic()


@controle("client sans JavaScript (hub)")
def verifier_sans_js(etiquette: str, ouvert_a: float) -> None:
    reste = DELAI_JS + 2 - (time.monotonic() - ouvert_a)
    if reste > 0:
        time.sleep(reste)
    p = attendre_passage(etiquette)
    attendu = p["statut"] == "robot" and {"A1", "A6", "H1", "H2", "H10"} <= set(p["echecs"])
    noter("client sans JavaScript (hub)", OK if attendu else ECHEC,
          ("repéré comme attendu : " if attendu else "INATTENDU : ") + resume(p))


@controle("Chrome du hub sans fenêtre")
def chrome_du_hub(etiquette: str) -> None:
    from playwright.async_api import async_playwright

    async def lancer() -> str:
        async with async_playwright() as pw:
            nav = await pw.chromium.launch(executable_path=CHROME, headless=True)
            try:
                page = await nav.new_page()
                await page.goto(f"{PUBLIC}/?etiquette={etiquette}", timeout=30_000)
                final = await page.wait_for_selector("#verdict-final", timeout=20_000)
                texte = await final.inner_text()
                html = (await page.content()).lower()
                marques_vues.extend(m for m in MARQUES_DE_MUR if m in html)
                # Lecture de la page par un script, comme un robot ordinaire : les pièges doivent la voir.
                await page.evaluate("document.body.innerText.length")
                # Gestes d'un robot ordinaire après le verdict : C2 à C5 doivent tomber.
                await page.mouse.move(100, 100)
                await asyncio.sleep(0.4)
                await page.mouse.move(900, 500)                       # saut du curseur
                await page.mouse.move(200, 600, steps=25)             # ligne droite
                await page.evaluate("window.scrollTo(0, 800)")        # défilement par script
                await page.click("#essai-bouton")                     # au centre, juste après un saut
                await page.fill("#essai-texte", "bonjour le banc")    # texte inséré d'un bloc
                await page.keyboard.type(" abcdefghij")               # frappe instantanée
                await asyncio.sleep(2.5)
                return texte
            finally:
                await nav.close()

    texte = asyncio.run(lancer())
    p = attendre_passage(etiquette)
    h7 = detail(p["id"]).get("H7", {}).get("detail", "")
    sains = {"H1", "A5", "A8", "H3", "H5", "H10", "C1", "A11", "H11"}
    attendus = {"A1", "A6", "A9", "H2", "H7", "H8", "H9", "C2", "C3", "C4", "C5"}
    attendu = (not (sains & set(p["echecs"])) and attendus <= set(p["echecs"]) and "script de Playwright" in h7
               and not marques_vues)
    noter("Chrome du hub sans fenêtre", OK if attendu else ECHEC,
          ("attendu (A1, A6, A9 : il sort et résout par le hub ; H2 : HeadlessChrome ; H7 : webdriver, CDP et "
           "script Playwright ; H8 : sans affichage ; H9 : BotD et fpscanner ; C2 à C5 : gestes de robot) : "
           if attendu else "INATTENDU : ")
          + resume(p) + f" · page : « {texte[:90]} »" + ("" if attendu else f" · H7 : {h7[:200]}")
          + (f" · MARQUES DE MUR DE CAPTCHA DANS LA PAGE : {', '.join(marques_vues)}" if marques_vues else ""))


def _trajet(depart: tuple[float, float], arrivee: tuple[float, float]) -> list[str]:
    """Trajet de souris « humain » en commandes xdotool : courbe de Bézier, vitesse à secousse
    minimale, petit bruit, un point toutes les 8 ms environ, correction finale."""
    import math
    import random
    (x0, y0), (x1, y1) = depart, arrivee
    dist = math.hypot(x1 - x0, y1 - y0)
    if dist < 2:
        return []
    duree = (250 + 0.55 * dist) * random.uniform(0.85, 1.2)
    nx, ny = -(y1 - y0) / dist, (x1 - x0) / dist
    courbe = random.choice((-1, 1)) * random.uniform(0.08, 0.22) * dist
    cx, cy = (x0 + x1) / 2 + nx * courbe, (y0 + y1) / 2 + ny * courbe
    lignes, t = [], 0.0
    while t < duree:
        s = 10 * (t / duree) ** 3 - 15 * (t / duree) ** 4 + 6 * (t / duree) ** 5
        x = (1 - s) ** 2 * x0 + 2 * (1 - s) * s * cx + s ** 2 * x1 + random.gauss(0, 0.6)
        y = (1 - s) ** 2 * y0 + 2 * (1 - s) * s * cy + s ** 2 * y1 + random.gauss(0, 0.6)
        pas = random.uniform(6.5, 9.5)
        lignes += [f"mousemove {round(x)} {round(y)}", f"sleep {pas / 1000:.4f}"]
        t += pas
    for _ in range(random.randint(2, 4)):
        lignes += [f"mousemove {round(x1 + random.gauss(0, 1.2))} {round(y1 + random.gauss(0, 1.2))}",
                   f"sleep {random.uniform(0.012, 0.03):.3f}"]
    return lignes + [f"mousemove {round(x1)} {round(y1)}"]


@controle("avis extérieurs (Turnstile, reCAPTCHA)")
def avis_exterieurs(etiquette: str) -> None:
    """Les clés du lot 9 marchent : E1 et E2 du Chrome du hub sont mesurés, quel que soit l'avis."""
    if not (ENV.get("BANC_TURNSTILE_SITE") and ENV.get("BANC_RECAPTCHA_SITE")):
        noter("avis extérieurs (Turnstile, reCAPTCHA)", SURVEILLER, "clés absentes de .env : E1 et E2 non mesurés")
        return
    p = attendre_passage(etiquette)
    criteres = detail(p["id"])
    e1, e2 = criteres["E1"], criteres["E2"]
    # Les clés marchent si rien ne dit le contraire et qu'au moins un avis est rendu ; Turnstile peut
    # mettre plus de 9,5 s à juger un Chrome sans fenêtre : ce n'est pas un défaut de configuration.
    config_ko = any(m in c["detail"] for c in (e1, e2) for m in ("clés absentes", "invalid-input-secret", "impossible",
                                                                 "Erreur de Turnstile", "invalid-input-secret"))
    mesures = any(c["statut"] in ("reussi", "echec") for c in (e1, e2))
    quota = "Quota" in e2["detail"]
    statut = ECHEC if config_ko else OK if mesures else SURVEILLER if quota else ECHEC
    noter("avis extérieurs (Turnstile, reCAPTCHA)", statut,
          f"Chrome du hub : E1 {e1['statut']} ({e1['detail'][:90]}) ; E2 {e2['statut']} ({e2['detail'][:90]})")


@controle("humain simulé (vrais événements du système)")
def humain_simule(etiquette: str) -> None:
    """Chrome avec fenêtre dans Xvfb, mené par xdotool : de vrais événements du système, comme une
    souris et un clavier. Playwright ouvre la page et situe le bouton ; il ne fait aucun geste."""
    import os
    import random
    import shutil
    from playwright.async_api import async_playwright
    if not (shutil.which("Xvfb") and shutil.which("xdotool")):
        noter("humain simulé (vrais événements du système)", SURVEILLER, "Xvfb ou xdotool absent du hub")
        return
    env = dict(os.environ, DISPLAY=ECRAN_VIRTUEL)
    ecran = subprocess.Popen(["Xvfb", ECRAN_VIRTUEL, "-screen", "0", "1600x1000x24", "-nolisten", "tcp"],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def xdotool(lignes: list[str]) -> None:
        subprocess.run(["xdotool", "-"], input="\n".join(lignes) + "\n", text=True, env=env, timeout=120, check=True)

    async def lancer() -> str:
        async with async_playwright() as pw:
            nav = await pw.chromium.launch(executable_path=CHROME, headless=False, env=env,
                                           args=["--window-position=0,0", "--window-size=1500,950"])
            try:
                page = await nav.new_page(no_viewport=True)
                await page.goto(f"{PUBLIC}/?etiquette={etiquette}", timeout=30_000)
                await page.wait_for_selector("#verdict-final", timeout=20_000)
                # Écart entre l'écran (xdotool) et la page, relevé sur un vrai mouvement.
                ecart = asyncio.create_task(page.evaluate(
                    "new Promise(r => addEventListener('pointermove', e => r([e.screenX - e.clientX, e.screenY - e.clientY]), {once: true}))"))
                await asyncio.sleep(0.3)
                curseur = (640.0, 420.0)
                await asyncio.to_thread(xdotool, ["mousemove 300 300", "sleep 0.05"] + _trajet((300, 300), curseur))
                dx, dy = await asyncio.wait_for(ecart, 10)
                hauteur = await page.evaluate("innerHeight")
                for _ in range(12):                      # à la molette jusqu'au bouton
                    b = await page.locator("#essai-bouton").bounding_box()
                    if 80 < b["y"] < hauteur - 160:
                        break
                    await asyncio.to_thread(xdotool, ["click 5", "sleep 0.15", "click 5", "sleep 0.4"] if b["y"] > 80
                                            else ["click 4", "sleep 0.15", "click 4", "sleep 0.4"])
                await asyncio.sleep(0.6)
                b = await page.locator("#essai-bouton").bounding_box()
                c = await page.locator("#essai-texte").bounding_box()
                cible_b = (b["x"] + b["width"] / 2 + random.uniform(-25, 25) + dx, b["y"] + b["height"] / 2 + random.uniform(-7, 7) + dy)
                cible_c = (c["x"] + c["width"] * random.uniform(0.2, 0.6) + dx, c["y"] + c["height"] / 2 + random.uniform(-5, 5) + dy)
                lignes = ["sleep 0.4"] + _trajet(curseur, cible_b) + ["sleep 0.18", "mousedown 1",
                          f"sleep {random.uniform(0.07, 0.13):.3f}", "mouseup 1", "sleep 0.5"]
                lignes += _trajet(cible_b, cible_c) + ["sleep 0.22", "mousedown 1", f"sleep {random.uniform(0.07, 0.13):.3f}",
                                                       "mouseup 1", "sleep 0.35"]
                for lettre in "bonjour le banc anti bot":
                    nom = "space" if lettre == " " else lettre
                    lignes += [f"keydown {nom}", f"sleep {random.uniform(0.06, 0.14):.3f}", f"keyup {nom}",
                               f"sleep {random.uniform(0.05, 0.28):.3f}"]
                lignes += ["sleep 0.4"] + _trajet(cible_c, (700 + dx, 500 + dy)) + ["sleep 0.3"]
                for bouton in (5, 5, 5, 5, 4, 4):
                    lignes += [f"click {bouton}", f"sleep {random.uniform(0.09, 0.22):.3f}"]
                await asyncio.to_thread(xdotool, lignes)
                await asyncio.sleep(2.5)
                return await page.inner_text("#verdict-final")
            finally:
                await nav.close()

    try:
        texte = asyncio.run(lancer())
    finally:
        ecran.terminate()
    p = attendre_passage(etiquette)
    criteres = detail(p["id"])
    statuts = {code: criteres[code]["statut"] for code in ("C1", "C2", "C3", "C4", "C5")}
    attendu = all(s == "reussi" for s in statuts.values())
    noter("humain simulé (vrais événements du système)", OK if attendu else ECHEC,
          ("C1 à C5 réussis, aucune fausse alerte : " if attendu else "FAUSSE ALERTE : ")
          + " ; ".join(f"{code} {criteres[code]['detail'][:90]}" for code in statuts if attendu is False or code in ("C2", "C5"))
          + f" · page : « {texte[:70]} »")


class ClientMCP:
    """Client MCP minimal (HTTP « streamable »), comme celui de la recette du MCP."""

    def __init__(self, url: str, timeout: float = 120.0) -> None:
        self.url, self.http, self.n = url, httpx.Client(timeout=timeout), 0
        self.entetes = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
        r = self._post({"method": "initialize", "params": {"protocolVersion": "2025-03-26", "capabilities": {},
                                                           "clientInfo": {"name": "recette-banc", "version": "1"}}})
        if r.headers.get("mcp-session-id"):
            self.entetes["Mcp-Session-Id"] = r.headers["mcp-session-id"]
        self.http.post(self.url, headers=self.entetes, json={"jsonrpc": "2.0", "method": "notifications/initialized"})

    def _post(self, corps: dict) -> httpx.Response:
        self.n += 1
        return self.http.post(self.url, headers=self.entetes, json={"jsonrpc": "2.0", "id": self.n, **corps})

    def appeler(self, outil: str, arguments: dict) -> Any:
        r = self._post({"method": "tools/call", "params": {"name": outil, "arguments": arguments}})
        r.raise_for_status()
        message = None
        if "text/event-stream" in r.headers.get("content-type", ""):
            for ligne in r.text.splitlines():
                if ligne.startswith("data:"):
                    m = json.loads(ligne[5:].strip())
                    if "result" in m or "error" in m:
                        message = m
        else:
            message = r.json()
        if not message or "error" in message:
            raise RuntimeError(f"{outil} : {message and message.get('error')}")
        for bloc in message["result"].get("content", []):
            if bloc.get("type") == "text":
                try:
                    return json.loads(bloc["text"])
                except ValueError:
                    return bloc["text"]
        return message["result"].get("structuredContent")


def modem_de_la_reponse(reponse: Any) -> Optional[int]:
    """Le modem par lequel le MCP a récupéré la page (champ « modem » de sa réponse)."""
    if isinstance(reponse, dict):
        modem = reponse.get("modem")
        if isinstance(modem, int) and not isinstance(modem, bool):
            return modem
        valeurs: Any = reponse.values()
    elif isinstance(reponse, list):
        valeurs = reponse
    else:
        return None
    for valeur in valeurs:
        modem = modem_de_la_reponse(valeur)
        if modem is not None:
            return modem
    return None


def _entier(x: Any) -> bool:
    return isinstance(x, int) and not isinstance(x, bool)


def lire_parc(client: Any) -> tuple[Optional[dict[str, Any]], Optional[str]]:
    """Le parc vu par le MCP (outil status, qui ne touche pas au navigateur, répond même pendant un
    appel et relit les locations sur le Pi) : modem en cours, modems utilisables (Free), modems loués."""
    try:
        etat = client.appeler("status", {})
    except Exception as e:  # noqa: BLE001
        return None, f"état du MCP illisible ({type(e).__name__}) : on ne sait pas sur quel modem il travaille"
    proxies = (etat.get("proxies") if isinstance(etat, dict) else None) or {}
    proxies = proxies if isinstance(proxies, dict) else {}
    modem, loues, utilisables = proxies.get("current_modem"), proxies.get("loues_ecartes"), proxies.get("modems")
    if not _entier(modem):
        return None, "le MCP ne dit pas sur quel modem il travaille (outil status)"
    if not isinstance(loues, list) or not all(_entier(m) for m in loues):
        return None, "le MCP ne dit pas quels modems sont loués (outil status)"
    return {"modem": modem, "loues": set(loues),
            "utilisables": [m for m in utilisables if _entier(m)] if isinstance(utilisables, list) else None}, None


def refus_du_modem(modem: int, parc: dict[str, Any]) -> Optional[str]:
    """Le modem que le banc ne doit pas faire servir au MCP : loué à un client (il ne lui appartient
    plus), ou hors des modems utilisables du MCP (l'Orange, interdit aux scrapers)."""
    if modem in parc["loues"]:
        return f"le modem {modem} est loué à un client"
    if parc["utilisables"] is not None and modem not in parc["utilisables"]:
        return (f"le modem {modem} n'est pas parmi les modems utilisables du MCP "
                f"({', '.join(map(str, parc['utilisables'])) or 'aucun'})")
    return None


def garde_modem(client: Any) -> Optional[str]:
    """Pourquoi ne pas envoyer le MCP maintenant (None : son modem est libre et utilisable).

    Le MCP écarte déjà les modems loués (route d'état du Pi) ; le banc revérifie avec la même
    source, sans liste en dur : un modem loué un jour peut être rendu (le 4, le 18/12 à 08:05)."""
    parc, raison = lire_parc(client)
    if raison:
        return raison
    refus = refus_du_modem(parc["modem"], parc)
    return f"le MCP travaille sur le modem {parc['modem']} : {refus}" if refus else None


def refus_apres_passage(client: Any, modem: Optional[int]) -> Optional[str]:
    """Le MCP peut basculer pendant l'appel : le modem de sa réponse est revérifié."""
    if modem is None:
        return None
    parc, _ = lire_parc(client)
    refus = refus_du_modem(modem, parc) if parc else None
    return f"le MCP est passé par le modem {modem} : {refus}" if refus else None


@controle("passage réel du MCP Camoucat")
def passage_mcp(etiquette: str) -> None:
    if marques_vues:
        noter("passage réel du MCP Camoucat", ECHEC, "NON LANCÉ : la page porte des marques de mur de captcha "
              f"({', '.join(marques_vues)}) ; le MCP la prendrait pour un mur et changerait d'IP")
        return
    client = ClientMCP(MCP)
    raison = garde_modem(client)
    if raison:
        noter("passage réel du MCP Camoucat", SURVEILLER, f"NON LANCÉ : {raison}")
        return
    reponse = client.appeler("scrape", {"urls": [f"{PUBLIC}/?etiquette={etiquette}"], "do_warmup": False,
                                        "extract": "text", "wait_selector": "#verdict-final"})
    modem = modem_de_la_reponse(reponse)
    refus = refus_apres_passage(client, modem)
    texte = json.dumps(reponse, ensure_ascii=False)
    lu = next((morceau.split("\\n")[0] for morceau in texte.split("Verdict final : ")[1:]), None)
    p = attendre_passage(etiquette)
    criteres = detail(p["id"])
    r = httpx.get(f"{PUBLIC}/passages/{p['id']}.json", auth=AUTH, timeout=20).json()
    sources = ((r.get("serveur") or {}).get("reseau_webrtc") or {}).get("sources") or []
    udp = ", ".join(f"{s['ip']}{' en direct, même machine' if s.get('machine_du_banc') else ''}" for s in sources) or "rien"
    lu_txt = f" · modem {modem if modem is not None else '?'} · UDP vu par notre STUN : {udp}" + (f" · le bot a lu « Verdict final : {lu[:80]} »" if lu else " · verdict absent du texte lu par le bot")
    if "E1" in criteres and "E2" in criteres:
        lu_txt += f" · Turnstile : {criteres['E1']['statut']} · reCAPTCHA : {criteres['E2']['detail'][:70]}"
    if refus:
        noter("passage réel du MCP Camoucat", ECHEC, f"INATTENDU : {refus} : " + resume(p) + lu_txt)
    elif p["ip"].startswith("51.68.") or not lu:
        noter("passage réel du MCP Camoucat", ECHEC, "INATTENDU (pas par le modem, ou verdict non lu) : "
              + resume(p) + lu_txt)
    elif p["statut"] == "humain":
        noter("passage réel du MCP Camoucat", OK, "passe pour un humain : " + resume(p) + lu_txt)
    else:
        echecs = " ; ".join(f"{code} {criteres[code]['detail'][:110]}" for code in p["echecs"] if code in criteres)
        noter("passage réel du MCP Camoucat", SURVEILLER, "repéré par le banc (à corriger côté MCP ou proxys) : "
              + resume(p) + f" · {echecs}" + lu_txt)


# ------------------------------------------------------------------------------------------
def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--sans-mcp", action="store_true", help="sans le passage du MCP Camoucat")
    args = parser.parse_args()
    if not AUTH[1]:
        print("BANC_MOT_DE_PASSE absent de .env : lancer deploy/installer.sh d'abord.", file=sys.stderr)
        return 2
    debut = time.monotonic()
    marque = datetime.now().strftime("%H%M%S")
    print(f"Recette du banc anti-bot ({PUBLIC}), {datetime.now():%d/%m/%Y %H:%M:%S}")
    tests_hors_ligne()
    service()
    sante()
    bases_ip()
    statiques()
    stun_local()
    historique()
    sans_js = f"recette-sans-js-{marque}"
    ouvert_a: Optional[float] = None
    try:
        ouvert_a = ouvrir_sans_js(sans_js)
    except Exception as e:  # noqa: BLE001
        noter("client sans JavaScript (hub)", ECHEC, f"ouverture impossible : {e}")
    chrome_du_hub(f"recette-chrome-{marque}")
    avis_exterieurs(f"recette-chrome-{marque}")
    humain_simule(f"recette-humain-{marque}")
    if not args.sans_mcp:
        passage_mcp(f"recette-mcp-{marque}")
    if ouvert_a is not None:
        verifier_sans_js(sans_js, ouvert_a)

    compte = {s: sum(r["statut"] == s for r in resultats) for s in (OK, SURVEILLER, ECHEC)}
    duree = round(time.monotonic() - debut)
    print(f"Bilan : {compte[OK]} OK, {compte[SURVEILLER]} à surveiller, {compte[ECHEC]} en échec ({duree} s).")
    sortie = RACINE / "var" / "recette"
    sortie.mkdir(parents=True, exist_ok=True)
    (sortie / "derniere.json").write_text(json.dumps(
        {"date": datetime.now().astimezone().isoformat(timespec="seconds"), "url": PUBLIC, "duree_s": duree,
         "compte": compte, "controles": resultats}, ensure_ascii=False, indent=1))
    return 0 if compte[ECHEC] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())

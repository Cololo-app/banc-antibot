"""Réglages communs aux tests : base jetable, adresses surveillées, mot de passe d'essai.

À importer AVANT banc.* (la configuration est lue à l'import).
"""
import logging
import os
import tempfile

DOSSIER = tempfile.mkdtemp(prefix="banc-tests-")
os.environ["BANC_BASE"] = os.path.join(DOSSIER, "banc.sqlite")
os.environ["BANC_MOT_DE_PASSE"] = "essai-secret"
os.environ["BANC_ADRESSES_SURVEILLEES"] = "hub=51.68.127.238,vps-sites=149.202.41.165,wireguard=10.66.0.0/24"
os.environ["BANC_DELAI_JS"] = "30"
os.environ["BANC_MISES_A_JOUR"] = "0"          # pas de téléchargement (Tor, DB-IP) pendant les tests
os.environ["BANC_PAYS_ATTENDU"] = "FR"
# Lot 9 : clés d'essai publiques de Cloudflare (Turnstile) ; reCAPTCHA n'en a pas pour la v3.
os.environ["BANC_TURNSTILE_SITE"] = "1x00000000000000000000AA"
os.environ["BANC_TURNSTILE_SECRET"] = "1x0000000000000000000000000000000AA"
os.environ["BANC_RECAPTCHA_SITE"] = "6Lc-essai-site"
os.environ["BANC_RECAPTCHA_SECRET"] = "6Lc-essai-secret"

IP_FREE = "37.167.66.157"
IP_HUB = "51.68.127.238"
IP_VPS = "149.202.41.165"          # VPS des sites : jamais la machine du banc

# Tests silencieux : les journaux de requêtes noient le résultat.
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("banc").setLevel(logging.WARNING)
logging.getLogger("asyncio").setLevel(logging.WARNING)


# --- Fiches IP fabriquées (les vraies bases DB-IP ne sont pas dans le dossier de test) ----------
FICHE_FREE = {"ip": IP_FREE, "version": 4, "bases": True, "pays_code": "FR", "pays": "France",
              "region": "Provence-Alpes-Côte d'Azur", "ville": "Saint-Raphaël", "continent": "Europe",
              "as": 51207, "operateur": "Free Mobile SAS", "classe_as": "mobile", "tor": False}
FICHE_OVH = dict(FICHE_FREE, ip=IP_HUB, ville="Roubaix", region="Hauts-de-France")
FICHE_OVH.update({"as": 16276, "operateur": "OVH SAS", "classe_as": "hebergeur"})
FICHE_ORANGE = dict(FICHE_FREE, ip="2a01:cb1c::1", version=6, ville="Paris", region="Île-de-France")
FICHE_ORANGE.update({"as": 3215, "operateur": "Orange S.A.", "classe_as": "mixte"})


def avis(type_="Wireless", classe="mobile", **detections):
    d = {"proxy": False, "vpn": False, "tor": False, "hosting": False, "anonymous": False,
         "compromised": False, "scraper": False, "risk": 0, "confidence": 100}
    d.update(detections)
    return {"ok": True, "type": type_, "classe": classe, "fournisseur": "essai", "detections": d}


def geo_paris(**changes):
    from banc.base import maintenant
    from banc.fuseaux import decalage_js_attendu
    import time as _time
    g = {"fuseau": "Europe/Paris", "decalage_min": decalage_js_attendu("Europe/Paris", maintenant()),
         "langue": "fr-FR", "langues": ["fr-FR", "fr"], "intl_locale": "fr-FR", "horloge_ms": _time.time() * 1000}
    g.update(changes)
    return g


# --- Identité d'un Firefox 159 honnête sous Windows (lot 3) -------------------------------------
UA_FIREFOX = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:159.0) Gecko/20100101 Firefox/159.0"
UA_CHROME = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
             "Chrome/142.0.0.0 Safari/537.36")


def identite_firefox(**changes):
    contexte = {"ua": UA_FIREFOX, "platform": "Win32", "langues": ["fr-FR", "fr"], "coeurs": 12, "memoire": None,
                "fuseau": "Europe/Paris"}
    i = {
        "navigateur": {"ua": UA_FIREFOX, "app_version": "5.0 (Windows)", "platform": "Win32",
                       "oscpu": "Windows NT 10.0; Win64; x64", "vendor": "", "product_sub": "20100101",
                       "build_id": "20181001000000", "langues": ["fr-FR", "fr"], "coeurs": 12, "memoire": None,
                       "points_tactiles": 0, "webdriver": False, "lecteur_pdf": True, "plugins": 5, "types_mime": 2},
        "moteur": {"eval_longueur": 37, "gecko": True, "blink": False, "webkit": False},
        "client_hints": None,
        "ecran": {"largeur": 1536, "hauteur": 864, "largeur_dispo": 1536, "hauteur_dispo": 816, "profondeur": 24,
                  "profondeur_pixels": 24, "ratio": 1.25, "orientation": "landscape-primary",
                  "interieur": [1536, 730], "exterieur": [1536, 816], "position": [0, 0],
                  "pointeur_fin": True, "pointeur_grossier": False, "survol": True},
        "permissions": {"notification": "default", "geolocation": "prompt", "notifications": "prompt",
                        "camera": "prompt", "microphone": "prompt"},
        "mensonges": {"verifies": 30, "mensonges": []},
        "iframe": dict(contexte, webdriver=False, ecran=[1536, 864]),
        "worker": dict(contexte, ch_plateforme=None),
    }
    for cle, valeur in changes.items():
        if isinstance(valeur, dict) and isinstance(i.get(cle), dict):
            i[cle] = {**i[cle], **valeur}
        else:
            i[cle] = valeur
    return i


def identite_chrome(**changes):
    i = identite_firefox()
    i["navigateur"].update({"ua": UA_CHROME, "app_version": UA_CHROME[8:], "oscpu": None, "vendor": "Google Inc.",
                            "product_sub": "20030107", "build_id": None, "memoire": 8})
    i["moteur"] = {"eval_longueur": 33, "gecko": False, "blink": True, "webkit": False}
    i["client_hints"] = {"marques": ["Google Chrome 142", "Chromium 142", "Not_A Brand 99"], "mobile": False,
                         "plateforme": "Windows", "version_plateforme": "15.0.0", "architecture": "x86", "bits": "64"}
    for contexte in ("iframe", "worker"):
        i[contexte].update({"ua": UA_CHROME, "memoire": 8})
    i.update(changes)
    return i


# --- Empreinte d'un Windows ordinaire (lot 4) ---------------------------------------------------
POLICES_WINDOWS = ["Segoe UI", "Segoe UI Emoji", "Segoe UI Symbol", "Calibri", "Cambria", "Consolas", "Candara",
                   "Constantia", "Corbel", "Ebrima", "Gabriola", "Gadugi", "Leelawadee UI", "Malgun Gothic",
                   "Marlett", "Microsoft Himalaya", "Microsoft Sans Serif", "MS Gothic", "MV Boli", "Nirmala UI",
                   "SimSun", "Sylfaen", "Webdings", "Yu Gothic", "Bahnschrift"]
CARTE = "ANGLE (NVIDIA, NVIDIA GeForce GTX 1650 (0x00001F82) Direct3D11 vs_5_0 ps_5_0, D3D11)"


def empreinte_windows(**changes):
    e = {
        "canvas": {"verdict": "lu", "ecarts": 0, "hash": "c" * 64},
        "webgl": {"verdict": "lu", "ecarts": 0, "hash": "w" * 64, "vendeur": "Google Inc. (NVIDIA)", "carte": CARTE,
                  "parametres": {"MAX_TEXTURE_SIZE": 16384}, "extensions": 35},
        "webgl2": {"verdict": "lu", "ecarts": 0, "hash": "x" * 64},
        "audio": {"verdict": "lu", "ecart": 0, "somme": 35.7383295930922, "frequence": 44100, "hash": "a" * 64},
        "polices": {"presentes": {"Windows": list(POLICES_WINDOWS), "macOS": [], "Linux": ["DejaVu Sans"],
                                  "Communes": ["Arial", "Verdana"]}, "testees": 63},
        "voix": {"nombre": 2, "noms": ["Microsoft Hortense - French (France) (fr-FR)", "Microsoft Julie - French (France) (fr-FR)"]},
        "carte_worker": {"vendeur": "Google Inc. (NVIDIA)", "carte": CARTE},
        "instantane": "1234567890abcdef" * 4,
    }
    for cle, valeur in changes.items():
        e[cle] = {**e[cle], **valeur} if isinstance(valeur, dict) and isinstance(e.get(cle), dict) else valeur
    return e


# --- WebRTC et DNS d'un abonné Free Mobile (lot 5) ----------------------------------------------
FICHE_GOOGLE = {"as": 15169, "operateur": "Google LLC", "pays_code": "FR"}


def candidat(type_="srflx", adresse=IP_FREE, protocole="udp", port=51234, delai=210, liee="0.0.0.0", **autres):
    return {"type": type_, "adresse": adresse, "protocole": protocole, "port": port, "delai_ms": delai,
            "adresse_liee": liee if type_ != "host" else None, "tcp": None, "serveur": None, **autres}


MASQUEE = candidat("host", "0d3b-a1.local", port=9)


LEURRE = "203.0.113.77"


def signaux_webrtc(*candidats, annonce=LEURRE, **changes):
    """Recherche chez les STUN publics, et chez le nôtre (qui a répondu l'adresse leurre)."""
    publics = {"etat": "complet", "duree_ms": 640, "candidats": list(candidats) or [candidat(), dict(MASQUEE)], "erreurs": []}
    notre = {"etat": "complet", "duree_ms": 300, "candidats": [candidat(adresse=annonce, port=51999)], "erreurs": []}
    return {"publics": {**publics, **changes}, "notre": notre}


SIGNAUX_DNS = {"session": "abcdefgh", "reponses": 12, "perdues": 0, "duree_ms": 900, "resolveurs": {"212.27.40.240": 4}}


def observations(sources=({"ip": IP_FREE, "port": 51999, "preuve": "identifiant du passage"},), fiches=None,
                 resolveurs=None, annoncees=(LEURRE,)):
    free = {"as": 51207, "operateur": "Free Mobile SAS", "pays_code": "FR"}
    return {"reseau_webrtc": {"stun_actif": True, "sources": [{"machine_du_banc": False, **s} for s in sources],
                              "fiches": fiches or {IP_FREE: free}, "leurre": LEURRE,
                              "annoncees_pour_le_leurre": list(annoncees)},
            "resolveurs": resolveurs if resolveurs is not None else
            [{"ip": "212.27.40.240", "as": 12322, "operateur": "Free SAS", "pays_code": "FR", "surveillee": None, "nombre": 4}]}


# --- Automatisation et ressources d'un navigateur ordinaire (lot 6) ------------------------------
def automatisation_ok(**changes):
    a = {
        "webdriver": {"page": False, "dans_prototype": True, "getter": True, "propre": False, "iframe": False,
                      "worker": False},
        "traces": [],
        "cdp": {"pile": None, "getter": False},
        "chrome_objet": "undefined",
        "focus": True,
        "visibilite": "visible",
        "peripheriques": {"hautparleurs": 1, "micros": 1, "cameras": 1},
        "botd": {"robot": False, "type": None, "detections": [], "detecteurs": 18, "duree_ms": 12},
        "fpscanner": {"robot": False, "detections": [], "regles": 21, "fsid": "FS1_000000000000000000000_00000h0000",
                      "duree_ms": 310},
        "duree_ms": 420,
    }
    for cle, valeur in changes.items():
        a[cle] = {**a[cle], **valeur} if isinstance(valeur, dict) and isinstance(a.get(cle), dict) else valeur
    return a


DESTINATIONS = {"style.css": "style", "image.png": "image", "police.woff": "font", "favicon.svg": "image"}


def ressources_ok(ip=IP_FREE, sauf=(), **changes):
    """Les quatre ressources témoins, chargées par le moteur du navigateur (ou toutes sauf `sauf`)."""
    r = {nom: {"ip": ip, "dest": dest, "mode": "cors" if dest == "font" else "no-cors", "site": "same-origin",
               "accept": "*/*", "cookie": True, "ms": 120 + 40 * i, "nombre": 1, "ua_identique": True, "autre_ip": False}
         for i, (nom, dest) in enumerate(DESTINATIONS.items()) if nom not in sauf}
    for nom, valeur in changes.items():
        r[nom] = {**r[nom], **valeur}
    return r


# Ce que banc.js envoie au serveur, et les en-têtes du moteur pour chaque ressource témoin.
EN_TETES_RESSOURCES = {"style.css": {"Sec-Fetch-Dest": "style", "Sec-Fetch-Mode": "no-cors", "Accept": "text/css,*/*;q=0.1"},
                       "image.png": {"Sec-Fetch-Dest": "image", "Sec-Fetch-Mode": "no-cors", "Accept": "image/avif,image/webp,*/*"},
                       "police.woff": {"Sec-Fetch-Dest": "font", "Sec-Fetch-Mode": "cors", "Accept": "application/font-woff2;q=1.0,*/*;q=0.8"},
                       "favicon.svg": {"Sec-Fetch-Dest": "image", "Sec-Fetch-Mode": "no-cors", "Accept": "image/avif,image/webp,*/*"}}


# --- Comportement d'un humain à la souris et au clavier (lot 7) ---------------------------------
def trait(n=24, corde=420, rectitude=0.93, ecart_max=14.5, cv_vitesse=0.58, dt_median=8.3, **autres):
    return {"n": n, "debut_ms": 5200, "duree_ms": 380, "longueur": round(corde / rectitude), "corde": corde,
            "rectitude": rectitude, "ecart_max": ecart_max, "cv_vitesse": cv_vitesse, "vitesse_px_ms": 1.2,
            "dt_median": dt_median, "saut_max": 41, **autres}


def comportement_humain(**changes):
    c = {
        "version": 412, "duree_ms": 21000, "fenetre": [1536, 730],
        "visibilite": {"initiale": "visible", "actuelle": "visible", "a_ete_visible": True, "changements": 0, "cachee_ms": 0},
        "focus": {"initial": True, "actuel": True, "a_eu_focus": True, "gains": 0, "pertes": 0},
        "pendant_cachee": 0, "touches_sans_focus": 0,
        "souris": {"points": 386, "traits": [trait(), trait(n=31, corde=610, rectitude=0.88, ecart_max=37.0, cv_vitesse=0.71),
                                              trait(n=12, corde=180, rectitude=0.97, ecart_max=4.2, cv_vitesse=0.44)],
                   "sauts": [], "sorties": 1, "coalesces_max": 3, "coalesces_multiples": 40, "mouvement_nul": 0,
                   "mouvement_total": 150, "ecran_egal": 0, "ecran_ecarts": [[0, 86]], "trace": [[10, 20, 5200], [40, 30, 5216]]},
        "defilement": {"evenements": 14, "gestes": 3, "script": 0, "gestes_script": [], "causes": {"molette": 14},
                       "ajustements": 0, "y_max": 1900, "molette": {"n": 9, "modes": {"0": 9}, "exemples": [102, 102, 102]}},
        "clics": [{"ms": 9100, "x": 412.0, "y": 233.0, "clavier": False, "cible": "button#essai-bouton", "taille": [120, 38],
                   "centre_ecart": [-13.4, 4.2], "duree_ms": 96.0, "mouvements_avant": 14, "ecart_curseur": 0.0}],
        "frappe": {"touches": 18, "appuis_ms": [82, 95, 77, 104, 120, 88, 91, 99, 85, 110],
                   "intervalles_ms": [180, 145, 260, 132, 410, 155, 198, 240, 171, 133], "insertions_sans_touche": 0,
                   "insertions_avec_touche": 18, "colles": 0},
        "toucher": {"appuis": 0, "mouvements": 0},
        "non_fiables": {},
    }
    for cle, valeur in changes.items():
        c[cle] = {**c[cle], **valeur} if isinstance(valeur, dict) and isinstance(c.get(cle), dict) else valeur
    return c


# --- Réseau d'un abonné Free sous Windows (lot 8) ------------------------------------------------
def reseau_ok(ip=IP_FREE, **changes):
    """Trace de Cloudflare et test passif de proxydetect.live : SYN Windows, latences directes."""
    r = {
        "trace": {"ip": ip, "http": "http/2", "tls": "TLSv1.3", "kex": "X25519MLKEM768", "sni": "plaintext",
                  "colo": "CDG", "loc": "FR", "uag": UA_FIREFOX, "duree_ms": 90},
        "proxydetect": {
            "ip": ip, "fini": True, "en_attente": [], "duree_ms": 1400,
            "tests": {
                "tcpip_fp": {"is_proxy": False, "is_vpn": None, "info": {
                    "avg_score_os_class": {"Windows": 15.0, "Linux": 4.7, "Mac OS": 3.1, "iOS": 2.0},
                    "tcpIpHighestOs": "Windows", "userAgentOs": "Windows", "relayProbability": 0.0009,
                    "fp": {"ttl": 116, "fenetre": 64240, "options": "M1460,N,W8,N,N,S,", "mss": 1460}}},
                "tls_rtt": {"is_proxy": False, "is_vpn": None, "info": {"tcpRtt": 48.2, "tlsMs": 140.3, "ratio": 2.91,
                                                                        "verdict": "direct", "proto": "TLSv1.3"}},
                "h2_ping": {"is_proxy": False, "is_vpn": None, "info": {"tcpRtt": 48.2, "h2Med": 49.0, "ratio": 1.02,
                                                                        "threshold": 1.8, "verdict": "direct", "alpn": "h2"}},
            },
            "proxy": {"est": False, "score": 10, "avis": "10/100 - Very likely not a Proxy"},
            "vpn": {"est": False, "score": 0, "avis": "0/100 - Very likely not a VPN"},
            "client": {"menaces": []}, "ipapi": {"asn": 51207, "org": "Free Mobile SAS", "type": "isp"},
        },
    }
    for cle, valeur in changes.items():
        r[cle] = {**r[cle], **valeur} if isinstance(valeur, dict) and isinstance(r.get(cle), dict) else valeur
    return r



# --- Avis extérieurs : Turnstile sans défi, reCAPTCHA 0,9 (lot 9) ----------------------------
def avis_client(**changes):
    a = {"turnstile": {"etat": "jeton", "interactif": False, "apres_interactif": False, "jeton": True, "erreur": None,
                       "code": None, "debut_ms": 300, "fin_ms": 2100, "appels": ["jeton@2100"]},
         "recaptcha": {"jeton": True, "erreur": None, "debut_ms": 300, "fin_ms": 1500}}
    for cle, valeur in changes.items():
        a[cle] = {**a[cle], **valeur} if isinstance(valeur, dict) and isinstance(a.get(cle), dict) else valeur
    return a


def verif_turnstile(**changes):
    return {"ok": True, "succes": True, "codes": [], "nom_hote": "antibot.naturef.fr", "action": "banc", "cdata_ok": True,
            "quand": "2026-12-18T09:00:00.000Z", "essai": False, **changes}


def verif_recaptcha(**changes):
    return {"ok": True, "succes": True, "score": 0.9, "action": "banc", "nom_hote": "antibot.naturef.fr", "codes": [],
            "quand": "2026-12-18T09:00:00Z", "quota": False, "autres": {}, **changes}

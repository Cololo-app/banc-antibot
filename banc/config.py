"""Réglages du banc, lus dans l'environnement (fichier .env chargé par systemd ou par lancer.sh).

Préfixe BANC_. Aucun secret ici : le mot de passe de l'historique vient de .env, hors git.
"""

from __future__ import annotations

import ipaddress
import os
from pathlib import Path

RACINE = Path(__file__).resolve().parent.parent


def _env(nom: str, defaut: str = "") -> str:
    return os.environ.get(f"BANC_{nom}", defaut).strip()


def _chemin(valeur: str) -> Path:
    p = Path(valeur)
    return p if p.is_absolute() else RACINE / p


HOTE = _env("HOTE", "127.0.0.1")
PORT = int(_env("PORT", "8023"))
BASE = _chemin(_env("BASE", "var/banc.sqlite"))
JOURS = int(_env("JOURS", "30"))
MOT_DE_PASSE = _env("MOT_DE_PASSE")
UTILISATEUR = _env("UTILISATEUR", "bastien")
DELAI_JS = float(_env("DELAI_JS", "30"))

# Lot 2 : pays attendu pour l'IP (abonné mobile français), écart d'horloge toléré, clé
# proxycheck.io facultative (sans clé : 100 requêtes par jour, réponses gardées 24 h par IP).
PAYS_ATTENDU = _env("PAYS_ATTENDU", "FR").upper()
ECART_HORLOGE_MAX_S = float(_env("ECART_HORLOGE_MAX_S", "60"))
PROXYCHECK_CLE = _env("PROXYCHECK_CLE")
MISES_A_JOUR = _env("MISES_A_JOUR", "1") == "1"      # liste Tor et DB-IP téléchargées par le service

# Lot 5 : notre serveur STUN (« 51.68.127.238:3478 », vide = aucun) et AS de nos hébergeurs :
# un résolveur DNS qui en vient trahit une résolution faite par le hub (critère A9).
STUN = _env("STUN")
AS_A_NOUS = {int(x) for x in _env("AS_A_NOUS", "16276").split(",") if x.strip()}

# Lot 9 : avis extérieurs. Clés créées par Bastien (Turnstile dans Cloudflare, reCAPTCHA v3 dans
# Google Cloud) ; vides = critères E1 et E2 non mesurés. Les clés de site sont publiques (dans la
# page) ; les secrètes ne servent qu'au serveur, pour vérifier les jetons (siteverify).
TURNSTILE_SITE = _env("TURNSTILE_SITE")
TURNSTILE_SECRET = _env("TURNSTILE_SECRET")
RECAPTCHA_SITE = _env("RECAPTCHA_SITE")
RECAPTCHA_SECRET = _env("RECAPTCHA_SECRET")
SEUIL_RECAPTCHA = float(_env("SEUIL_RECAPTCHA", "0.7"))

# Un passage ne reçoit plus de mesures au-delà de ce délai après son ouverture (s).
DUREE_MAX_PASSAGE = 3600

# Limites contre les abus de la page publique (par IP et par minute).
LIMITE_PASSAGES_MINUTE = int(_env("LIMITE_PASSAGES_MINUTE", "20"))
LIMITE_ENVOIS_MINUTE = int(_env("LIMITE_ENVOIS_MINUTE", "240"))
TAILLE_MAX_ENVOI = 256 * 1024


def _surveillees(valeur: str) -> list[tuple[str, ipaddress._BaseNetwork]]:
    """« hub=51.68.127.238,wireguard=10.66.0.0/24 » -> [(nom, réseau), …]."""
    sortie = []
    for morceau in filter(None, (m.strip() for m in valeur.split(","))):
        nom, _, adresse = morceau.partition("=")
        if not adresse:          # adresse seule, sans nom
            adresse = nom
        sortie.append((nom.strip(), ipaddress.ip_network(adresse.strip(), strict=False)))
    return sortie


ADRESSES_SURVEILLEES = _surveillees(_env("ADRESSES_SURVEILLEES", ""))

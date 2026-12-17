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

IP_FREE = "37.167.66.157"
IP_HUB = "51.68.127.238"

# Tests silencieux : les journaux de requêtes noient le résultat.
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("banc").setLevel(logging.WARNING)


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

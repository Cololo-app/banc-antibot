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

IP_FREE = "37.167.66.157"
IP_HUB = "51.68.127.238"

# Tests silencieux : les journaux de requêtes noient le résultat.
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("banc").setLevel(logging.WARNING)

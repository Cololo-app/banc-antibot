"""Garde du modem : le banc n'envoie le MCP que sur un modem libre (pas loué) et utilisable (Free)."""
from tests import outils  # noqa: F401 — réglages avant banc.*

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "recette"))
import recette  # noqa: E402


class FauxClient:
    def __init__(self, etat=None, erreur=None):
        self.etat, self.erreur, self.appels = etat, erreur, []

    def appeler(self, outil, arguments):
        self.appels.append(outil)
        if self.erreur:
            raise self.erreur
        return self.etat


def etat(modem, loues=(), modems=(1, 4)):
    return {"proxies": {"host": "10.66.0.2", "current_modem": modem, "modems": list(modems), "loues_ecartes": list(loues)}}


class GardeModem(unittest.TestCase):
    def test_modem_libre(self):
        client = FauxClient(etat(1))
        self.assertIsNone(recette.garde_modem(client))
        self.assertEqual(client.appels, ["status"])

    def test_modem_4_rendu_par_son_locataire(self):
        # Le 18/12 : location du modem 4 finie à 08:05, le MCP y bascule à bon droit à 10:17.
        self.assertIsNone(recette.garde_modem(FauxClient(etat(4))))

    def test_modem_loue_refuse(self):
        raison = recette.garde_modem(FauxClient(etat(4, loues=[4])))
        self.assertIn("modem 4 : le modem 4 est loué à un client", raison)

    def test_modem_hors_des_utilisables_refuse(self):
        # L'Orange (3) n'est jamais parmi les modems utilisables du MCP (free_only).
        self.assertIn("pas parmi les modems utilisables du MCP (1, 4)", recette.garde_modem(FauxClient(etat(3))))

    def test_locations_inconnues(self):
        sans = {"proxies": {"current_modem": 1, "modems": [1, 4]}}
        self.assertIn("quels modems sont loués", recette.garde_modem(FauxClient(sans)))

    def test_bascule_pendant_le_passage(self):
        self.assertIsNone(recette.refus_apres_passage(FauxClient(etat(1)), 1))
        self.assertIsNone(recette.refus_apres_passage(FauxClient(etat(1)), None))
        self.assertIn("passé par le modem 5 : le modem 5 est loué",
                      recette.refus_apres_passage(FauxClient(etat(1, loues=[5], modems=(1, 4, 5))), 5))

    def test_etat_illisible(self):
        self.assertIn("illisible", recette.garde_modem(FauxClient(erreur=RuntimeError("délai"))))
        self.assertIn("ne dit pas", recette.garde_modem(FauxClient({"proxies": {"erreur": "parc illisible"}})))
        self.assertIn("ne dit pas", recette.garde_modem(FauxClient("texte")))

    def test_modem_lu_dans_la_reponse(self):
        reponse = {"results": [{"url": "https://antibot.naturef.fr/", "ok": True, "modem": 4, "text": "…"}]}
        self.assertEqual(recette.modem_de_la_reponse(reponse), 4)
        self.assertIsNone(recette.modem_de_la_reponse({"results": [{"ok": False, "modem": None}]}))
        self.assertIsNone(recette.modem_de_la_reponse("texte"))


if __name__ == "__main__":
    unittest.main()

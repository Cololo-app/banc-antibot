"""Garde du modem : le banc n'envoie le MCP que sur un modem permis (1 ou 5), jamais sur le 4 loué."""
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


def etat(modem):
    return {"proxies": {"host": "10.66.0.2", "current_modem": modem, "modems": [1, 4], "loues_ecartes": []}}


class GardeModem(unittest.TestCase):
    def test_modems_permis_par_defaut(self):
        self.assertEqual(recette.MODEMS_PERMIS, frozenset({1, 5}))

    def test_modem_1_permis(self):
        client = FauxClient(etat(1))
        self.assertIsNone(recette.garde_modem(client))
        self.assertEqual(client.appels, ["status"])

    def test_modem_4_loue_refuse_meme_si_le_mcp_le_croit_libre(self):
        raison = recette.garde_modem(FauxClient(etat(4)))
        self.assertIn("modem 4", raison)
        self.assertIn("permis : 1 ou 5", raison)

    def test_modem_3_orange_refuse(self):
        self.assertIn("modem 3", recette.garde_modem(FauxClient(etat(3))))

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

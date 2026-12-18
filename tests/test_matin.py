"""Passage du matin (lot 10) : comparaison avec la veille et texte de l'alerte Discord."""
from tests import outils  # noqa: F401 — réglages avant banc.*

import unittest

from banc import matin

CRITERES = {
    "A12": {"code": "A12", "titre": "Aucun relais visible aux latences", "statut": "echec",
            "detail": "PING HTTP/2 en 83,7 ms pour un aller-retour TCP de 43,2 ms (rapport 1,71, seuil 1,65)."},
    "C3": {"code": "C3", "titre": "Défilement à la molette ou au clavier", "statut": "echec", "detail": "Par script."},
    "H11": {"code": "H11", "titre": "TLS et HTTP d'un navigateur récent", "statut": "reussi", "detail": "TLS 1.3."},
    "E2": {"code": "E2", "titre": "reCAPTCHA v3 : score d'humain", "statut": "non_mesure", "detail": "Quota."},
}
PASSAGE = {"id": "20261219-060012-abcdef", "ip": "37.167.46.232", "statut": "robot", "echecs": ["A12", "C3"]}


def veille(**statuts):
    base = {"A12": "reussi", "C3": "echec", "H11": "reussi", "E2": "reussi"}
    base.update(statuts)
    return {"quand": "18/12 à 06:00", "id": "20261218-060000-000000", "statuts": base}


class Comparer(unittest.TestCase):
    def setUp(self):
        self.jour = matin.etat_du_jour(PASSAGE, CRITERES, "19/12 à 06:00")

    def test_un_critere_passe_au_rouge(self):
        ecarts = matin.comparer(veille(), self.jour)
        self.assertEqual(ecarts["rouges"], ["A12"])
        self.assertEqual(ecarts["toujours"], ["C3"])
        self.assertTrue(matin.faut_il_prevenir(veille(), ecarts))

    def test_rien_de_neuf(self):
        ecarts = matin.comparer(veille(A12="echec"), self.jour)
        self.assertEqual(ecarts["rouges"], [])
        self.assertFalse(matin.faut_il_prevenir(veille(A12="echec"), ecarts))

    def test_retour_au_vert_et_non_mesure(self):
        jour = dict(self.jour, statuts={"A12": "echec", "C3": "reussi", "H11": "reussi", "E2": "non_mesure"})
        ecarts = matin.comparer(veille(A12="echec"), jour)
        self.assertEqual(ecarts["verts"], ["C3"])
        self.assertEqual(ecarts["rouges"], [])          # E2 non mesuré n'est pas « au rouge »

    def test_nouveau_critere_en_echec(self):
        jour = dict(self.jour, statuts={**self.jour["statuts"], "E3": "echec"})
        ecarts = matin.comparer(veille(A12="echec"), jour)
        self.assertEqual(ecarts["nouveaux"], ["E3"])

    def test_premier_passage(self):
        self.assertTrue(matin.faut_il_prevenir(None, matin.comparer(None, self.jour)))

    def test_ordre_des_codes(self):
        jour = {"statuts": {"H2": "echec", "A12": "echec", "A3": "echec", "C1": "echec"}}
        avant = {"statuts": {"H2": "reussi", "A12": "reussi", "A3": "reussi", "C1": "reussi"}}
        self.assertEqual(matin.comparer(avant, jour)["rouges"], ["A3", "A12", "H2", "C1"])


class Messages(unittest.TestCase):
    def test_alerte(self):
        jour = matin.etat_du_jour(PASSAGE, CRITERES, "19/12 à 06:00")
        texte = matin.message(jour, matin.comparer(veille(), jour), CRITERES, veille())
        self.assertIn("1 critère passé au rouge", texte)
        self.assertIn("- A12 Aucun relais visible aux latences : PING HTTP/2", texte)
        self.assertIn("Toujours en échec depuis hier : C3.", texte)
        self.assertIn("https://antibot.naturef.fr/passages/20261219-060012-abcdef", texte)
        self.assertLess(len(texte), 2000)

    def test_premier_message(self):
        jour = matin.etat_du_jour(PASSAGE, CRITERES, "19/12 à 06:00")
        texte = matin.message(jour, matin.comparer(None, jour), CRITERES, None)
        self.assertIn("premier passage du matin", texte)
        self.assertIn("repérable comme robot (A12, C3)", texte)

    def test_echec_et_longueur(self):
        texte = matin.message_echec("19/12 à 06:00", "x" * 3000)
        self.assertLessEqual(len(texte), matin.LIMITE_DISCORD)
        self.assertTrue(texte.endswith("…"))

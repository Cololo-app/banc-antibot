"""Règles H1, A5, A6 et synthèse, sur des passages fabriqués."""
from tests import outils  # noqa: F401 — réglages avant banc.*

import unittest
from datetime import timedelta

from banc import regles
from banc.base import maintenant
from tests.outils import IP_FREE, IP_HUB

SOCLE_OK = {"js": True, "cookie_actif": True, "cookie_js": True, "local_storage": True,
            "session_storage": True, "indexed_db": True}


def passage(ip=IP_FREE, en_tetes=None, signaux=None, cookie_retour=True, age_s=1.0, fin=True):
    cree = maintenant() - timedelta(seconds=age_s)
    serveur = {"cookie_retour": cookie_retour}
    if fin and signaux:
        serveur["fin_le"] = maintenant().isoformat()
    return {"id": "20261217-120000-abcdef", "cree_le": cree.isoformat(), "maj_le": cree.isoformat(),
            "ip": ip, "en_tetes": en_tetes if en_tetes is not None else [["host", "antibot.naturef.fr"]],
            "serveur": serveur, "signaux": signaux if signaux is not None else {}}


def statut(p, code):
    return next(c for c in regles.evaluer(p)["criteres"] if c["code"] == code)


class A5EnTetesProxy(unittest.TestCase):
    def test_requete_propre(self):
        self.assertEqual(statut(passage(), "A5")["statut"], regles.REUSSI)

    def test_x_forwarded_for_pose_par_cloudflare(self):
        p = passage(en_tetes=[["cf-connecting-ip", IP_FREE], ["x-forwarded-for", IP_FREE]])
        self.assertEqual(statut(p, "A5")["statut"], regles.REUSSI)

    def test_x_forwarded_for_envoye_par_le_client(self):
        p = passage(en_tetes=[["cf-connecting-ip", IP_FREE], ["x-forwarded-for", f"10.0.0.7, {IP_FREE}"]])
        verdict = statut(p, "A5")
        self.assertEqual(verdict["statut"], regles.ECHEC)
        self.assertIn("10.0.0.7", verdict["detail"])
        self.assertNotIn(IP_FREE, verdict["detail"])

    def test_via(self):
        verdict = statut(passage(en_tetes=[["Via", "1.1 squid"]]), "A5")
        self.assertEqual(verdict["statut"], regles.ECHEC)
        self.assertIn("Via: 1.1 squid", verdict["detail"])


class A6AdressesSurveillees(unittest.TestCase):
    def test_ip_mobile(self):
        self.assertEqual(statut(passage(), "A6")["statut"], regles.REUSSI)

    def test_connexion_depuis_le_hub(self):
        verdict = statut(passage(ip=IP_HUB), "A6")
        self.assertEqual(verdict["statut"], regles.ECHEC)
        self.assertIn("« hub »", verdict["detail"])

    def test_hub_dans_un_en_tete(self):
        p = passage(en_tetes=[["cf-connecting-ip", IP_FREE], ["x-forwarded-for", f"{IP_HUB}, {IP_FREE}"]])
        verdict = statut(p, "A6")
        self.assertEqual(verdict["statut"], regles.ECHEC)
        self.assertIn("x-forwarded-for", verdict["detail"])

    def test_reseau_wireguard(self):
        verdict = statut(passage(en_tetes=[["x-real-ip", "10.66.0.2"]]), "A6")
        self.assertEqual(verdict["statut"], regles.ECHEC)
        self.assertIn("wireguard", verdict["detail"])


class H1NavigateurActif(unittest.TestCase):
    def test_en_attente_au_debut(self):
        self.assertEqual(statut(passage(age_s=2), "H1")["statut"], regles.EN_ATTENTE)

    def test_sans_javascript_apres_le_delai(self):
        verdict = statut(passage(age_s=40), "H1")
        self.assertEqual(verdict["statut"], regles.ECHEC)
        self.assertIn("Aucun JavaScript", verdict["detail"])

    def test_navigateur_complet(self):
        self.assertEqual(statut(passage(signaux={"socle": SOCLE_OK}), "H1")["statut"], regles.REUSSI)

    def test_cookie_non_revenu(self):
        verdict = statut(passage(signaux={"socle": SOCLE_OK}, cookie_retour=False), "H1")
        self.assertEqual(verdict["statut"], regles.ECHEC)
        self.assertIn("cookie posé par le serveur", verdict["detail"])

    def test_stockage_refuse(self):
        socle = dict(SOCLE_OK, local_storage="SecurityError")
        verdict = statut(passage(signaux={"socle": socle}), "H1")
        self.assertEqual(verdict["statut"], regles.ECHEC)
        self.assertIn("localStorage inutilisable (SecurityError)", verdict["detail"])


class Synthese(unittest.TestCase):
    def test_humain(self):
        v = regles.evaluer(passage(signaux={"socle": SOCLE_OK}))
        self.assertEqual(v["statut"], "humain")
        self.assertEqual(v["libelle"], "Passe pour un humain")
        self.assertEqual(v["resume_niveaux"], "Anonymat 2/2 · Humanisation 1/1")

    def test_en_cours(self):
        self.assertEqual(regles.evaluer(passage(age_s=1))["statut"], "en_cours")

    def test_robot_sans_javascript_depuis_le_hub(self):
        v = regles.evaluer(passage(ip=IP_HUB, age_s=40))
        self.assertEqual(v["statut"], "robot")
        self.assertEqual(v["echecs"], ["A6", "H1"])
        self.assertEqual(v["libelle"], "Repérable comme robot : 2 critères en échec")

    def test_regle_en_erreur_ne_casse_pas_la_synthese(self):
        p = passage(signaux={"socle": SOCLE_OK})
        p["en_tetes"] = None          # A5 et A6 lèvent une exception
        v = regles.evaluer(p)
        self.assertEqual({c["code"]: c["statut"] for c in v["criteres"]}["A5"], regles.NON_MESURE)
        self.assertIn("non mesuré", v["resume_niveaux"])


if __name__ == "__main__":
    unittest.main()

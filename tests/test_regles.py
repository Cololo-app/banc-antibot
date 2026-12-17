"""Règles et synthèse, sur des passages fabriqués."""
from tests import outils  # noqa: F401 — réglages avant banc.*

import unittest
from datetime import timedelta

from banc import regles
from banc.base import maintenant
from banc.ip import classer_as
from tests.outils import FICHE_FREE, FICHE_ORANGE, FICHE_OVH, IP_FREE, IP_HUB, avis, geo_paris

SOCLE_OK = {"js": True, "cookie_actif": True, "cookie_js": True, "local_storage": True,
            "session_storage": True, "indexed_db": True}
EN_TETES_FR = [["host", "antibot.naturef.fr"], ["accept-language", "fr-FR,fr;q=0.9"]]


def passage(ip=IP_FREE, en_tetes=None, signaux=None, cookie_retour=True, age_s=1.0, fin=True,
            fiche=None, avis_ip="defaut", ecart_ms=150):
    """Par défaut : un abonné Free Mobile à Paris, navigateur complet, mesures terminées."""
    cree = maintenant() - timedelta(seconds=age_s)
    if signaux is None:
        signaux = {"socle": SOCLE_OK, "geo": geo_paris()}
    serveur = {"cookie_retour": cookie_retour, "ip_info": fiche if fiche is not None else dict(FICHE_FREE, ip=ip),
               "proxycheck": avis() if avis_ip == "defaut" else avis_ip, "horloge_ecart_ms": ecart_ms}
    if fin and signaux:
        serveur["fin_le"] = maintenant().isoformat()
    return {"id": "20261217-120000-abcdef", "cree_le": cree.isoformat(), "maj_le": cree.isoformat(),
            "ip": ip, "en_tetes": en_tetes if en_tetes is not None else list(EN_TETES_FR),
            "serveur": serveur, "signaux": signaux}


def critere(p, code):
    return next(c for c in regles.evaluer(p)["criteres"] if c["code"] == code)


class ClasserAS(unittest.TestCase):
    def test_classes(self):
        self.assertEqual(classer_as(51207, "Free Mobile SAS"), "mobile")
        self.assertEqual(classer_as(12322, "Free SAS"), "fixe")
        self.assertEqual(classer_as(3215, "Orange S.A."), "mixte")
        self.assertEqual(classer_as(16276, "OVH SAS"), "hebergeur")
        self.assertEqual(classer_as(64512, "Exemple Cloud Hosting"), "hebergeur")
        self.assertEqual(classer_as(64512, "Petit FAI"), "inconnu")


class A1IpMobile(unittest.TestCase):
    def test_free_mobile(self):
        v = critere(passage(), "A1")
        self.assertEqual(v["statut"], regles.REUSSI)
        self.assertIn("IP mobile : Free Mobile SAS (AS51207)", v["detail"])

    def test_hebergeur(self):
        v = critere(passage(ip=IP_HUB, fiche=FICHE_OVH, avis_ip=avis("Hosting", "hebergeur")), "A1")
        self.assertEqual(v["statut"], regles.ECHEC)
        self.assertIn("hébergeur : OVH SAS (AS16276)", v["detail"])

    def test_box_orange(self):
        v = critere(passage(fiche=FICHE_ORANGE, avis_ip=avis("Residential", "fixe")), "A1")
        self.assertEqual(v["statut"], regles.ECHEC)
        self.assertIn("box fixe", v["detail"])

    def test_orange_mobile_selon_proxycheck(self):
        v = critere(passage(fiche=FICHE_ORANGE, avis_ip=avis("Wireless", "mobile")), "A1")
        self.assertEqual(v["statut"], regles.REUSSI)

    def test_hebergeur_selon_proxycheck_l_emporte(self):
        v = critere(passage(avis_ip=avis("Wireless", "mobile", hosting=True)), "A1")
        self.assertEqual(v["statut"], regles.ECHEC)

    def test_operateur_mixte_sans_avis(self):
        v = critere(passage(fiche=FICHE_ORANGE, avis_ip={"ok": False, "erreur": "quota"}), "A1")
        self.assertEqual(v["statut"], regles.NON_MESURE)
        self.assertIn("quota", v["detail"])

    def test_attente_de_l_avis(self):
        p = passage(fiche=FICHE_ORANGE, avis_ip=None, fin=False, signaux={})
        self.assertEqual(critere(p, "A1")["statut"], regles.EN_ATTENTE)

    def test_adresse_locale(self):
        v = critere(passage(ip="127.0.0.1", fiche={"ip": "127.0.0.1", "privee": True}), "A1")
        self.assertEqual(v["statut"], regles.NON_MESURE)


class A2Listes(unittest.TestCase):
    def test_propre(self):
        v = critere(passage(), "A2")
        self.assertEqual(v["statut"], regles.REUSSI)
        self.assertIn("absente de la liste Tor", v["detail"])

    def test_tor(self):
        v = critere(passage(fiche=dict(FICHE_FREE, tor=True)), "A2")
        self.assertEqual(v["statut"], regles.ECHEC)
        self.assertIn("sortie Tor", v["detail"])

    def test_vpn_et_risque(self):
        v = critere(passage(avis_ip=avis(vpn=True, risk=90)), "A2")
        self.assertEqual(v["statut"], regles.ECHEC)
        self.assertIn("VPN selon proxycheck.io", v["detail"])
        self.assertIn("risque 90/100", v["detail"])

    def test_proxycheck_indisponible(self):
        v = critere(passage(avis_ip={"ok": False, "erreur": "délai dépassé"}), "A2")
        self.assertEqual(v["statut"], regles.NON_MESURE)


class A3PaysFuseau(unittest.TestCase):
    def test_paris(self):
        v = critere(passage(), "A3")
        self.assertEqual(v["statut"], regles.REUSSI, v["detail"])
        self.assertIn("Saint-Raphaël, France", v["detail"])

    def test_fuseau_d_un_autre_pays(self):
        p = passage(signaux={"socle": SOCLE_OK, "geo": geo_paris(fuseau="Europe/Berlin")})
        v = critere(p, "A3")
        self.assertEqual(v["statut"], regles.ECHEC)
        self.assertIn("Europe/Berlin", v["detail"])

    def test_decalage_incoherent(self):
        p = passage(signaux={"socle": SOCLE_OK, "geo": geo_paris(decalage_min=300)})
        v = critere(p, "A3")
        self.assertEqual(v["statut"], regles.ECHEC)
        self.assertIn("UTC-5 incohérent avec Europe/Paris", v["detail"])

    def test_horloge_decalee(self):
        v = critere(passage(ecart_ms=-185_000), "A3")
        self.assertEqual(v["statut"], regles.ECHEC)
        self.assertIn("-185 s", v["detail"])

    def test_ip_a_l_etranger(self):
        fiche = dict(FICHE_FREE, pays_code="US", pays="États-Unis")
        v = critere(passage(fiche=fiche, signaux={"socle": SOCLE_OK, "geo": geo_paris(fuseau="America/New_York")}), "A3")
        self.assertEqual(v["statut"], regles.ECHEC)
        self.assertIn("attendu FR", v["detail"])

    def test_alias_de_fuseau(self):
        # Les navigateurs rendent parfois l'ancien nom d'un fuseau : il vaut le nom canonique.
        fiche = dict(FICHE_FREE, pays_code="IN", pays="Inde")
        p = passage(fiche=fiche, signaux={"socle": SOCLE_OK, "geo": geo_paris(fuseau="Asia/Calcutta", decalage_min=-330)})
        self.assertNotIn("fuseau du navigateur", critere(p, "A3")["detail"])

    def test_sans_javascript(self):
        p = passage(signaux={}, age_s=40, fin=False)
        self.assertEqual(critere(p, "A3")["statut"], regles.NON_MESURE)


class A4Langues(unittest.TestCase):
    def test_coherentes(self):
        v = critere(passage(), "A4")
        self.assertEqual(v["statut"], regles.REUSSI, v["detail"])

    def test_en_tete_different(self):
        p = passage(en_tetes=[["accept-language", "en-US,en;q=0.9"]])
        v = critere(p, "A4")
        self.assertEqual(v["statut"], regles.ECHEC)
        self.assertIn("Accept-Language", v["detail"])

    def test_langues_vides(self):
        p = passage(signaux={"socle": SOCLE_OK, "geo": geo_paris(langues=[], langue="")})
        self.assertIn("navigator.languages est vide", critere(p, "A4")["detail"])

    def test_langue_etrangere_pour_une_ip_francaise(self):
        p = passage(en_tetes=[["accept-language", "en-US,en;q=0.9"]],
                    signaux={"socle": SOCLE_OK, "geo": geo_paris(langues=["en-US", "en"], langue="en-US")})
        v = critere(p, "A4")
        self.assertEqual(v["statut"], regles.ECHEC)
        self.assertIn("« en » peu probable", v["detail"])

    def test_en_tete_reduit_a_la_premiere_langue(self):
        p = passage(en_tetes=[["accept-language", "fr-FR"]])
        self.assertEqual(critere(p, "A4")["statut"], regles.REUSSI)


class A5EnTetesProxy(unittest.TestCase):
    def test_requete_propre(self):
        self.assertEqual(critere(passage(), "A5")["statut"], regles.REUSSI)

    def test_x_forwarded_for_pose_par_cloudflare(self):
        p = passage(en_tetes=[["cf-connecting-ip", IP_FREE], ["x-forwarded-for", IP_FREE]])
        self.assertEqual(critere(p, "A5")["statut"], regles.REUSSI)

    def test_x_forwarded_for_envoye_par_le_client(self):
        p = passage(en_tetes=[["cf-connecting-ip", IP_FREE], ["x-forwarded-for", f"10.0.0.7, {IP_FREE}"]])
        verdict = critere(p, "A5")
        self.assertEqual(verdict["statut"], regles.ECHEC)
        self.assertIn("10.0.0.7", verdict["detail"])
        self.assertNotIn(IP_FREE, verdict["detail"])

    def test_via(self):
        verdict = critere(passage(en_tetes=[["Via", "1.1 squid"]]), "A5")
        self.assertEqual(verdict["statut"], regles.ECHEC)
        self.assertIn("Via: 1.1 squid", verdict["detail"])


class A6AdressesSurveillees(unittest.TestCase):
    def test_ip_mobile(self):
        self.assertEqual(critere(passage(), "A6")["statut"], regles.REUSSI)

    def test_connexion_depuis_le_hub(self):
        verdict = critere(passage(ip=IP_HUB), "A6")
        self.assertEqual(verdict["statut"], regles.ECHEC)
        self.assertIn("« hub »", verdict["detail"])

    def test_hub_dans_un_en_tete(self):
        p = passage(en_tetes=[["cf-connecting-ip", IP_FREE], ["x-forwarded-for", f"{IP_HUB}, {IP_FREE}"]])
        verdict = critere(p, "A6")
        self.assertEqual(verdict["statut"], regles.ECHEC)
        self.assertIn("x-forwarded-for", verdict["detail"])

    def test_reseau_wireguard(self):
        verdict = critere(passage(en_tetes=[["x-real-ip", "10.66.0.2"]]), "A6")
        self.assertEqual(verdict["statut"], regles.ECHEC)
        self.assertIn("wireguard", verdict["detail"])


class H1NavigateurActif(unittest.TestCase):
    def test_en_attente_au_debut(self):
        self.assertEqual(critere(passage(age_s=2, signaux={}), "H1")["statut"], regles.EN_ATTENTE)

    def test_sans_javascript_apres_le_delai(self):
        verdict = critere(passage(age_s=40, signaux={}), "H1")
        self.assertEqual(verdict["statut"], regles.ECHEC)
        self.assertIn("Aucun JavaScript", verdict["detail"])

    def test_navigateur_complet(self):
        self.assertEqual(critere(passage(), "H1")["statut"], regles.REUSSI)

    def test_cookie_non_revenu(self):
        verdict = critere(passage(cookie_retour=False), "H1")
        self.assertEqual(verdict["statut"], regles.ECHEC)
        self.assertIn("cookie posé par le serveur", verdict["detail"])

    def test_stockage_refuse(self):
        socle = dict(SOCLE_OK, local_storage="SecurityError")
        verdict = critere(passage(signaux={"socle": socle, "geo": geo_paris()}), "H1")
        self.assertEqual(verdict["statut"], regles.ECHEC)
        self.assertIn("localStorage inutilisable (SecurityError)", verdict["detail"])


class Synthese(unittest.TestCase):
    def test_humain(self):
        v = regles.evaluer(passage())
        self.assertEqual(v["statut"], "humain", v["echecs"])
        self.assertEqual(v["libelle"], "Passe pour un humain")
        self.assertEqual(v["resume_niveaux"], "Anonymat 6/6 · Humanisation 1/1")

    def test_en_cours(self):
        self.assertEqual(regles.evaluer(passage(age_s=1, signaux={}, fin=False))["statut"], "en_cours")

    def test_robot_sans_javascript_depuis_le_hub(self):
        v = regles.evaluer(passage(ip=IP_HUB, fiche=FICHE_OVH, avis_ip=avis("Hosting", "hebergeur"),
                                   age_s=40, signaux={}, fin=False))
        self.assertEqual(v["statut"], "robot")
        self.assertEqual(v["echecs"], ["A1", "A6", "H1"])
        self.assertIn("2 non mesurés", v["resume_niveaux"])      # A3 et A4 : pas de JavaScript

    def test_regle_en_erreur_ne_casse_pas_la_synthese(self):
        p = passage()
        p["en_tetes"] = None          # A4, A5 et A6 lèvent une exception
        v = regles.evaluer(p)
        self.assertEqual({c["code"]: c["statut"] for c in v["criteres"]}["A5"], regles.NON_MESURE)
        self.assertIn("non mesuré", v["resume_niveaux"])


if __name__ == "__main__":
    unittest.main()

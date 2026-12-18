"""Règles et synthèse, sur des passages fabriqués."""
from tests import outils  # noqa: F401 — réglages avant banc.*

import unittest
from datetime import timedelta

from banc import regles
from banc.base import maintenant
from banc.ip import classer_as
from tests.outils import (FICHE_FREE, FICHE_ORANGE, FICHE_OVH, IP_FREE, IP_HUB, IP_VPS, LEURRE, UA_CHROME, UA_FIREFOX, avis,
                          automatisation_ok, comportement_humain, empreinte_windows, FICHE_GOOGLE, SIGNAUX_DNS, candidat,
                          geo_paris, identite_chrome, identite_firefox, observations, reseau_ok, ressources_ok, signaux_webrtc,
                          trait, avis_client, verif_recaptcha, verif_turnstile)

SOCLE_OK = {"js": True, "cookie_actif": True, "cookie_js": True, "local_storage": True,
            "session_storage": True, "indexed_db": True}
EN_TETES_FR = [["host", "antibot.naturef.fr"], ["accept-language", "fr-FR,fr;q=0.9"]]


def passage(ip=IP_FREE, en_tetes=None, signaux=None, cookie_retour=True, age_s=1.0, fin=True,
            fiche=None, avis_ip="defaut", ecart_ms=150, ua=UA_FIREFOX, reseau=None, ressources="defaut"):
    """Par défaut : un abonné Free Mobile à Paris, Firefox honnête, mesures terminées."""
    cree = maintenant() - timedelta(seconds=age_s)
    if signaux is None:
        signaux = {"socle": SOCLE_OK, "identite": identite_firefox(), "empreinte": empreinte_windows(),
                   "automatisation": automatisation_ok(), "webrtc": signaux_webrtc(), "dns": SIGNAUX_DNS,
                   "comportement": comportement_humain(), "reseau": reseau_ok(ip), "avis": avis_client(),
                   "geo": geo_paris()}
    if ressources == "defaut":
        ressources = ressources_ok(ip) if signaux else {}
    serveur = {"cookie_retour": cookie_retour, "ip_info": fiche if fiche is not None else dict(FICHE_FREE, ip=ip),
               "proxycheck": avis() if avis_ip == "defaut" else avis_ip, "horloge_ecart_ms": ecart_ms,
               "temoins": True, "ressources": ressources, "avis_proposes": {"turnstile": True, "recaptcha": True}}
    if signaux:
        serveur.update({"turnstile": verif_turnstile(), "recaptcha": verif_recaptcha()})
    serveur.update(reseau or observations())
    if fin and signaux:
        serveur["fin_le"] = maintenant().isoformat()
    return {"id": "20261217-120000-abcdef", "cree_le": cree.isoformat(), "maj_le": cree.isoformat(),
            "ip": ip, "user_agent": ua, "en_tetes": en_tetes if en_tetes is not None else list(EN_TETES_FR),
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
        p = passage(signaux={"socle": SOCLE_OK, "identite": identite_firefox(), "geo": geo_paris(fuseau="Europe/Berlin")})
        v = critere(p, "A3")
        self.assertEqual(v["statut"], regles.ECHEC)
        self.assertIn("Europe/Berlin", v["detail"])

    def test_decalage_incoherent(self):
        p = passage(signaux={"socle": SOCLE_OK, "identite": identite_firefox(), "geo": geo_paris(decalage_min=300)})
        v = critere(p, "A3")
        self.assertEqual(v["statut"], regles.ECHEC)
        self.assertIn("UTC-5 incohérent avec Europe/Paris", v["detail"])

    def test_horloge_decalee(self):
        v = critere(passage(ecart_ms=-185_000), "A3")
        self.assertEqual(v["statut"], regles.ECHEC)
        self.assertIn("-185 s", v["detail"])

    def test_ip_a_l_etranger(self):
        fiche = dict(FICHE_FREE, pays_code="US", pays="États-Unis")
        v = critere(passage(fiche=fiche, signaux={"socle": SOCLE_OK, "identite": identite_firefox(), "geo": geo_paris(fuseau="America/New_York")}), "A3")
        self.assertEqual(v["statut"], regles.ECHEC)
        self.assertIn("attendu FR", v["detail"])

    def test_alias_de_fuseau(self):
        # Les navigateurs rendent parfois l'ancien nom d'un fuseau : il vaut le nom canonique.
        fiche = dict(FICHE_FREE, pays_code="IN", pays="Inde")
        p = passage(fiche=fiche, signaux={"socle": SOCLE_OK, "identite": identite_firefox(), "geo": geo_paris(fuseau="Asia/Calcutta", decalage_min=-330)})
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
        p = passage(signaux={"socle": SOCLE_OK, "identite": identite_firefox(), "geo": geo_paris(langues=[], langue="")})
        self.assertIn("navigator.languages est vide", critere(p, "A4")["detail"])

    def test_langue_etrangere_pour_une_ip_francaise(self):
        p = passage(en_tetes=[["accept-language", "en-US,en;q=0.9"]],
                    signaux={"socle": SOCLE_OK, "identite": identite_firefox(), "geo": geo_paris(langues=["en-US", "en"], langue="en-US")})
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
        verdict = critere(passage(signaux={"socle": socle, "identite": identite_firefox(), "geo": geo_paris()}), "H1")
        self.assertEqual(verdict["statut"], regles.ECHEC)
        self.assertIn("localStorage inutilisable (SecurityError)", verdict["detail"])


class Synthese(unittest.TestCase):
    def test_humain(self):
        v = regles.evaluer(passage())
        self.assertEqual(v["statut"], "humain", v["echecs"])
        self.assertEqual(v["libelle"], "Passe pour un humain")
        self.assertEqual(v["resume_niveaux"], "Anonymat 12/12 · Humanisation 18/18")

    def test_en_cours(self):
        self.assertEqual(regles.evaluer(passage(age_s=1, signaux={}, fin=False))["statut"], "en_cours")

    def test_robot_sans_javascript_depuis_le_hub(self):
        v = regles.evaluer(passage(ip=IP_HUB, fiche=FICHE_OVH, avis_ip=avis("Hosting", "hebergeur"),
                                   age_s=40, signaux={}, fin=False, ua="python-httpx/0.29.0"))
        self.assertEqual(v["statut"], "robot")
        self.assertEqual(v["echecs"], ["A1", "A6", "H1", "H2", "H10"])
        self.assertIn("23 non mesurés", v["resume_niveaux"])     # A3, A4, A7 à A12, H3 à H9, H11, C1 à C5, E1, E2

    def test_regle_en_erreur_ne_casse_pas_la_synthese(self):
        p = passage()
        p["en_tetes"] = None          # A4, A5 et A6 lèvent une exception
        v = regles.evaluer(p)
        self.assertEqual({c["code"]: c["statut"] for c in v["criteres"]}["A5"], regles.NON_MESURE)
        self.assertIn("non mesuré", v["resume_niveaux"])


def avec_identite(identite, **kw):
    return passage(signaux={"socle": SOCLE_OK, "identite": identite, "geo": geo_paris()}, **kw)


class H2UserAgent(unittest.TestCase):
    def test_firefox_honnete(self):
        v = critere(passage(), "H2")
        self.assertEqual(v["statut"], regles.REUSSI, v["detail"])
        self.assertIn("Firefox 159 sur Windows 10 ou 11", v["detail"])

    def test_en_tete_different_du_javascript(self):
        v = critere(passage(ua=UA_FIREFOX.replace("159", "158")), "H2")
        self.assertEqual(v["statut"], regles.ECHEC)
        self.assertIn("diffère de navigator.userAgent", v["detail"])

    def test_chrome_deguise_en_firefox(self):
        faux = identite_chrome()
        faux["navigateur"]["ua"] = UA_FIREFOX
        v = critere(avec_identite(faux), "H2")
        self.assertEqual(v["statut"], regles.ECHEC)
        for indice in ("moteur réel Blink", "eval.toString() fait 33", "oscpu absent", "Client Hints présents"):
            self.assertIn(indice.lower(), v["detail"].lower())

    def test_chrome_honnete(self):
        p = avec_identite(identite_chrome(), ua=UA_CHROME,
                          en_tetes=EN_TETES_FR + [["sec-ch-ua", '"Google Chrome";v="142"'], ["sec-ch-ua-platform", '"Windows"']])
        v = critere(p, "H2")
        self.assertEqual(v["statut"], regles.REUSSI, v["detail"])

    def test_chrome_sans_client_hints(self):
        p = avec_identite(identite_chrome(client_hints=None), ua=UA_CHROME)
        v = critere(p, "H2")
        self.assertEqual(v["statut"], regles.ECHEC)
        self.assertIn("pas de client hints", v["detail"].lower())
        self.assertIn("pas d'en-tête Sec-CH-UA", v["detail"])

    def test_plateforme_contraire(self):
        v = critere(avec_identite(identite_firefox(navigateur={"platform": "MacIntel"})), "H2")
        self.assertEqual(v["statut"], regles.ECHEC)
        self.assertIn("« MacIntel » incohérent avec Windows", v["detail"])

    def test_robot_sans_javascript(self):
        v = critere(passage(ua="curl/8.12.1", signaux={}, age_s=40, fin=False), "H2")
        self.assertEqual(v["statut"], regles.ECHEC)
        self.assertIn("robot", v["detail"])

    def test_chrome_sans_affichage(self):
        ua = UA_CHROME.replace("Chrome/", "HeadlessChrome/")
        v = critere(passage(ua=ua), "H2")
        self.assertEqual(v["statut"], regles.ECHEC)
        self.assertIn("Chrome headless", v["detail"])


class H3Mensonges(unittest.TestCase):
    def test_aucun(self):
        v = critere(passage(), "H3")
        self.assertEqual(v["statut"], regles.REUSSI, v["detail"])
        self.assertIn("30 propriétés", v["detail"])

    def test_getter_reecrit(self):
        i = identite_firefox(mensonges={"verifies": 30, "mensonges": ["Navigator.userAgent : code non natif"]})
        v = critere(avec_identite(i), "H3")
        self.assertEqual(v["statut"], regles.ECHEC)
        self.assertIn("Navigator.userAgent : code non natif", v["detail"])

    def test_worker_dit_autre_chose(self):
        i = identite_firefox(worker={"ua": UA_CHROME})
        v = critere(avec_identite(i), "H3")
        self.assertEqual(v["statut"], regles.ECHEC)
        self.assertIn("Worker : ua différent", v["detail"])

    def test_iframe_dit_autre_chose(self):
        i = identite_firefox(iframe={"langues": ["en-US"], "coeurs": 4})
        v = critere(avec_identite(i), "H3")
        self.assertEqual(v["statut"], regles.ECHEC)
        self.assertIn("langues différent", v["detail"])
        self.assertIn("coeurs différent", v["detail"])

    def test_worker_indisponible_ne_fait_pas_echouer(self):
        i = identite_firefox(worker={"erreur": "pas de réponse du Worker en 2 s"})
        v = critere(avec_identite(i), "H3")
        self.assertEqual(v["statut"], regles.REUSSI)
        self.assertIn("pas de réponse du Worker", v["detail"])


class H4EcranMateriel(unittest.TestCase):
    def test_pc_ordinaire(self):
        v = critere(passage(), "H4")
        self.assertEqual(v["statut"], regles.REUSSI, v["detail"])

    def test_indices_sans_affichage_comptes_dans_h8_seulement(self):
        i = identite_firefox(ecran={"largeur": 800, "hauteur": 600, "largeur_dispo": 800, "hauteur_dispo": 600,
                                    "interieur": [800, 600], "exterieur": [0, 0]},
                             permissions={"notification": "denied", "notifications": "prompt"})
        self.assertEqual(critere(avec_identite(i), "H4")["statut"], regles.REUSSI)

    def test_geolocalisation_deja_accordee(self):
        v = critere(avec_identite(identite_firefox(permissions={"geolocation": "granted"})), "H4")
        self.assertEqual(v["statut"], regles.ECHEC)
        self.assertIn("géolocalisation déjà autorisée", v["detail"].lower())

    def test_mobile_sans_tactile(self):
        ua = "Mozilla/5.0 (Android 14; Mobile; rv:159.0) Gecko/159.0 Firefox/159.0"
        v = critere(avec_identite(identite_firefox(), ua=ua), "H4")
        self.assertEqual(v["statut"], regles.ECHEC)
        self.assertIn("sans écran tactile", v["detail"])


def avec_empreinte(**changes):
    return passage(signaux={"socle": SOCLE_OK, "identite": identite_firefox(),
                            "empreinte": empreinte_windows(**changes), "geo": geo_paris()})


class H5EmpreinteLisible(unittest.TestCase):
    def test_lue_sans_bruit(self):
        v = critere(passage(), "H5")
        self.assertEqual(v["statut"], regles.REUSSI, v["detail"])

    def test_canvas_brouille(self):
        v = critere(avec_empreinte(canvas={"verdict": "brouille", "ecarts": 12}), "H5")
        self.assertEqual(v["statut"], regles.ECHEC)
        self.assertIn("Canvas brouillé", v["detail"])

    def test_audio_instable_et_webgl_absent(self):
        v = critere(avec_empreinte(audio={"verdict": "instable"}, webgl={"verdict": "absent"}), "H5")
        self.assertEqual(v["statut"], regles.ECHEC)
        self.assertIn("Audio instable", v["detail"])
        self.assertIn("WebGL absent", v["detail"])

    def test_webgl2_absent_ne_compte_pas_mais_brouille_oui(self):
        self.assertEqual(critere(avec_empreinte(webgl2={"verdict": "absent"}), "H5")["statut"], regles.REUSSI)
        v = critere(avec_empreinte(webgl2={"verdict": "brouille"}), "H5")
        self.assertIn("WebGL 2 brouillé", v["detail"])


class H6Systeme(unittest.TestCase):
    def test_windows_coherent(self):
        v = critere(passage(), "H6")
        self.assertEqual(v["statut"], regles.REUSSI, v["detail"])
        self.assertIn("25 polices Windows sur 25", v["detail"])
        self.assertIn("2 voix Microsoft", v["detail"])

    def test_carte_logicielle_comptee_dans_h8_seulement(self):
        carte = "ANGLE (Google, Vulkan 1.3.0 (SwiftShader Device (Subzero) (0x0000C0DE)), SwiftShader driver)"
        p = avec_empreinte(webgl={"carte": carte, "vendeur": "Google Inc. (Google)"},
                           carte_worker={"carte": carte, "vendeur": "Google Inc. (Google)"})
        self.assertEqual(critere(p, "H6")["statut"], regles.REUSSI)        # pas « sans Direct3D » en plus
        self.assertIn("SwiftShader", critere(p, "H8")["detail"])

    def test_mesa_sur_un_windows_annonce(self):
        carte = "ANGLE (Intel, Mesa Intel(R) UHD Graphics 620 (KBL GT2), OpenGL 4.6)"
        v = critere(avec_empreinte(webgl={"carte": carte, "vendeur": "Google Inc. (Intel)"},
                                   carte_worker={"carte": carte, "vendeur": "Google Inc. (Intel)"}), "H6")
        self.assertEqual(v["statut"], regles.ECHEC)
        self.assertIn("sans Direct3D", v["detail"])

    def test_polices_de_linux_sur_un_windows_annonce(self):
        v = critere(avec_empreinte(polices={"presentes": {"Windows": [], "Linux": ["Ubuntu", "Nimbus Sans"]}}), "H6")
        self.assertEqual(v["statut"], regles.ECHEC)
        self.assertIn("presque aucune police de windows", v["detail"].lower())

    def test_libreoffice_installe_des_polices_libres(self):
        polices = {"presentes": {"Windows": empreinte_windows()["polices"]["presentes"]["Windows"],
                                 "Linux": ["Liberation Sans", "DejaVu Sans", "DejaVu Serif"]}}
        self.assertEqual(critere(avec_empreinte(polices=polices), "H6")["statut"], regles.REUSSI)

    def test_voix_absentes_ou_etrangeres(self):
        v = critere(avec_empreinte(voix={"nombre": 0, "noms": []}), "H6")
        self.assertIn("aucune voix de synthèse", v["detail"].lower())
        v = critere(avec_empreinte(voix={"nombre": 1, "noms": ["eSpeak French (fr-FR)"]}), "H6")
        self.assertIn("aucune voix de microsoft", v["detail"].lower())

    def test_worker_voit_une_autre_carte(self):
        v = critere(avec_empreinte(carte_worker={"carte": "Mesa llvmpipe", "vendeur": "Mesa"}), "H6")
        self.assertEqual(v["statut"], regles.ECHEC)
        self.assertIn("différente dans un Worker", v["detail"])

    def test_vendeur_contredit(self):
        v = critere(avec_empreinte(webgl={"vendeur": "Google Inc. (AMD)"}, carte_worker={"vendeur": "Google Inc. (AMD)"}), "H6")
        self.assertIn("contredit", v["detail"])


def reseau(webrtc=None, dns=None, **obs):
    """Passage dont on change les mesures WebRTC ou DNS, et ce que le serveur a observé."""
    signaux = {"socle": SOCLE_OK, "identite": identite_firefox(), "empreinte": empreinte_windows(),
               "webrtc": webrtc or signaux_webrtc(), "dns": dns or SIGNAUX_DNS, "geo": geo_paris()}
    return passage(signaux=signaux, reseau=observations(**obs))


UDP_DU_VPS = ({"ip": IP_VPS, "port": 51999, "preuve": "identifiant du passage"},)


class A7WebRTCSansFuite(unittest.TestCase):
    def test_abonne(self):
        v = critere(passage(), "A7")
        self.assertEqual(v["statut"], regles.REUSSI, v["detail"])
        self.assertIn("1 adresse(s) locale(s) masquée(s)", v["detail"])

    def test_adresse_du_hub_annoncee(self):
        p = reseau(signaux_webrtc(candidat(adresse=IP_HUB)), fiches={IP_HUB: {"as": 16276, "operateur": "OVH SAS"}})
        for code in ("A6", "A7", "A8"):
            self.assertEqual(critere(p, code)["statut"], regles.ECHEC, code)
        self.assertIn("OVH SAS", critere(p, "A7")["detail"])

    def test_udp_d_une_autre_machine_malgre_une_bonne_annonce(self):
        p = reseau(sources=UDP_DU_VPS)
        for code in ("A6", "A7", "A8"):
            self.assertEqual(critere(p, code)["statut"], regles.ECHEC, code)
        self.assertIn("notre serveur stun voit l'udp partir", critere(p, "A7")["detail"].lower())

    def test_paquet_de_la_machine_du_banc_ne_prouve_rien(self):
        # Constaté avec Camoucat : lancé sur le hub, il joint notre STUN en direct, sans son proxy.
        p = reseau(sources=({"ip": IP_HUB, "port": 51999, "preuve": "identifiant du passage", "machine_du_banc": True},))
        for code in ("A6", "A7", "A8"):
            self.assertEqual(critere(p, code)["statut"], regles.REUSSI, critere(p, code)["detail"])
        self.assertIn("sans réécriture", critere(p, "A8")["detail"])

    def test_adresse_locale_exposee(self):
        v = critere(reseau(signaux_webrtc(candidat(), candidat("host", "192.168.122.1"))), "A7")
        self.assertEqual(v["statut"], regles.ECHEC)
        self.assertIn("192.168.122.1", v["detail"])

    def test_double_pile_du_meme_operateur(self):
        v6 = "2a0d:e487:18::1"
        p = reseau(signaux_webrtc(candidat(), candidat(adresse=v6)), fiches={v6: {"as": 51207, "operateur": "Free Mobile SAS"}})
        self.assertEqual(critere(p, "A7")["statut"], regles.REUSSI, critere(p, "A7")["detail"])


class A8CommeUnAbonne(unittest.TestCase):
    def test_confirme_par_notre_stun(self):
        v = critere(passage(), "A8")
        self.assertEqual(v["statut"], regles.REUSSI, v["detail"])
        self.assertIn("voit bien l'UDP partir", v["detail"])

    def test_adresse_reecrite_trahie_par_le_leurre(self):
        v = critere(reseau(annoncees=[IP_FREE]), "A8")
        self.assertEqual(v["statut"], regles.ECHEC)
        self.assertIn(f"lui a répondu {LEURRE}, il annonce {IP_FREE}", v["detail"])

    def test_muet(self):
        v = critere(reseau(signaux_webrtc(candidat("host", "x.local", "tcp", 9))), "A8")
        self.assertEqual(v["statut"], regles.ECHEC)
        self.assertIn("n'essaie même pas l'UDP", v["detail"])
        v = critere(reseau(signaux_webrtc(candidat("host", "x.local", "udp", 50000))), "A8")
        self.assertIn("aucun serveur STUN ne répond", v["detail"])

    def test_absent(self):
        p = reseau({"absent": True})
        self.assertEqual(critere(p, "A7")["statut"], regles.REUSSI)
        self.assertEqual(critere(p, "A8")["statut"], regles.ECHEC)

    def test_notre_stun_n_a_rien_recu(self):
        v = critere(reseau(sources=()), "A8")
        self.assertEqual(v["statut"], regles.REUSSI)
        self.assertIn("n'a rien reçu", v["detail"])


class A9A10DNS(unittest.TestCase):
    def test_resolveur_de_free(self):
        for code in ("A9", "A10"):
            v = critere(passage(), code)
            self.assertEqual(v["statut"], regles.REUSSI, v["detail"])

    def test_google(self):
        p = reseau(resolveurs=[{"ip": "172.253.1.1", "surveillee": None, "nombre": 2, **FICHE_GOOGLE}])
        self.assertEqual(critere(p, "A9")["statut"], regles.REUSSI)
        v = critere(p, "A10")
        self.assertEqual(v["statut"], regles.ECHEC)
        self.assertIn("Google LLC (1), pas chez Free Mobile SAS", v["detail"])

    def test_resolution_par_le_hub(self):
        ovh = [{"ip": "51.178.111.228", "as": 16276, "operateur": "OVH SAS", "surveillee": None, "nombre": 4}]
        v = critere(reseau(resolveurs=ovh), "A9")
        self.assertEqual(v["statut"], regles.ECHEC)
        self.assertIn("par le hub", v["detail"])

    def test_ipleak_muet(self):
        self.assertEqual(critere(reseau(resolveurs=[]), "A9")["statut"], regles.NON_MESURE)


if __name__ == "__main__":
    unittest.main()


# --------------------------------------------------------------------------------------------
# Lot 6 : automatisation, navigateur sans affichage, détecteurs libres, ressources
# --------------------------------------------------------------------------------------------
def avec_automatisation(identite=None, empreinte=None, pieges=None, ua=UA_FIREFOX, en_tetes=None, **changes):
    signaux = {"socle": SOCLE_OK, "identite": identite or identite_firefox(), "empreinte": empreinte or empreinte_windows(),
               "automatisation": automatisation_ok(**changes), "geo": geo_paris()}
    if pieges is not None:
        signaux["pieges"] = {"traces": pieges}
    return passage(signaux=signaux, ua=ua, en_tetes=en_tetes)


class H7Automatisation(unittest.TestCase):
    def test_navigateur_ordinaire(self):
        v = critere(passage(), "H7")
        self.assertEqual(v["statut"], regles.REUSSI, v["detail"])

    def test_webdriver(self):
        v = critere(avec_automatisation(webdriver={"page": True, "iframe": True, "worker": True}), "H7")
        self.assertEqual(v["statut"], regles.ECHEC)
        self.assertIn("navigator.webdriver vaut true", v["detail"])

    def test_webdriver_cache_dans_la_page_seulement(self):
        v = critere(avec_automatisation(webdriver={"worker": True}), "H7")
        self.assertEqual(v["statut"], regles.ECHEC)
        self.assertIn("dans un Worker, alors que la page le cache", v["detail"])

    def test_propriete_supprimee(self):
        v = critere(avec_automatisation(webdriver={"page": None, "dans_prototype": False, "getter": False}), "H7")
        self.assertIn("propriété navigator.webdriver supprimée".lower(), v["detail"].lower())

    def test_traces_de_selenium_et_playwright(self):
        traces = [{"outil": "ChromeDriver", "ou": "window", "nom": "cdc_adoQpoasnfa76pfcZLmcfl_Array"},
                  {"outil": "Playwright", "ou": "window", "nom": "__pwInitScripts"}]
        v = critere(avec_automatisation(traces=traces), "H7")
        self.assertEqual(v["statut"], regles.ECHEC)
        self.assertIn("traces de ChromeDriver".lower(), v["detail"].lower())
        self.assertIn("__pwInitScripts", v["detail"])

    def test_journal_de_la_console_lu(self):
        v = critere(avec_automatisation(cdp={"pile": True, "getter": False}), "H7")
        self.assertEqual(v["statut"], regles.ECHEC)
        self.assertIn("journal de la console est lu", v["detail"])

    def test_script_playwright_dans_la_page_apres_le_verdict(self):
        pieges = [{"outil": "Playwright", "appel": "body.innerText", "extrait": "at UtilityScript.evaluate (<anonymous>:2:3)"}]
        v = critere(avec_automatisation(pieges=pieges), "H7")
        self.assertEqual(v["statut"], regles.ECHEC)
        self.assertIn("script de Playwright exécuté dans la page (body.innerText)".lower(), v["detail"].lower())

    def test_appel_anonyme_pour_information_seulement(self):
        pieges = [{"outil": None, "anonyme": True, "appel": "document.querySelector", "extrait": "at <anonymous>:1:10"}]
        self.assertEqual(critere(avec_automatisation(pieges=pieges), "H7")["statut"], regles.REUSSI)


class H8SansAffichage(unittest.TestCase):
    def test_pc_ordinaire(self):
        v = critere(passage(), "H8")
        self.assertEqual(v["statut"], regles.REUSSI, v["detail"])
        self.assertIn("fenêtre 1536×816 pour une page de 1536×730", v["detail"])

    def test_fenetre_sans_barre_d_onglets(self):
        i = identite_firefox(ecran={"interieur": [1280, 720], "exterieur": [1280, 720]})
        v = critere(avec_automatisation(identite=i), "H8")
        self.assertEqual(v["statut"], regles.ECHEC)
        self.assertIn("sans barre d'onglets ni d'adresse", v["detail"])

    def test_mobile_sans_bordure_n_est_pas_un_indice(self):
        ua = "Mozilla/5.0 (Android 14; Mobile; rv:159.0) Gecko/159.0 Firefox/159.0"
        i = identite_firefox(ecran={"interieur": [412, 915], "exterieur": [412, 915]})
        self.assertEqual(critere(avec_automatisation(identite=i, ua=ua), "H8")["statut"], regles.REUSSI)

    def test_ecran_par_defaut_fenetre_nulle_et_notifications(self):
        i = identite_firefox(ecran={"largeur": 800, "hauteur": 600, "exterieur": [0, 0]},
                             permissions={"notification": "denied", "notifications": "prompt"})
        v = critere(avec_automatisation(identite=i), "H8")
        self.assertEqual(v["statut"], regles.ECHEC)
        for morceau in ("fenêtre de taille nulle", "800×600", "notifications incohérentes"):
            self.assertIn(morceau, v["detail"].lower() if morceau[0].islower() else v["detail"])

    def test_chrome_sans_affichage(self):
        carte = "ANGLE (Google, Vulkan 1.3.0 (SwiftShader Device (Subzero) (0x0000C0DE)), SwiftShader driver)"
        i = identite_chrome(client_hints={"marques": ["HeadlessChrome 142", "Chromium 142"], "mobile": False,
                                          "plateforme": "Windows"})
        i["navigateur"]["plugins"] = 0
        v = critere(avec_automatisation(identite=i, empreinte=empreinte_windows(webgl={"carte": carte}), ua=UA_CHROME,
                                        chrome_objet="undefined"), "H8")
        self.assertEqual(v["statut"], regles.ECHEC)
        for morceau in ("SwiftShader", "HeadlessChrome", "aucun plugin", "window.chrome absent"):
            self.assertIn(morceau, v["detail"])

    def test_chrome_ordinaire(self):
        v = critere(avec_automatisation(identite=identite_chrome(), ua=UA_CHROME, chrome_objet="object"), "H8")
        self.assertEqual(v["statut"], regles.REUSSI, v["detail"])


class H9DetecteursLibres(unittest.TestCase):
    def test_pas_un_robot(self):
        v = critere(passage(), "H9")
        self.assertEqual(v["statut"], regles.REUSSI, v["detail"])
        self.assertIn("BotD (18 détecteurs) et fpscanner (21 règles) : pas un robot", v["detail"])

    def test_botd_et_fpscanner_voient_un_robot(self):
        v = critere(avec_automatisation(
            botd={"robot": True, "type": "headless_chrome", "detections": ["detectWebDriver (headless_chrome)"]},
            fpscanner={"robot": True, "detections": [{"nom": "hasWebdriver", "gravite": "high"},
                                                     {"nom": "hasCDP", "gravite": "high"}]}), "H9")
        self.assertEqual(v["statut"], regles.ECHEC)
        self.assertIn("BotD : robot « headless_chrome »", v["detail"])
        self.assertIn("hasCDP (high)", v["detail"])

    def test_un_detecteur_en_erreur(self):
        v = critere(avec_automatisation(fpscanner={"erreur": "pas de réponse en 5 s", "robot": None}), "H9")
        self.assertEqual(v["statut"], regles.REUSSI)
        self.assertIn("fpscanner : pas de réponse en 5 s", v["detail"])

    def test_les_deux_en_erreur(self):
        a = avec_automatisation()
        a["signaux"]["automatisation"]["botd"] = {"erreur": "TypeError"}
        a["signaux"]["automatisation"]["fpscanner"] = {"erreur": "TypeError"}
        self.assertEqual(critere(a, "H9")["statut"], regles.NON_MESURE)


EN_TETES_NAVIGATEUR = EN_TETES_FR + [["sec-fetch-dest", "document"], ["sec-fetch-mode", "navigate"]]


class H10Ressources(unittest.TestCase):
    def test_toutes_chargees(self):
        v = critere(passage(en_tetes=EN_TETES_NAVIGATEUR), "H10")
        self.assertEqual(v["statut"], regles.REUSSI, v["detail"])
        self.assertIn("Feuille de style, image, police, favicon chargées", v["detail"])

    def test_favicon_tardive_n_est_pas_un_echec(self):
        v = critere(passage(ressources=ressources_ok(sauf=("favicon.svg",))), "H10")
        self.assertEqual(v["statut"], regles.REUSSI)
        self.assertIn("favicon pas (encore) demandée", v["detail"])

    def test_images_et_polices_bloquees(self):
        v = critere(passage(ressources=ressources_ok(sauf=("image.png", "police.woff"))), "H10")
        self.assertEqual(v["statut"], regles.ECHEC)
        self.assertIn("Image, police non chargées (chargement bloqué)", v["detail"])

    def test_rien_charge_mais_javascript_execute(self):
        v = critere(passage(ressources={}), "H10")
        self.assertEqual(v["statut"], regles.ECHEC)
        self.assertIn("chargements bloqués", v["detail"])

    def test_en_attente_puis_client_sans_rendu(self):
        self.assertEqual(critere(passage(signaux={}, fin=False, ressources={}), "H10")["statut"], regles.EN_ATTENTE)
        v = critere(passage(signaux={}, fin=False, age_s=40, ressources={}), "H10")
        self.assertEqual(v["statut"], regles.ECHEC)
        self.assertIn("client sans moteur de rendu", v["detail"])

    def test_ressource_demandee_par_un_script(self):
        r = ressources_ok(**{"image.png": {"dest": "empty", "mode": "cors"}})
        v = critere(passage(ressources=r, en_tetes=EN_TETES_NAVIGATEUR), "H10")
        self.assertEqual(v["statut"], regles.ECHEC)
        self.assertIn("image demandée comme « empty » au lieu de « image »".lower(), v["detail"].lower())

    def test_sans_en_tetes_sec_fetch_alors_que_la_page_en_avait(self):
        r = ressources_ok(**{"style.css": {"dest": None}})
        v = critere(passage(ressources=r, en_tetes=EN_TETES_NAVIGATEUR), "H10")
        self.assertIn("feuille de style demandée sans les en-têtes Sec-Fetch".lower(), v["detail"].lower())

    def test_autre_client_et_autre_adresse(self):
        r = ressources_ok(**{"police.woff": {"ua_identique": False, "ip": IP_HUB, "autre_ip": True}})
        p = passage(ressources=r)
        v = critere(p, "H10")
        self.assertIn("police demandée avec un autre User-Agent".lower(), v["detail"].lower())
        self.assertIn(f"police chargée depuis une autre adresse ({IP_HUB})", v["detail"])
        self.assertIn("police.woff est chargée depuis « hub »", critere(p, "A6")["detail"])

    def test_passage_d_avant_le_lot_6(self):
        p = passage()
        del p["serveur"]["temoins"]
        self.assertEqual(critere(p, "H10")["statut"], regles.NON_MESURE)


# --------------------------------------------------------------------------------------------
# Lot 7 : comportement
# --------------------------------------------------------------------------------------------
def avec_comportement(**changes):
    p = passage()
    p["signaux"]["comportement"] = comportement_humain(**changes)
    return p


def detail(p, code):
    return critere(p, code)["detail"].lower()


class C1PremierPlan(unittest.TestCase):
    def test_visible_et_au_premier_plan(self):
        self.assertEqual(critere(passage(), "C1")["statut"], regles.REUSSI)

    def test_page_cachee(self):
        p = avec_comportement(visibilite={"initiale": "hidden", "actuelle": "hidden", "a_ete_visible": False})
        self.assertEqual(critere(p, "C1")["statut"], regles.ECHEC)
        self.assertIn("page restée cachée", detail(p, "C1"))

    def test_jamais_de_focus_et_evenements_caches(self):
        p = avec_comportement(focus={"initial": False, "actuel": False, "a_eu_focus": False}, pendant_cachee=12,
                              touches_sans_focus=3)
        d = detail(p, "C1")
        for morceau in ("jamais au premier plan", "12 événements", "touches reçues alors que la fenêtre n'avait pas le focus"):
            self.assertIn(morceau, d)

    def test_passage_d_avant_le_lot_7(self):
        p = passage()
        del p["signaux"]["comportement"]
        self.assertEqual(critere(p, "C1")["statut"], regles.NON_MESURE)


class C2Souris(unittest.TestCase):
    def test_trajets_humains(self):
        v = critere(passage(), "C2")
        self.assertEqual(v["statut"], regles.REUSSI, v["detail"])
        self.assertIn("386 positions en 3 trajet(s)", v["detail"])

    def test_aucun_mouvement(self):
        p = avec_comportement(souris={"points": 0, "traits": [], "sauts": []})
        self.assertEqual(critere(p, "C2")["statut"], regles.NON_MESURE)

    def test_teleportation(self):
        p = avec_comportement(souris={"sauts": [{"de": [100, 100], "a": [900, 500], "distance": 894, "apres_ms": 410,
                                                 "ms": 6000, "genre": "après une pause"}]})
        self.assertEqual(critere(p, "C2")["statut"], regles.ECHEC)
        self.assertIn("téléporté 1 fois (jusqu'à 894 px", detail(p, "C2"))

    def test_ligne_droite_parfaite(self):
        p = avec_comportement(souris={"traits": [trait(n=25, corde=720, rectitude=1.0, ecart_max=0.3, cv_vitesse=0.9,
                                                       dt_median=0.6)]})
        d = detail(p, "C2")
        self.assertIn("ligne droite parfaite", d)
        self.assertNotIn("rafale", d)

    def test_positions_a_la_meme_heure_dans_firefox(self):
        # PC de Bastien, Firefox 162 (passage 20261218-102103-6e3f8b) : jusqu'à 10 positions par image,
        # toutes datées de la même heure, d'où 0 ms entre deux positions. Un humain, pas une rafale.
        p = avec_comportement(souris={"points": 154, "traits": [trait(n=154, corde=372, rectitude=0.893, ecart_max=44,
                                                                        cv_vitesse=1.44, dt_median=0)]})
        v = critere(p, "C2")
        self.assertEqual(v["statut"], regles.REUSSI, v["detail"])

    def test_souris_a_1000_hz_dans_chrome(self):
        p = avec_comportement(souris={"traits": [trait(n=300, dt_median=1.0)]})
        self.assertEqual(critere(p, "C2")["statut"], regles.REUSSI)

    def test_vitesse_constante(self):
        p = avec_comportement(souris={"traits": [trait(cv_vitesse=0.04)]})
        self.assertIn("vitesse constante", detail(p, "C2"))

    def test_quelques_positions_seulement(self):
        p = avec_comportement(souris={"points": 6, "traits": [trait(n=6, corde=40)]})
        self.assertEqual(critere(p, "C2")["statut"], regles.NON_MESURE)


class C3Defilement(unittest.TestCase):
    def test_a_la_molette(self):
        v = critere(passage(), "C3")
        self.assertEqual(v["statut"], regles.REUSSI, v["detail"])
        self.assertIn("la molette (14)", v["detail"])

    def test_par_script(self):
        p = avec_comportement(defilement={"evenements": 7, "script": 7, "causes": {},
                                          "gestes_script": [{"ms": 6100, "de": 0, "a": 584}, {"ms": 6500, "de": 584, "a": 1168}]})
        self.assertEqual(critere(p, "C3")["statut"], regles.ECHEC)
        self.assertIn("2 défilement(s) sans molette", detail(p, "C3"))
        self.assertIn("de 0 à 584 px", detail(p, "C3"))

    def test_aucun_defilement(self):
        p = avec_comportement(defilement={"evenements": 0, "script": 0, "causes": {}})
        self.assertEqual(critere(p, "C3")["statut"], regles.NON_MESURE)


class C4Evenements(unittest.TestCase):
    def test_authentiques(self):
        v = critere(passage(), "C4")
        self.assertEqual(v["statut"], regles.REUSSI, v["detail"])
        self.assertIn("1 clic(s) précédé(s) d'un mouvement", v["detail"])

    def test_evenements_fabriques(self):
        p = avec_comportement(non_fiables={"click": 1, "mousemove": 30})
        self.assertIn("31 événement(s) fabriqué(s) par un script (istrusted faux : click, mousemove)", detail(p, "C4"))

    def test_clic_de_page_click(self):
        clic = {"ms": 9000, "x": 472.0, "y": 229.0, "clavier": False, "cible": "button#essai-bouton", "taille": [120, 38],
                "centre_ecart": [0.0, 0.5], "duree_ms": 0.4, "mouvements_avant": 1, "ecart_curseur": 0.0}
        p = avec_comportement(clics=[clic])
        self.assertEqual(critere(p, "C4")["statut"], regles.ECHEC)
        self.assertIn("centre exact de l'élément", detail(p, "C4"))

    def test_clic_loin_du_curseur_et_clic_sans_souris(self):
        base = {"ms": 9000, "x": 300.0, "y": 200.0, "clavier": False, "cible": "button#essai-bouton", "taille": [120, 38],
                "centre_ecart": [-20.0, 3.0], "duree_ms": 80, "mouvements_avant": 0}
        d = detail(avec_comportement(clics=[dict(base, ecart_curseur=412.0), dict(base, ecart_curseur=None)]), "C4")
        self.assertIn("clic à 412 px de la dernière position du curseur", d)
        self.assertIn("1 clic(s) sans que la souris ait jamais bougé sur la page", d)

    def test_humain_qui_attend_avant_de_cliquer(self):
        clic = {"ms": 9000, "x": 300.0, "y": 200.0, "clavier": False, "cible": "button#essai-bouton", "taille": [120, 38],
                "centre_ecart": [-20.0, 3.0], "duree_ms": 110, "mouvements_avant": 0, "ecart_curseur": 0.0}
        self.assertEqual(critere(avec_comportement(clics=[clic]), "C4")["statut"], regles.REUSSI)

    def test_clic_au_centre_juste_apres_un_saut_meme_apres_un_trajet(self):
        clic = {"ms": 9000, "x": 183.0, "y": 359.0, "clavier": False, "cible": "button#essai-bouton", "taille": [108, 42],
                "centre_ecart": [-0.1, 0.3], "duree_ms": 1, "mouvements_avant": 26, "ecart_curseur": 0.0, "apres_saut": True}
        self.assertIn("juste après un saut du curseur", detail(avec_comportement(clics=[clic]), "C4"))

    def test_clic_firefox_au_centre_arrondi(self):
        clic = {"ms": 9000, "x": 183.0, "y": 359.0, "clavier": False, "cible": "button#essai-bouton", "taille": [108, 42],
                "centre_ecart": [-0.12, -0.8], "duree_ms": 25, "mouvements_avant": 1, "ecart_curseur": 0.0}
        self.assertIn("juste après un saut du curseur", detail(avec_comportement(clics=[clic]), "C4"))

    def test_clic_au_clavier_ne_compte_pas(self):
        clic = {"ms": 9000, "x": 0, "y": 0, "clavier": True, "cible": "button#essai-bouton", "taille": [120, 38],
                "centre_ecart": [0.0, 0.0]}
        self.assertEqual(critere(avec_comportement(clics=[clic]), "C4")["statut"], regles.REUSSI)

    def test_aucune_interaction(self):
        p = avec_comportement(souris={"points": 0, "traits": []}, clics=[], defilement={"molette": {"n": 0}},
                              frappe={"touches": 0})
        self.assertEqual(critere(p, "C4")["statut"], regles.NON_MESURE)


class C5Frappe(unittest.TestCase):
    def test_rythme_humain(self):
        v = critere(passage(), "C5")
        self.assertEqual(v["statut"], regles.REUSSI, v["detail"])

    def test_champ_inutilise(self):
        p = avec_comportement(frappe={"touches": 0, "appuis_ms": [], "intervalles_ms": [], "insertions_avec_touche": 0})
        self.assertEqual(critere(p, "C5")["statut"], regles.NON_MESURE)

    def test_page_fill_d_un_bloc(self):
        p = avec_comportement(frappe={"touches": 0, "appuis_ms": [], "intervalles_ms": [], "insertions_sans_touche": 1,
                                      "insertions_avec_touche": 0, "bloc_max_sans_touche": 15})
        self.assertEqual(critere(p, "C5")["statut"], regles.ECHEC)
        self.assertIn("15 caractères d'un bloc", detail(p, "C5"))

    def test_insert_text_lettre_a_lettre(self):
        p = avec_comportement(frappe={"touches": 0, "appuis_ms": [], "intervalles_ms": [], "insertions_sans_touche": 15,
                                      "insertions_avec_touche": 0, "bloc_max_sans_touche": 1})
        self.assertEqual(critere(p, "C5")["statut"], regles.ECHEC)
        self.assertIn("texte inséré sans frappe", detail(p, "C5"))

    def test_keyboard_type_sans_delai(self):
        p = avec_comportement(frappe={"touches": 10, "appuis_ms": [0.4, 0.3, 0.5, 0.2, 0.3, 0.4],
                                      "intervalles_ms": [1.2, 0.9, 1.4, 1.1, 1.0, 1.3, 0.8, 1.2, 1.1]})
        d = detail(p, "C5")
        self.assertIn("relâchées aussitôt enfoncées", d)
        self.assertIn("frappe trop rapide", d)

    def test_metronome(self):
        p = avec_comportement(frappe={"touches": 10, "appuis_ms": [60, 61, 60, 62, 60, 61],
                                      "intervalles_ms": [100, 101, 100, 102, 100, 101, 100, 100, 101]})
        self.assertIn("rythme de métronome", detail(p, "C5"))


# --------------------------------------------------------------------------------------------
# Lot 8 : réseau (trace de Cloudflare, proxydetect.live)
# --------------------------------------------------------------------------------------------
def avec_reseau(reseau, ua=UA_FIREFOX, ip=IP_FREE, **kw):
    p = passage(ua=ua, ip=ip, **kw)
    p["signaux"]["reseau"] = reseau
    return p


def syn(scores, relais=0.001, plus_haut=None):
    return {"is_proxy": False, "info": {"avg_score_os_class": scores, "tcpIpHighestOs": plus_haut,
                                        "userAgentOs": "Windows", "relayProbability": relais}}


class A11SynTcp(unittest.TestCase):
    def test_windows_comme_annonce(self):
        v = critere(passage(), "A11")
        self.assertEqual(v["statut"], regles.REUSSI, v["detail"])
        self.assertIn("SYN TCP de Windows", v["detail"])

    def test_syn_linux_sous_un_user_agent_windows(self):
        pd = reseau_ok()["proxydetect"]
        pd["tests"]["tcpip_fp"] = syn({"Linux": 13.56, "Windows": 6.8, "Mac OS": 5.76, "iOS": 4.8}, relais=0.9787)
        d = detail(avec_reseau(reseau_ok(proxydetect=pd)), "A11")
        self.assertIn("ressemble à linux ou android, pas à windows annoncé", d)
        self.assertIn("probabilité de relais 0,98", d)

    def test_relais_non_juge_pour_linux(self):
        ua_linux = "Mozilla/5.0 (X11; Linux x86_64; rv:153.0) Gecko/20100101 Firefox/153.0"
        pd = reseau_ok()["proxydetect"]
        pd["tests"]["tcpip_fp"] = syn({"Linux": 13.56, "Windows": 6.8, "Mac OS": 5.76, "iOS": 4.8}, relais=0.9858)
        v = critere(avec_reseau(reseau_ok(proxydetect=pd), ua=ua_linux), "A11")
        self.assertEqual(v["statut"], regles.REUSSI, v["detail"])
        self.assertIn("non jugée pour Linux et Android", v["detail"])

    def test_mac_et_ios_comptent_ensemble(self):
        ua_mac = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) "
                  "Version/26.1 Safari/605.1.15")
        pd = reseau_ok()["proxydetect"]
        pd["tests"]["tcpip_fp"] = syn({"iOS": 14.1, "Mac OS": 13.9, "Windows": 4.0, "Linux": 3.0})
        self.assertEqual(critere(avec_reseau(reseau_ok(proxydetect=pd), ua=ua_mac), "A11")["statut"], regles.REUSSI)

    def test_proxydetect_injoignable(self):
        v = critere(avec_reseau(reseau_ok(proxydetect={"erreur": "pas de réponse en 9 s"})), "A11")
        self.assertEqual(v["statut"], regles.NON_MESURE)
        self.assertIn("injoignable", v["detail"])


class A12Relais(unittest.TestCase):
    def test_direct(self):
        v = critere(passage(), "A12")
        self.assertEqual(v["statut"], regles.REUSSI, v["detail"])
        self.assertIn("PING HTTP/2 en 49 ms pour un aller-retour TCP de 48,2 ms", v["detail"])

    def test_relais_vu_aux_latences(self):
        pd = reseau_ok()["proxydetect"]
        pd["tests"]["h2_ping"] = {"is_proxy": True, "info": {"tcpRtt": 31.0, "h2Med": 96.0, "ratio": 3.1, "threshold": 1.8,
                                                              "verdict": "proxy"}}
        pd["tests"]["tls_rtt"] = {"is_proxy": True, "info": {"tcpRtt": 31.0, "tlsMs": 310.0, "ratio": 10.0, "verdict": "proxy"}}
        d = detail(avec_reseau(reseau_ok(proxydetect=pd)), "A12")
        self.assertIn("ping http/2 en 96 ms pour un aller-retour tcp de 31 ms (rapport 3,10, seuil 1,80)", d)
        self.assertIn("poignée de main tls en 310 ms", d)

    def test_autre_sortie_pour_un_site_tiers(self):
        p = avec_reseau(reseau_ok(proxydetect={"ip": IP_HUB}))
        p["serveur"]["reseau_ips"] = {IP_HUB: {"ip": IP_HUB, "as": 16276, "operateur": "OVH SAS", "pays_code": "FR"}}
        self.assertIn(f"proxydetect.live voit l'adresse {IP_HUB} (ovh sas)", detail(p, "A12"))
        self.assertIn("proxydetect.live voit la connexion venir de « hub »", detail(p, "A6"))

    def test_ipv6_du_meme_operateur(self):
        p = avec_reseau(reseau_ok(proxydetect={"ip": "2a0d:e487:1::1"}))
        p["serveur"]["reseau_ips"] = {"2a0d:e487:1::1": {"as": 12322, "operateur": "Free SAS"}}
        self.assertEqual(critere(p, "A12")["statut"], regles.REUSSI)


class H11Tls(unittest.TestCase):
    def test_firefox_recent(self):
        v = critere(passage(), "H11")
        self.assertEqual(v["statut"], regles.REUSSI, v["detail"])
        self.assertIn("X25519MLKEM768 (hybride post-quantique)", v["detail"])

    def test_bibliotheque_tls_d_un_robot(self):
        p = avec_reseau(reseau_ok(trace={"kex": "X25519", "http": "http/1.1"}), ua=UA_CHROME)
        d = detail(p, "H11")
        self.assertIn("http/1.1 au lieu de http/2 ou http/3", d)
        self.assertIn("échange de clés x25519, alors que chrome 142 négocie x25519mlkem768", d)

    def test_tls_1_2(self):
        self.assertIn("tlsv1.2 au lieu de tls 1.3", detail(avec_reseau(reseau_ok(trace={"tls": "TLSv1.2"})), "H11"))

    def test_safari_sans_hybride_n_est_pas_juge(self):
        ua = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) "
              "Version/18.6 Safari/605.1.15")
        p = avec_reseau(reseau_ok(trace={"kex": "X25519", "http": "http/3"}), ua=ua)
        self.assertEqual(critere(p, "H11")["statut"], regles.REUSSI)

    def test_trace_illisible(self):
        self.assertEqual(critere(avec_reseau(reseau_ok(trace={"erreur": "HTTP 403", "tls": None})), "H11")["statut"],
                         regles.NON_MESURE)


# --------------------------------------------------------------------------------------------
# Lot 9 : avis extérieurs
# --------------------------------------------------------------------------------------------
def avec_avis(client=None, turnstile=None, recaptcha=None, proposes=None):
    p = passage()
    if client is not None:
        p["signaux"]["avis"] = client
    if turnstile is not None:
        p["serveur"]["turnstile"] = turnstile
    if recaptcha is not None:
        p["serveur"]["recaptcha"] = recaptcha
    if proposes is not None:
        p["serveur"]["avis_proposes"] = proposes
    return p


class E1Turnstile(unittest.TestCase):
    def test_sans_defi(self):
        v = critere(passage(), "E1")
        self.assertEqual(v["statut"], regles.REUSSI, v["detail"])
        self.assertIn("sans défi interactif en 1,8 s", v["detail"])

    def test_defi_interactif(self):
        p = avec_avis(client=avis_client(turnstile={"interactif": True, "etat": "attend une interaction", "jeton": False}),
                      turnstile={})
        p["serveur"].pop("turnstile")
        v = critere(p, "E1")
        self.assertEqual(v["statut"], regles.ECHEC)
        self.assertIn("défi interactif", v["detail"])

    def test_refus(self):
        p = avec_avis(client=avis_client(turnstile={"code": "600010", "erreur": "refus ou erreur", "jeton": False}))
        p["serveur"].pop("turnstile")
        self.assertIn("code 600010", detail(p, "E1"))

    def test_erreur_de_configuration(self):
        p = avec_avis(client=avis_client(turnstile={"code": "110200", "jeton": False}))
        p["serveur"].pop("turnstile")
        self.assertEqual(critere(p, "E1")["statut"], regles.NON_MESURE)

    def test_jeton_refuse_ou_rejoue(self):
        d = detail(avec_avis(turnstile=verif_turnstile(succes=False, codes=["invalid-input-response"])), "E1")
        self.assertIn("jeton refusé par cloudflare (invalid-input-response)", d)
        self.assertIn("autre passage", detail(avec_avis(turnstile=verif_turnstile(cdata_ok=False)), "E1"))
        p = avec_avis(turnstile=verif_turnstile(succes=False, codes=["timeout-or-duplicate"]))
        self.assertEqual(critere(p, "E1")["statut"], regles.NON_MESURE)

    def test_non_configure_et_passage_ancien(self):
        p = avec_avis(proposes={"turnstile": False, "recaptcha": False})
        self.assertIn("clés absentes", critere(p, "E1")["detail"])
        p = passage()
        del p["serveur"]["avis_proposes"]
        self.assertIn("avant le lot 9", critere(p, "E1")["detail"])

    def test_cles_d_essai(self):
        self.assertIn("(clés d'essai)", critere(avec_avis(turnstile=verif_turnstile(essai=True)), "E1")["detail"])


class E2Recaptcha(unittest.TestCase):
    def test_score_humain(self):
        v = critere(passage(), "E2")
        self.assertEqual(v["statut"], regles.REUSSI, v["detail"])
        self.assertIn("Score reCAPTCHA 0,9 sur 1", v["detail"])

    def test_score_de_robot(self):
        v = critere(avec_avis(recaptcha=verif_recaptcha(score=0.3)), "E2")
        self.assertEqual(v["statut"], regles.ECHEC)
        self.assertIn("robot probable (seuil 0,7)", v["detail"])

    def test_quota_depasse(self):
        v = critere(avec_avis(recaptcha=verif_recaptcha(quota=True)), "E2")
        self.assertEqual(v["statut"], regles.NON_MESURE)
        self.assertIn("Quota gratuit", v["detail"])

    def test_pas_de_jeton(self):
        p = avec_avis(client=avis_client(recaptcha={"jeton": False, "erreur": "script bloqué ou injoignable"}))
        self.assertEqual(critere(p, "E2")["statut"], regles.NON_MESURE)

    def test_jeton_refuse_ou_autre_action(self):
        p = avec_avis(recaptcha=verif_recaptcha(succes=False, codes=["invalid-input-secret"]))
        self.assertIn("invalid-input-secret", critere(p, "E2")["detail"])
        self.assertEqual(critere(avec_avis(recaptcha=verif_recaptcha(action="login")), "E2")["statut"], regles.NON_MESURE)

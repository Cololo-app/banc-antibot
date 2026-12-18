"""L'appli de bout en bout, avec le client de test de Starlette (sans réseau)."""
from tests import outils  # noqa: F401 — réglages avant banc.*

import base64
import json
import unittest

from starlette.testclient import TestClient

from banc import app as module_app
from tests.outils import (EN_TETES_RESSOURCES, FICHE_FREE, FICHE_OVH, IP_FREE, IP_HUB, IP_VPS, UA_FIREFOX, avis, SIGNAUX_DNS,
                          automatisation_ok, candidat, comportement_humain, empreinte_windows, geo_paris, identite_firefox,
                          reseau_ok, signaux_webrtc, verif_recaptcha, verif_turnstile)

SOCLE_OK = {"js": True, "cookie_actif": True, "cookie_js": True, "local_storage": True,
            "session_storage": True, "indexed_db": True}
APPELS_PROXYCHECK: list[str] = []


def fausse_fiche_locale(ip):
    """DB-IP simulée : le hub chez OVH, tout le reste chez Free Mobile."""
    return dict(FICHE_OVH if ip == IP_HUB else FICHE_FREE, ip=ip)


async def faux_proxycheck(ip, client):
    APPELS_PROXYCHECK.append(ip)
    return avis("Hosting", "hebergeur") if ip == IP_HUB else avis()


module_app.bases_ip.fiche_locale = fausse_fiche_locale
module_app.fiches_ip.proxycheck = faux_proxycheck
JETONS_VERIFIES: list[str] = []


async def faux_turnstile(jeton, p):
    JETONS_VERIFIES.append(jeton)
    return verif_turnstile(cdata_ok=True)


async def faux_recaptcha(jeton, p):
    JETONS_VERIFIES.append(jeton)
    return verif_recaptcha(score=0.3 if jeton == "jeton-robot" else 0.9)


module_app.verifier_turnstile = faux_turnstile          # jamais d'appel à Cloudflare ni à Google en test
module_app.verifier_recaptcha = faux_recaptcha


def auth(mot="essai-secret", utilisateur="bastien"):
    return {"Authorization": "Basic " + base64.b64encode(f"{utilisateur}:{mot}".encode()).decode()}


def client_cloudflare(test):
    """Comme en production : cloudflared parle depuis 127.0.0.1, le navigateur voit du https.

    Ouvert comme gestionnaire de contexte : une seule boucle pour tout le test (les avis de
    proxycheck.io tournent en tâche de fond entre deux requêtes), et le cycle de vie de l'appli.
    """
    client = TestClient(module_app.app, base_url="https://antibot.naturef.fr", client=("127.0.0.1", 50000))
    client.__enter__()
    test.addCleanup(client.__exit__, None, None, None)
    return client


def charger_ressources(client, ident, ip=IP_FREE):
    """Le moteur du navigateur charge les quatre ressources témoins, avec ses en-têtes."""
    for nom, entetes in EN_TETES_RESSOURCES.items():
        r = client.get(f"/r/{ident}/{nom}", headers=par_cloudflare(ip, **entetes))
        assert r.status_code == 200, r.text


def mesures(client, ident, ip=IP_FREE, geo=None):
    """Comme banc.js : ressources chargées, groupes envoyés un par un, geo marqué « fin ». Rend les verdicts."""
    charger_ressources(client, ident, ip)
    for groupe, donnees in (("socle", SOCLE_OK), ("identite", identite_firefox()), ("empreinte", empreinte_windows()),
                            ("automatisation", automatisation_ok()), ("webrtc", signaux_webrtc(candidat(adresse=ip))),
                            ("dns", SIGNAUX_DNS), ("reseau", reseau_ok(ip)), ("comportement", comportement_humain()),
                            ("avis", {"turnstile": {"etat": "jeton", "interactif": False, "jeton": "jeton-t", "debut_ms": 300,
                                                    "fin_ms": 2000},
                                      "recaptcha": {"jeton": "jeton-r", "erreur": None, "debut_ms": 300, "fin_ms": 1400}})):
        r = client.post(f"/api/passages/{ident}/signaux", headers=par_cloudflare(ip),
                        json={"groupe": groupe, "donnees": donnees})
        assert r.status_code == 200, r.text
    r = client.post(f"/api/passages/{ident}/signaux", headers=par_cloudflare(ip),
                    json={"groupe": "geo", "donnees": geo or geo_paris(), "fin": True})
    assert r.status_code == 200, r.text
    return r.json()


def par_cloudflare(ip, **autres):
    """En-têtes tels que cloudflared les transmet, pour un Firefox 159 sous Windows."""
    return {"CF-Connecting-IP": ip, "X-Forwarded-For": ip, "X-Forwarded-Proto": "https", "User-Agent": UA_FIREFOX,
            **autres}


class PageEtMesures(unittest.TestCase):
    def setUp(self):
        module_app.limiteur._vus.clear()
        self.client = client_cloudflare(self)

    def ouvrir(self, ip=IP_FREE, etiquette="essai", **entetes):
        entetes.setdefault("Accept-Language", "fr-FR,fr;q=0.9")
        r = self.client.get(f"/?etiquette={etiquette}", headers=par_cloudflare(ip, **entetes))
        self.assertEqual(r.status_code, 200)
        ident = r.cookies.get("banc_id")
        self.assertRegex(ident, module_app.ID_PASSAGE)
        return r, ident

    def test_page_ouvre_un_passage(self):
        r, ident = self.ouvrir()
        self.assertIn('id="synthese"', r.text)
        self.assertIn(f'data-passage="{ident}"', r.text)
        self.assertIn("Mesures en cours", r.text)
        self.assertEqual(r.headers["cache-control"], "no-store")
        self.assertIn("default-src 'self'", r.headers["content-security-policy"])
        self.assertIn("https://engine.proxydetect.live", r.headers["content-security-policy"])
        self.assertIn('id="net-tls"', r.text)
        p = module_app.base.lire(ident)
        self.assertEqual(p["ip"], IP_FREE)
        self.assertEqual(p["etiquette"], "essai")
        self.assertIn("secure", r.headers["set-cookie"].lower())

    def test_head_n_ouvre_pas_de_passage(self):
        avant = module_app.base.compter()
        r = self.client.head("/", headers=par_cloudflare(IP_FREE))
        self.assertEqual(r.status_code, 200)
        self.assertNotIn("set-cookie", r.headers)
        self.assertEqual(module_app.base.compter(), avant)

    def test_mesures_du_navigateur_donnent_le_verdict(self):
        _, ident = self.ouvrir()
        v = mesures(self.client, ident)
        self.assertEqual(v["statut"], "humain", v)
        self.assertEqual(v["resume_niveaux"], "Anonymat 12/12 · Humanisation 18/18")
        self.assertEqual(v["fiche_ip"]["proxycheck"]["type"], "Wireless")
        self.assertEqual(v["fiche_ip"]["avis"]["recaptcha"]["score"], 0.9)
        self.assertEqual(set(v["fiche_ip"]["ressources"]), set(EN_TETES_RESSOURCES))
        self.assertLess(abs(v["fiche_ip"]["horloge_ecart_ms"]), 5000)
        p = module_app.base.lire(ident)
        self.assertTrue(p["serveur"]["cookie_retour"])
        self.assertEqual(p["serveur"]["ips_vues"], [IP_FREE])
        self.assertEqual(p["statut"], "humain")

    def test_avis_proxycheck_garde_24_h(self):
        APPELS_PROXYCHECK.clear()
        for _ in range(2):
            _, ident = self.ouvrir(ip="37.171.0.99")
            mesures(self.client, ident, ip="37.171.0.99")
        self.assertEqual(APPELS_PROXYCHECK, ["37.171.0.99"])
        self.assertTrue(module_app.base.lire(ident)["serveur"]["proxycheck"].get("cache"))

    def test_horloge_et_fuseau_incoherents(self):
        _, ident = self.ouvrir()
        geo = geo_paris(fuseau="America/New_York", horloge_ms=geo_paris()["horloge_ms"] - 600_000)
        v = mesures(self.client, ident, geo=geo)
        a3 = next(c for c in v["criteres"] if c["code"] == "A3")
        self.assertEqual(a3["statut"], "echec")
        self.assertIn("America/New_York", a3["detail"])
        self.assertIn("horloge du navigateur décalée", a3["detail"])

    def test_cookie_absent_au_retour(self):
        _, ident = self.ouvrir()
        self.client.cookies.clear()
        v = mesures(self.client, ident)
        self.assertEqual(v["statut"], "robot")
        self.assertEqual(v["echecs"], ["H1"])

    def test_ressources_temoins(self):
        r, ident = self.ouvrir()
        for nom in ("style.css", "image.png", "favicon.svg"):
            self.assertIn(f"/r/{ident}/{nom}", r.text)
        css = self.client.get(f"/r/{ident}/style.css", headers=par_cloudflare(IP_FREE, **EN_TETES_RESSOURCES["style.css"]))
        self.assertEqual(css.status_code, 200)
        self.assertTrue(css.headers["content-type"].startswith("text/css"))
        self.assertEqual(css.headers["cache-control"], "no-store")
        self.assertIn(f"/r/{ident}/police.woff", css.text)
        image = self.client.get(f"/r/{ident}/image.png", headers=par_cloudflare(IP_FREE, **EN_TETES_RESSOURCES["image.png"]))
        self.assertTrue(image.content.startswith(b"\x89PNG"))
        police = self.client.get(f"/r/{ident}/police.woff", headers=par_cloudflare(IP_FREE, **EN_TETES_RESSOURCES["police.woff"]))
        self.assertTrue(police.content.startswith(b"wOFF"))
        self.assertEqual(self.client.head(f"/r/{ident}/favicon.svg", headers=par_cloudflare(IP_FREE)).status_code, 200)
        vues = module_app.base.lire(ident)["serveur"]["ressources"]
        self.assertEqual(set(vues), {"style.css", "image.png", "police.woff"})     # HEAD : rien de noté
        self.assertEqual(vues["police.woff"]["dest"], "font")
        self.assertEqual((vues["style.css"]["ua_identique"], vues["style.css"]["autre_ip"], vues["style.css"]["cookie"]),
                         (True, False, True))
        self.assertEqual(self.client.get(f"/r/{ident}/banc.js").status_code, 404)
        self.assertEqual(self.client.get("/r/pas-un-passage/style.css").status_code, 404)

    def test_script_du_robot_apres_le_verdict(self):
        _, ident = self.ouvrir()
        self.assertEqual(mesures(self.client, ident)["statut"], "humain")
        trace = {"outil": "Playwright", "appel": "body.innerText", "extrait": "at UtilityScript.evaluate (<anonymous>:2:3)"}
        r = self.client.post(f"/api/passages/{ident}/signaux", headers=par_cloudflare(IP_FREE),
                             json={"groupe": "pieges", "donnees": {"traces": [trace]}})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["echecs"], ["H7"])

    def test_defilement_par_script_apres_le_verdict(self):
        _, ident = self.ouvrir()
        self.assertEqual(mesures(self.client, ident)["statut"], "humain")
        robot = comportement_humain(defilement={"evenements": 6, "script": 6, "causes": {},
                                                "gestes_script": [{"ms": 7000, "de": 0, "a": 584}]})
        r = self.client.post(f"/api/passages/{ident}/signaux", headers=par_cloudflare(IP_FREE),
                             json={"groupe": "comportement", "donnees": robot})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["echecs"], ["C3"])
        self.assertEqual(module_app.base.lire(ident)["statut"], "robot")

    def test_cadre_des_avis(self):
        r, ident = self.ouvrir()
        self.assertIn(f'src="/r/{ident}/avis"', r.text)
        for marque in ("g-recaptcha", "cf-chl-widget", "cf-turnstile", "data-turnstile"):
            self.assertNotIn(marque, r.text)                 # rien qui ressemble à un mur de captcha
        cadre = self.client.get(f"/r/{ident}/avis", headers=par_cloudflare(IP_FREE))
        self.assertEqual(cadre.status_code, 200)
        self.assertIn('data-turnstile="1x00000000000000000000AA"', cadre.text)
        self.assertIn("avis-cadre.js", cadre.text)
        self.assertIn("frame-ancestors 'self'", cadre.headers["content-security-policy"])
        self.assertIn("frame-src 'self'", r.headers["content-security-policy"])
        self.assertEqual(self.client.get("/r/pas-un-passage/avis").status_code, 404)

    def test_jetons_verifies_puis_oublies(self):
        r, ident = self.ouvrir()
        self.assertIn("https://challenges.cloudflare.com", r.headers["content-security-policy"])
        JETONS_VERIFIES.clear()
        donnees = {"turnstile": {"etat": "jeton", "interactif": False, "jeton": "jeton-t", "debut_ms": 1, "fin_ms": 900},
                   "recaptcha": {"jeton": "jeton-robot", "erreur": None, "debut_ms": 1, "fin_ms": 700}}
        v = self.client.post(f"/api/passages/{ident}/signaux", headers=par_cloudflare(IP_FREE),
                             json={"groupe": "avis", "donnees": donnees}).json()
        self.assertEqual(JETONS_VERIFIES, ["jeton-t", "jeton-robot"])
        p = module_app.base.lire(ident)
        self.assertIs(p["signaux"]["avis"]["turnstile"]["jeton"], True)        # le jeton n'est pas gardé
        self.assertNotIn("jeton-robot", json.dumps(p, ensure_ascii=False))
        e2 = next(c for c in v["criteres"] if c["code"] == "E2")
        self.assertEqual(e2["statut"], "echec")
        self.assertIn("Score reCAPTCHA 0,3", e2["detail"])

    def test_balise_texte_de_sendbeacon(self):
        _, ident = self.ouvrir()
        r = self.client.post(f"/api/passages/{ident}/signaux", headers={"Content-Type": "text/plain"},
                             content=json.dumps({"groupe": "fermeture", "donnees": {"duree_ms": 1234}}))
        self.assertEqual(r.status_code, 200)
        self.assertEqual(module_app.base.lire(ident)["signaux"]["fermeture"]["duree_ms"], 1234)

    def test_source_udp_vue_par_notre_stun(self):
        _, ident = self.ouvrir()
        module_app._noter_udp(ident, IP_VPS, 40000)          # ce que fait le serveur STUN
        module_app._noter_udp("20260101-000000-abcdef", IP_VPS, 40000)      # passage inconnu : sans effet
        v = mesures(self.client, ident)
        self.assertEqual(v["echecs"], ["A6", "A7", "A8"])
        source = v["fiche_ip"]["reseau_webrtc"]["sources"][0]
        self.assertEqual((source["ip"], source["machine_du_banc"]), (IP_VPS, False))
        self.assertEqual(v["fiche_ip"]["reseau_webrtc"]["annoncees_pour_le_leurre"], ["203.0.113.77"])
        self.assertEqual(v["fiche_ip"]["resolveurs"][0]["ip"], "212.27.40.240")

    def test_envois_refuses(self):
        _, ident = self.ouvrir()
        url = f"/api/passages/{ident}/signaux"
        self.assertEqual(self.client.post(url, content=b"pas du json").status_code, 400)
        self.assertEqual(self.client.post(url, json={"groupe": "Socle!", "donnees": {}}).status_code, 400)
        self.assertEqual(self.client.post(url, json={"groupe": "socle", "donnees": []}).status_code, 400)
        self.assertEqual(self.client.post("/api/passages/inconnu/signaux", json={}).status_code, 404)
        self.assertEqual(self.client.post("/api/passages/20260101-000000-abcdef/signaux",
                                          json={"groupe": "socle", "donnees": {}}).status_code, 404)
        gros = {"groupe": "socle", "donnees": {"x": "a" * 300_000}}
        self.assertEqual(self.client.post(url, json=gros).status_code, 413)

    def test_hub_et_en_tete_de_proxy(self):
        _, ident = self.ouvrir(ip=IP_HUB, Via="1.1 proxy")
        v = mesures(self.client, ident, ip=IP_HUB)
        self.assertEqual(v["echecs"], ["A1", "A5", "A6", "A10"])      # A10 : connexion OVH, résolveur Free

    def test_limite_de_passages(self):
        module_app.limiteur._vus.clear()
        codes = [self.client.get("/", headers=par_cloudflare("203.0.113.9")).status_code for _ in range(21)]
        self.assertEqual(codes[:20], [200] * 20)
        self.assertEqual(codes[20], 429)


class Historique(unittest.TestCase):
    def setUp(self):
        module_app.limiteur._vus.clear()
        self.client = client_cloudflare(self)

    def test_mot_de_passe_exige(self):
        self.assertEqual(self.client.get("/passages/").status_code, 401)
        self.assertEqual(self.client.get("/passages/", headers=auth("faux")).status_code, 401)
        r = self.client.get("/passages", headers=auth(), follow_redirects=False)
        self.assertEqual((r.status_code, r.headers["location"]), (308, "/passages/"))

    def test_liste_detail_et_json(self):
        r = self.client.get("/?etiquette=historique", headers=par_cloudflare(
            IP_FREE, Authorization="Basic c2VjcmV0", **{"Accept-Language": "fr-FR,fr;q=0.9"}))
        ident = r.cookies.get("banc_id")
        mesures(self.client, ident)
        liste = self.client.get("/passages/", headers=auth())
        self.assertEqual(liste.status_code, 200)
        self.assertIn(f"/passages/{ident}", liste.text)
        detail = self.client.get(f"/passages/{ident}", headers=auth())
        self.assertEqual(detail.status_code, 200)
        self.assertIn('id="verdict-final"', detail.text)
        self.assertIn('data-statut="humain"', detail.text)
        donnees = self.client.get(f"/passages/{ident}.json", headers=auth()).json()
        self.assertEqual(donnees["verdicts"]["statut"], "humain")
        # Le mot de passe envoyé par le navigateur n'est jamais gardé en clair.
        entetes = dict((n.lower(), v) for n, v in donnees["en_tetes"])
        self.assertEqual(entetes["authorization"], "Basic (masqué)")
        self.assertNotIn("c2VjcmV0", json.dumps(donnees))

    def test_liste_json_filtree(self):
        for etiquette in ("a-garder", "autre"):
            self.client.get(f"/?etiquette={etiquette}", headers=par_cloudflare(IP_HUB))
        self.assertEqual(self.client.get("/passages.json").status_code, 401)
        liste = self.client.get("/passages.json?etiquette=a-garder", headers=auth()).json()
        self.assertEqual([x["etiquette"] for x in liste], ["a-garder"])
        self.assertEqual(liste[0]["ip"], IP_HUB)
        self.assertIn(liste[0]["statut"], ("en_cours", "robot"))

    def test_cookies_masques(self):
        r = self.client.get("/", headers=par_cloudflare(IP_FREE, Cookie="session=abc123; autre=xyz"))
        ident = r.cookies.get("banc_id")
        entetes = dict((n.lower(), v) for n, v in module_app.base.lire(ident)["en_tetes"])
        self.assertEqual(entetes["cookie"], "session, autre (valeurs masquées)")

    def test_sante_et_robots(self):
        sante = self.client.get("/sante").json()
        self.assertTrue(sante["ok"])
        self.assertIn("bases", sante)
        self.assertIn("Disallow: /", self.client.get("/robots.txt").text)
        version = module_app.VERSION_STATIQUE
        for chemin in (f"/static/{version}/banc.js", f"/static/{version}/mesures/identite.js"):
            r = self.client.get(chemin)
            self.assertEqual(r.status_code, 200, chemin)
            self.assertIn("immutable", r.headers["cache-control"])
        self.assertEqual(self.client.get("/static/banc.js").headers["cache-control"], "no-cache")
        self.assertIn(f"/static/{version}/banc.js", self.client.get("/", headers=par_cloudflare(IP_FREE)).text)


if __name__ == "__main__":
    unittest.main()

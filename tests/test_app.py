"""L'appli de bout en bout, avec le client de test de Starlette (sans réseau)."""
from tests import outils  # noqa: F401 — réglages avant banc.*

import base64
import json
import unittest

from starlette.testclient import TestClient

from banc import app as module_app
from tests.outils import IP_FREE, IP_HUB

SOCLE_OK = {"js": True, "cookie_actif": True, "cookie_js": True, "local_storage": True,
            "session_storage": True, "indexed_db": True}


def auth(mot="essai-secret", utilisateur="bastien"):
    return {"Authorization": "Basic " + base64.b64encode(f"{utilisateur}:{mot}".encode()).decode()}


def client_cloudflare():
    """Comme en production : cloudflared parle depuis 127.0.0.1, le navigateur voit du https."""
    return TestClient(module_app.app, base_url="https://antibot.naturef.fr", client=("127.0.0.1", 50000))


def par_cloudflare(ip, **autres):
    """En-têtes tels que cloudflared les transmet."""
    return {"CF-Connecting-IP": ip, "X-Forwarded-For": ip, "X-Forwarded-Proto": "https", **autres}


class PageEtMesures(unittest.TestCase):
    def setUp(self):
        module_app.limiteur._vus.clear()
        self.client = client_cloudflare()

    def ouvrir(self, ip=IP_FREE, etiquette="essai", **entetes):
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
        r = self.client.post(f"/api/passages/{ident}/signaux", headers=par_cloudflare(IP_FREE),
                             json={"groupe": "socle", "donnees": SOCLE_OK, "fin": True})
        self.assertEqual(r.status_code, 200, r.text)
        v = r.json()
        self.assertEqual(v["statut"], "humain", v)
        p = module_app.base.lire(ident)
        self.assertTrue(p["serveur"]["cookie_retour"])
        self.assertEqual(p["serveur"]["ips_vues"], [IP_FREE])
        self.assertEqual(p["statut"], "humain")

    def test_cookie_absent_au_retour(self):
        _, ident = self.ouvrir()
        self.client.cookies.clear()
        v = self.client.post(f"/api/passages/{ident}/signaux", headers=par_cloudflare(IP_FREE),
                             json={"groupe": "socle", "donnees": SOCLE_OK, "fin": True}).json()
        self.assertEqual(v["statut"], "robot")
        self.assertEqual(v["echecs"], ["H1"])

    def test_balise_texte_de_sendbeacon(self):
        _, ident = self.ouvrir()
        r = self.client.post(f"/api/passages/{ident}/signaux", headers={"Content-Type": "text/plain"},
                             content=json.dumps({"groupe": "fermeture", "donnees": {"duree_ms": 1234}}))
        self.assertEqual(r.status_code, 200)
        self.assertEqual(module_app.base.lire(ident)["signaux"]["fermeture"]["duree_ms"], 1234)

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
        v = self.client.post(f"/api/passages/{ident}/signaux", headers=par_cloudflare(IP_HUB),
                             json={"groupe": "socle", "donnees": SOCLE_OK, "fin": True}).json()
        self.assertEqual(v["echecs"], ["A5", "A6"])

    def test_limite_de_passages(self):
        module_app.limiteur._vus.clear()
        codes = [self.client.get("/", headers=par_cloudflare("203.0.113.9")).status_code for _ in range(21)]
        self.assertEqual(codes[:20], [200] * 20)
        self.assertEqual(codes[20], 429)


class Historique(unittest.TestCase):
    def setUp(self):
        module_app.limiteur._vus.clear()
        self.client = client_cloudflare()

    def test_mot_de_passe_exige(self):
        self.assertEqual(self.client.get("/passages/").status_code, 401)
        self.assertEqual(self.client.get("/passages/", headers=auth("faux")).status_code, 401)
        r = self.client.get("/passages", headers=auth(), follow_redirects=False)
        self.assertEqual((r.status_code, r.headers["location"]), (308, "/passages/"))

    def test_liste_detail_et_json(self):
        r = self.client.get("/?etiquette=historique", headers=par_cloudflare(IP_FREE, Authorization="Basic c2VjcmV0"))
        ident = r.cookies.get("banc_id")
        self.client.post(f"/api/passages/{ident}/signaux", headers=par_cloudflare(IP_FREE),
                         json={"groupe": "socle", "donnees": SOCLE_OK, "fin": True})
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
        self.assertTrue(self.client.get("/sante").json()["ok"])
        self.assertIn("Disallow: /", self.client.get("/robots.txt").text)
        self.assertEqual(self.client.get("/static/banc.js").status_code, 200)


if __name__ == "__main__":
    unittest.main()

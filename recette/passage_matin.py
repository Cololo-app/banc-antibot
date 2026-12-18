"""Passage du matin du MCP Camoucat sur le banc (lot 10).

Lancé chaque jour à 6 h (heure de Paris) par le minuteur systemd banc-antibot-matin.timer :

    ./.venv/bin/python recette/passage_matin.py            # passage, comparaison, alerte Discord
    ./.venv/bin/python recette/passage_matin.py --essai    # message d'essai sur Discord, sans passage

Le MCP passe sur la page du banc (étiquette auto-AAAAMMJJ-HHMM), puis les critères du jour sont
comparés à ceux de la veille (var/matin/etat.json). Une alerte part sur Discord (webhook
BANC_DISCORD_WEBHOOK dans .env) seulement si un critère vert la veille est rouge aujourd'hui, ou si
le passage échoue ; le premier passage envoie aussi un message, pour confirmer que tout est branché.
Le MCP n'est envoyé que si son modem est libre (pas loué à un client) et utilisable (Free), d'après
la route d'état du Pi que son outil status relit ; sinon, pas de passage et une alerte.
Chaque matin laisse une ligne dans var/matin/journal.jsonl.
"""

from __future__ import annotations

import argparse
import fcntl
import json
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Optional
from zoneinfo import ZoneInfo

import httpx

RACINE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RACINE))
sys.path.insert(0, str(RACINE / "recette"))

import recette as r            # noqa: E402 — client MCP, historique, .env (le même que la recette)
from banc import matin         # noqa: E402

DOSSIER = RACINE / "var" / "matin"
PARIS = ZoneInfo("Europe/Paris")


def envoyer_discord(texte: str) -> str:
    adresse = r.ENV.get("BANC_DISCORD_WEBHOOK", "")
    if not adresse:
        return "pas de webhook Discord (BANC_DISCORD_WEBHOOK absent de .env) : rien envoyé"
    try:
        reponse = httpx.post(adresse, timeout=20, json={"content": texte, "username": "Banc anti-bot",
                                                        "allowed_mentions": {"parse": []}})
        return f"Discord : HTTP {reponse.status_code}"
    except httpx.HTTPError as e:
        return f"Discord injoignable : {type(e).__name__}"


class ModemInterdit(Exception):
    """Le MCP travaille sur un modem que le banc ne doit pas utiliser : pas de passage."""


def passer(etiquette: str) -> tuple[dict[str, Any], bool, Optional[int], Optional[str]]:
    """Un passage du MCP sur le banc ; rend le passage, si le bot a lu le verdict, le modem utilisé et,
    s'il a basculé pendant l'appel sur un modem loué ou inutilisable, pourquoi c'est un problème."""
    client = r.ClientMCP(r.MCP, timeout=150)
    raison = r.garde_modem(client)
    if raison:
        raise ModemInterdit(raison)
    reponse = client.appeler("scrape", {"urls": [f"{r.PUBLIC}/?etiquette={etiquette}"], "do_warmup": False,
                                        "extract": "text", "wait_selector": "#verdict-final"})
    lu = "Verdict final" in json.dumps(reponse, ensure_ascii=False)
    modem = r.modem_de_la_reponse(reponse)
    return r.attendre_passage(etiquette, delai=60), lu, modem, r.refus_apres_passage(client, modem)


def lire_etat() -> Optional[dict[str, Any]]:
    try:
        return json.loads((DOSSIER / "etat.json").read_text())
    except (OSError, ValueError):
        return None


def noter(ligne: dict[str, Any]) -> None:
    with (DOSSIER / "journal.jsonl").open("a") as f:
        f.write(json.dumps(ligne, ensure_ascii=False) + "\n")


def principal(essai: bool) -> int:
    DOSSIER.mkdir(parents=True, exist_ok=True)
    quand = datetime.now(PARIS)
    texte_quand = f"{quand:%d/%m à %H:%M}"
    if essai:
        print(envoyer_discord(f"Banc anti-bot : message d'essai du passage du matin ({texte_quand}). "
                              "Si tu le lis, l'alerte est bien branchée."))
        return 0
    verrou = (DOSSIER / "verrou").open("w")
    try:
        fcntl.flock(verrou, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        print("un passage du matin tourne déjà")
        return 1
    etiquette = f"auto-{quand:%Y%m%d-%H%M}"
    veille = lire_etat()
    passage, lu, modem, refus, erreur, non_lance = None, False, None, None, None, None
    for tentative in (1, 2):                    # le MCP peut être occupé : un second essai 2 min après
        try:
            passage, lu, modem, refus = passer(etiquette if tentative == 1 else f"{etiquette}-2")
            break
        except ModemInterdit as e:
            non_lance = f"Passage non lancé : {e}."
            break
        except Exception as e:  # noqa: BLE001
            erreur = f"{type(e).__name__}: {str(e)[:200]}"
            print(f"essai {tentative} : {erreur}", flush=True)
            if tentative == 1:
                time.sleep(120)
    if passage is None or passage["ip"].startswith("51.68.") or not lu or refus:
        raison = (non_lance if non_lance else
                  f"Le MCP n'a pas pu passer ({erreur})." if passage is None else
                  f"Pendant le passage, {refus}." if refus else
                  "Le MCP n'est pas passé par le modem." if passage["ip"].startswith("51.68.") else
                  "Le MCP n'a pas lu le verdict dans la page.")
        envoi = envoyer_discord(matin.message_echec(texte_quand, raison, passage and passage["id"]))
        noter({"quand": quand.isoformat(timespec="seconds"), "ok": False, "raison": raison, "alerte": envoi,
               "passage": passage and passage["id"], "modem": modem})
        print(f"échec : {raison} ; {envoi}")
        return 1
    criteres = r.detail(passage["id"])
    jour = matin.etat_du_jour(passage, criteres, texte_quand)
    ecarts = matin.comparer(veille, jour)
    envoi = "rien à signaler"
    if matin.faut_il_prevenir(veille, ecarts):
        envoi = envoyer_discord(matin.message(jour, ecarts, criteres, veille))
    (DOSSIER / "etat.json").write_text(json.dumps(jour, ensure_ascii=False, indent=1))
    noter({"quand": quand.isoformat(timespec="seconds"), "ok": True, "passage": passage["id"], "ip": passage["ip"],
           "modem": modem,
           "statut": passage["statut"], "echecs": passage["echecs"], "ecarts": ecarts, "alerte": envoi})
    print(f"{passage['id']} · {passage['ip']} · {passage['statut']} · échecs {passage['echecs'] or 'aucun'} · "
          f"au rouge : {ecarts['rouges'] + ecarts['nouveaux'] or 'aucun'} · {envoi}")
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--essai", action="store_true", help="message d'essai sur Discord, sans passage")
    sys.exit(principal(parser.parse_args().essai))

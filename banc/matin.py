"""Passage du matin (lot 10) : comparaison avec la veille et texte de l'alerte, sans réseau.

Chaque matin, recette/passage_matin.py envoie le MCP Camoucat sur le banc, puis appelle `comparer`
avec l'état de la veille (var/matin/etat.json) et les critères du jour. Une alerte part sur Discord
seulement si un critère qui était vert la veille est rouge aujourd'hui, ou si le passage a échoué.
Un critère déjà rouge la veille ne réveille personne ; celui qui revient au vert est cité en bonus.
"""

from __future__ import annotations

from typing import Any, Optional

ADRESSE = "https://antibot.naturef.fr"
LIMITE_DISCORD = 1900            # Discord refuse un message de plus de 2000 caractères


def etat_du_jour(passage: dict[str, Any], criteres: dict[str, dict[str, Any]], quand: str) -> dict[str, Any]:
    """Ce qu'on garde d'un passage pour le comparer le lendemain."""
    return {"quand": quand, "id": passage.get("id"), "ip": passage.get("ip"), "statut": passage.get("statut"),
            "statuts": {code: c.get("statut") for code, c in criteres.items()}}


def comparer(veille: Optional[dict[str, Any]], jour: dict[str, Any]) -> dict[str, list[str]]:
    """Critères passés au rouge, revenus au vert, et toujours rouges depuis la veille."""
    avant = (veille or {}).get("statuts") or {}
    apres = jour.get("statuts") or {}
    rouges = sorted((code for code, s in apres.items() if s == "echec" and avant.get(code) == "reussi"), key=_ordre)
    verts = sorted((code for code, s in apres.items() if s == "reussi" and avant.get(code) == "echec"), key=_ordre)
    toujours = sorted((code for code, s in apres.items() if s == "echec" and avant.get(code) == "echec"), key=_ordre)
    nouveaux = sorted((code for code, s in apres.items() if s == "echec" and code not in avant), key=_ordre)
    return {"rouges": rouges, "verts": verts, "toujours": toujours, "nouveaux": nouveaux}


def _ordre(code: str) -> tuple[int, int]:
    """A1… avant H1… avant C1… avant E1…, puis par numéro."""
    rang = {"A": 0, "H": 1, "C": 2, "E": 3}.get(code[:1], 9)
    try:
        return rang, int(code[1:])
    except ValueError:
        return rang, 99


def faut_il_prevenir(veille: Optional[dict[str, Any]], ecarts: dict[str, list[str]]) -> bool:
    if veille is None:
        return True                                  # premier passage : on confirme que tout marche
    return bool(ecarts["rouges"] or ecarts["nouveaux"])


def message(jour: dict[str, Any], ecarts: dict[str, list[str]], criteres: dict[str, dict[str, Any]],
            veille: Optional[dict[str, Any]]) -> str:
    """Texte de l'alerte Discord, en français, sous 2000 caractères."""
    echecs = [code for code, c in criteres.items() if c.get("statut") == "echec"]
    lignes = []
    if veille is None:
        lignes.append(f"Banc anti-bot : premier passage du matin du MCP ({jour['quand']}). "
                      f"{_verdict(jour, echecs)}")
    else:
        passes = ecarts["rouges"] + ecarts["nouveaux"]
        lignes.append(f"Banc anti-bot, passage du matin du MCP ({jour['quand']}) : "
                      f"{len(passes)} critère{'s' if len(passes) > 1 else ''} passé{'s' if len(passes) > 1 else ''} "
                      f"au rouge. {_verdict(jour, echecs)}")
    for code in (ecarts["rouges"] + ecarts["nouveaux"]) if veille is not None else echecs:
        c = criteres.get(code) or {}
        lignes.append(f"- {code} {c.get('titre', '')} : {str(c.get('detail', ''))[:260]}")
    if veille is not None and ecarts["verts"]:
        lignes.append(f"Revenus au vert : {', '.join(ecarts['verts'])}.")
    if veille is not None and ecarts["toujours"]:
        lignes.append(f"Toujours en échec depuis hier : {', '.join(ecarts['toujours'])}.")
    lignes.append(f"IP du modem : {jour.get('ip')} · détail : {ADRESSE}/passages/{jour.get('id')}")
    return _couper("\n".join(lignes))


def message_echec(quand: str, raison: str, passage_id: Optional[str] = None) -> str:
    texte = f"Banc anti-bot : le passage du matin du MCP a échoué ({quand}). {raison}"
    if passage_id:
        texte += f"\nDétail : {ADRESSE}/passages/{passage_id}"
    return _couper(texte)


def _verdict(jour: dict[str, Any], echecs: list[str]) -> str:
    if jour.get("statut") == "humain":
        return "Verdict : passe pour un humain."
    return f"Verdict : repérable comme robot ({', '.join(echecs) or '?'})."


def _couper(texte: str) -> str:
    return texte if len(texte) <= LIMITE_DISCORD else texte[:LIMITE_DISCORD - 1] + "…"

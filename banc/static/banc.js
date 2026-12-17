/* Banc anti-bot : mesures du navigateur, envoi au serveur, affichage des verdicts.
 *
 * Le serveur décide (banc/regles.py) : la page ne fait que mesurer (modules mesures/*.js),
 * envoyer les mesures brutes par groupe, et réafficher la boîte de synthèse avec les verdicts
 * reçus. Quand le verdict est définitif, elle ajoute #verdict-final (pour wait_selector).
 */
import {
  afficherEmpreinte, afficherFicheIP, afficherFinal, afficherIdentite, afficherMesuresSocle, afficherVerdicts,
} from "./affichage.js";
import { mesurerEmpreinte } from "./mesures/empreinte.js";
import { mesurerGeo } from "./mesures/geo.js";
import { mesurerIdentite } from "./mesures/identite.js";
import { mesurerSocle } from "./mesures/socle.js";
import { T0, nomErreur } from "./outils.js";

const ID = document.body.dataset.passage;

async function envoyer(groupe, donnees, fin = false) {
  const reponse = await fetch(`/api/passages/${ID}/signaux`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ groupe, donnees, fin }),
    credentials: "same-origin",
    cache: "no-store",
  });
  if (!reponse.ok) throw new Error(`le serveur a répondu ${reponse.status}`);
  return reponse.json();
}

// ---------------------------------------------------------------------------------------
// Déroulé : un envoi par groupe de mesures, le dernier marqué « fin »
// ---------------------------------------------------------------------------------------
async function principal() {
  try {
    const socle = await mesurerSocle();
    afficherMesuresSocle(socle);
    let v = await envoyer("socle", socle);
    afficherVerdicts(v);
    const identite = await mesurerIdentite();
    try { afficherIdentite(identite); } catch (e) { /* l'affichage ne doit pas bloquer l'envoi */ }
    v = await envoyer("identite", identite);
    afficherVerdicts(v);
    const empreinte = await mesurerEmpreinte();
    try { afficherEmpreinte(empreinte); } catch (e) { /* idem */ }
    v = await envoyer("empreinte", empreinte);
    afficherVerdicts(v);
    const geo = mesurerGeo();
    v = await envoyer("geo", geo, true);
    afficherVerdicts(v);
    afficherFicheIP(v.fiche_ip, geo);
    afficherFinal(v);
  } catch (e) {
    afficherFinal(null, nomErreur(e));
  }
}

// À la fermeture : durée de la visite (complète le passage, sans attendre de réponse).
window.addEventListener("pagehide", () => {
  const corps = JSON.stringify({
    groupe: "fermeture",
    donnees: { duree_ms: Math.round(performance.now() - T0), visibilite: document.visibilityState },
  });
  try {
    navigator.sendBeacon(`/api/passages/${ID}/signaux`, new Blob([corps], { type: "text/plain" }));
  } catch (e) { /* rien à faire */ }
});

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", principal);
} else {
  principal();
}

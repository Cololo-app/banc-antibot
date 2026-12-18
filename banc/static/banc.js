/* Banc anti-bot : mesures du navigateur, envoi au serveur, affichage des verdicts.
 *
 * Le serveur décide (banc/regles.py) : la page ne fait que mesurer (modules mesures/*.js),
 * envoyer les mesures brutes par groupe, et réafficher la boîte de synthèse avec les verdicts
 * reçus. Quand le verdict est définitif, elle ajoute #verdict-final (pour wait_selector).
 */
import {
  afficherAutomatisation, afficherDNS, afficherEmpreinte, afficherFicheIP, afficherFinal, afficherIdentite,
  afficherMesuresSocle, afficherPieges, afficherRessources, afficherVerdicts, afficherWebRTC,
} from "./affichage.js";
import { mesurerAutomatisation } from "./mesures/automatisation.js";
import { mesurerDNS } from "./mesures/dns.js";
import { mesurerEmpreinte } from "./mesures/empreinte.js";
import { mesurerGeo } from "./mesures/geo.js";
import { mesurerIdentite } from "./mesures/identite.js";
import { mesurerSocle } from "./mesures/socle.js";
import { mesurerWebRTC } from "./mesures/webrtc.js";
import { T0, nomErreur } from "./outils.js";
import { poserPieges } from "./pieges.js";

const ID = document.body.dataset.passage;
let finAffichee = false;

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

// Pièges pour les scripts d'un robot : posés tout de suite, actifs toute la visite. Une trace
// nouvelle part au serveur, même après le verdict final, qui est alors mis à jour.
let envoisPieges = Promise.resolve();
poserPieges((traces) => {
  envoisPieges = envoisPieges.then(async () => {
    try {
      const v = await envoyer("pieges", { traces });
      afficherPieges(traces);
      afficherVerdicts(v);
      if (finAffichee) afficherFinal(v);
    } catch (e) { /* le passage reste valable sans ce complément */ }
  });
});

// ---------------------------------------------------------------------------------------
// Déroulé : un envoi par groupe de mesures, le dernier marqué « fin »
// ---------------------------------------------------------------------------------------
async function principal() {
  try {
    // WebRTC et DNS attendent des serveurs : lancés tout de suite, relevés à la fin.
    const promesseWebRTC = mesurerWebRTC(ID, document.body.dataset.stun);
    const promesseDNS = mesurerDNS();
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
    const automatisation = await mesurerAutomatisation();
    try { afficherAutomatisation(automatisation); } catch (e) { /* idem */ }
    v = await envoyer("automatisation", automatisation);
    afficherVerdicts(v);
    const webrtc = await promesseWebRTC;
    v = await envoyer("webrtc", webrtc);
    try { afficherWebRTC(webrtc, (v.fiche_ip || {}).reseau_webrtc); } catch (e) { /* idem */ }
    afficherVerdicts(v);
    const dns = await promesseDNS;
    v = await envoyer("dns", dns);
    try { afficherDNS(dns, (v.fiche_ip || {}).resolveurs); } catch (e) { /* idem */ }
    afficherVerdicts(v);
    const geo = mesurerGeo();
    v = await envoyer("geo", geo, true);
    afficherVerdicts(v);
    afficherFicheIP(v.fiche_ip, geo);
    try { afficherRessources((v.fiche_ip || {}).ressources); } catch (e) { /* idem */ }
    finAffichee = true;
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

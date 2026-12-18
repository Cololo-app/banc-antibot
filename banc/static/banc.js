/* Banc anti-bot : mesures du navigateur, envoi au serveur, affichage des verdicts.
 *
 * Le serveur décide (banc/regles.py) : la page ne fait que mesurer (modules mesures/*.js),
 * envoyer les mesures brutes par groupe, et réafficher la boîte de synthèse avec les verdicts
 * reçus. Quand le verdict est définitif, elle ajoute #verdict-final (pour wait_selector).
 */
import {
  afficherAutomatisation, afficherAvis, afficherComportement, afficherDNS, afficherEmpreinte, afficherFicheIP, afficherFinal,
  afficherIdentite, afficherMesuresSocle, afficherPieges, afficherReseau, afficherRessources, afficherVerdicts,
  afficherWebRTC,
} from "./affichage.js";
import { mesurerAutomatisation } from "./mesures/automatisation.js";
import { lancerAvis } from "./mesures/avis.js";
import { demarrerComportement, resumeComportement, versionComportement } from "./mesures/comportement.js";
import { mesurerDNS } from "./mesures/dns.js";
import { mesurerEmpreinte } from "./mesures/empreinte.js";
import { mesurerGeo } from "./mesures/geo.js";
import { mesurerReseau } from "./mesures/reseau.js";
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

// Comportement (C1 à C5) : écouteurs posés tout de suite. Après le verdict final, le résumé
// repart à chaque nouveauté : 0,3 s après un défilement, un clic ou une touche, 1,5 s après un
// mouvement de souris ; un seul envoi à la fois, pendant 15 minutes au plus. Un robot qui agit
// après le verdict (le MCP fait défiler la page avant de la lire) lit ainsi un verdict à jour.
const SUIVI_MAX_MS = 15 * 60 * 1000;
const suivi = { minuterie: null, prevu: Infinity, enVol: false, important: false, versionEnvoyee: -1, affichage: null };

function afficherComportementBientot() {
  if (suivi.affichage) return;
  suivi.affichage = setTimeout(() => {
    suivi.affichage = null;
    try { afficherComportement(resumeComportement()); } catch (e) { /* l'affichage ne doit rien bloquer */ }
  }, 250);
}

function planifierComportement(important) {
  afficherComportementBientot();
  suivi.important = suivi.important || important;
  if (!finAffichee || suivi.enVol || performance.now() - T0 > SUIVI_MAX_MS) return;
  const delai = suivi.important ? 300 : 1500;
  const quand = performance.now() + delai;
  if (suivi.minuterie && suivi.prevu <= quand) return;
  clearTimeout(suivi.minuterie);
  suivi.prevu = quand;
  suivi.minuterie = setTimeout(envoyerComportement, delai);
}

async function envoyerComportement() {
  suivi.minuterie = null;
  suivi.prevu = Infinity;
  const resume = resumeComportement();
  if (resume.version === suivi.versionEnvoyee) return;
  suivi.enVol = true;
  suivi.important = false;
  try {
    const v = await envoyer("comportement", resume);
    suivi.versionEnvoyee = resume.version;
    afficherVerdicts(v);
    afficherFinal(v);
  } catch (e) { /* le passage reste valable sans ce complément */ }
  finally {
    suivi.enVol = false;
    if (versionComportement() !== suivi.versionEnvoyee) planifierComportement(suivi.important);
  }
}

demarrerComportement(planifierComportement);

// Avis extérieurs (E1, E2) : jetons de Turnstile et de reCAPTCHA, vérifiés par le serveur. Un
// jeton déjà envoyé n'est jamais renvoyé (il ne sert qu'une fois) ; un défi Turnstile résolu après
// le verdict envoie son jeton à part.
const CLES_AVIS = { turnstile: document.body.dataset.turnstile || "", recaptcha: document.body.dataset.recaptcha || "" };
let dernierAvis = null;

async function envoyerJetonTardif(turnstile) {
  try {
    dernierAvis = { turnstile, recaptcha: dernierAvis && dernierAvis.recaptcha ? { ...dernierAvis.recaptcha, jeton: null } : null };
    const v = await envoyer("avis", dernierAvis);
    afficherAvis(dernierAvis, (v.fiche_ip || {}).avis);
    afficherVerdicts(v);
    if (finAffichee) afficherFinal(v);
  } catch (e) { /* le passage reste valable sans ce complément */ }
}

// ---------------------------------------------------------------------------------------
// Déroulé : un envoi par groupe de mesures, le dernier marqué « fin »
// ---------------------------------------------------------------------------------------
async function principal() {
  try {
    // WebRTC et DNS attendent des serveurs : lancés tout de suite, relevés à la fin.
    const promesseWebRTC = mesurerWebRTC(ID, document.body.dataset.stun);
    const promesseDNS = mesurerDNS();
    const promesseReseau = mesurerReseau();
    const promesseAvis = lancerAvis(ID, CLES_AVIS, envoyerJetonTardif);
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
    const reseau = await promesseReseau;
    v = await envoyer("reseau", reseau);
    try { afficherReseau(reseau); } catch (e) { /* idem */ }
    afficherVerdicts(v);
    const avis = await promesseAvis;
    v = await envoyer("avis", avis);
    const sansJeton = (x) => (x ? { ...x, jeton: null } : null);       // un jeton ne sert qu'une fois
    dernierAvis = { turnstile: sansJeton(avis.turnstile), recaptcha: sansJeton(avis.recaptcha) };
    try { afficherAvis(avis, (v.fiche_ip || {}).avis); } catch (e) { /* idem */ }
    afficherVerdicts(v);
    const comportement = resumeComportement();
    v = await envoyer("comportement", comportement);
    suivi.versionEnvoyee = comportement.version;
    afficherVerdicts(v);
    const geo = mesurerGeo();
    v = await envoyer("geo", geo, true);
    afficherVerdicts(v);
    afficherFicheIP(v.fiche_ip, geo);
    try { afficherRessources((v.fiche_ip || {}).ressources); } catch (e) { /* idem */ }
    finAffichee = true;
    afficherFinal(v);
    if (versionComportement() !== suivi.versionEnvoyee) planifierComportement(true);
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
    if (finAffichee && versionComportement() !== suivi.versionEnvoyee) {
      const resume = JSON.stringify({ groupe: "comportement", donnees: resumeComportement() });
      navigator.sendBeacon(`/api/passages/${ID}/signaux`, new Blob([resume], { type: "text/plain" }));
    }
  } catch (e) { /* rien à faire */ }
});

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", principal);
} else {
  principal();
}

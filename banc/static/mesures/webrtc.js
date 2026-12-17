/* Groupe « webrtc » : adresses que WebRTC découvre (critères A7, A8 et A6), comme l'outil
 * WebRTC Leak Test de Proxidize, avec en plus notre propre serveur STUN.
 *
 * Deux connexions jetables, en parallèle :
 * - « publics » : STUN de Google et Cloudflare, qui donnent l'adresse publique réelle ;
 * - « notre » : notre serveur. Il note de quelle adresse part l'UDP de ce passage (demande
 *   « turn: » signée de l'identifiant, puis refusée) et répond une adresse leurre. Un navigateur
 *   honnête annonce le leurre ; un navigateur qui réécrit ses adresses se trahit.
 */
import { attendre, essayer, nomErreur } from "../outils.js";

const STUN_PUBLICS = ["stun:stun.l.google.com:19302", "stun:stun.cloudflare.com:3478"];
const DELAI_MAX = 8000;          // certains navigateurs attendent longtemps un serveur muet
const SILENCE = 2500;            // adresse publique trouvée, puis plus rien : on n'attend plus

function decrire(c, depuis) {
  const champs = String(c.candidate || "").replace(/^a=/, "").split(" ");
  const apres = (cle) => {
    const i = champs.indexOf(cle);
    return i > 0 ? champs[i + 1] : null;
  };
  return {
    type: c.type || apres("typ"), protocole: String(c.protocol || champs[2] || "").toLowerCase(),
    adresse: c.address || champs[4] || null, port: c.port ?? (Number(champs[5]) || null),
    adresse_liee: c.relatedAddress ?? apres("raddr"), tcp: c.tcpType || apres("tcptype"),
    serveur: c.url || null, delai_ms: Math.round(performance.now() - depuis),
  };
}

async function chercher(Connexion, iceServers) {
  const debut = performance.now();
  const candidats = [];
  const erreurs = [];
  let pc = null;
  try {
    pc = new Connexion({ iceServers });
    const etat = await Promise.race([new Promise((resolve) => {
      let silence = null;
      pc.onicecandidate = (ev) => {
        if (!ev.candidate || !ev.candidate.candidate) {
          resolve("complet");
          return;
        }
        const c = decrire(ev.candidate, debut);
        candidats.push(c);
        if (c.type === "srflx") {
          clearTimeout(silence);
          silence = setTimeout(() => resolve("adresse trouvée"), SILENCE);
        }
      };
      pc.onicecandidateerror = (ev) => {
        if (erreurs.length < 20) erreurs.push({ serveur: ev.url || null, code: ev.errorCode, texte: String(ev.errorText || "").slice(0, 80) });
      };
      pc.onicegatheringstatechange = () => {
        if (pc.iceGatheringState === "complete") resolve("complet");
      };
      pc.createDataChannel("banc");
      pc.createOffer().then((offre) => pc.setLocalDescription(offre)).catch((e) => resolve(`erreur : ${nomErreur(e)}`));
    }), attendre(DELAI_MAX)]);
    // Le SDP final peut lister des candidats sans événement : on les ajoute.
    const sdp = essayer(() => String((pc.localDescription || {}).sdp || ""), "");
    for (const ligne of sdp.split(/\r?\n/)) {
      if (!ligne.startsWith("a=candidate:")) continue;
      const c = decrire({ candidate: ligne }, debut);
      if (!candidats.some((x) => x.adresse === c.adresse && x.port === c.port && x.type === c.type)) candidats.push({ ...c, sdp: true });
    }
    return { etat: etat || "délai de 8 s dépassé", duree_ms: Math.round(performance.now() - debut), candidats: candidats.slice(0, 40), erreurs };
  } catch (e) {
    return { erreur: nomErreur(e), duree_ms: Math.round(performance.now() - debut), candidats, erreurs };
  } finally {
    if (pc) essayer(() => pc.close());
  }
}

export async function mesurerWebRTC(id, stun) {
  const Connexion = window.RTCPeerConnection || window.webkitRTCPeerConnection || window.mozRTCPeerConnection;
  if (!Connexion) return { absent: true };
  const [publics, notre] = await Promise.all([
    chercher(Connexion, [{ urls: STUN_PUBLICS }]),
    stun ? chercher(Connexion, [{ urls: `stun:${stun}` }, { urls: `turn:${stun}?transport=udp`, username: id, credential: "banc" }])
      : Promise.resolve(null),
  ]);
  return { publics, notre };
}

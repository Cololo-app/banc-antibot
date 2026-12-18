/* Cadre des avis extérieurs (critères E1, E2), servi sous /r/<passage>/avis.
 *
 * Turnstile et reCAPTCHA tournent dans ce cadre de notre domaine, et non dans la page du banc :
 * leurs éléments (« g-recaptcha-response », « cf-chl-widget ») feraient prendre la page pour un mur
 * de captcha par un robot qui les guette (le MCP Camoucat change alors d'IP). Le cadre envoie
 * lui-même les jetons au serveur, qui les fait vérifier, puis prévient la page (postMessage).
 */
import { lancerAvis } from "./mesures/avis.js";

const donnees = document.body.dataset;
const ID = donnees.passage;
const sansJeton = (x) => (x ? { ...x, jeton: null } : null);       // un jeton ne sert qu'une fois
let dernier = null;

function prevenir(message) {
  if (window.parent !== window) window.parent.postMessage({ type: "banc-avis", ...message }, location.origin);
}

async function transmettre(avis) {
  const etat = document.getElementById("avis-etat");
  try {
    const r = await fetch(`/api/passages/${ID}/signaux`, {
      method: "POST", headers: { "Content-Type": "application/json" }, credentials: "same-origin", cache: "no-store",
      body: JSON.stringify({ groupe: "avis", donnees: avis }),
    });
    if (!r.ok) throw new Error(`le serveur a répondu ${r.status}`);
    const verdicts = await r.json();
    dernier = { turnstile: sansJeton(avis.turnstile), recaptcha: sansJeton(avis.recaptcha) };
    prevenir({ client: dernier, verdicts });
    if (etat) etat.textContent = "Avis transmis au banc.";
  } catch (e) {
    prevenir({ client: { turnstile: sansJeton(avis.turnstile), recaptcha: sansJeton(avis.recaptcha) }, erreur: String(e.message || e) });
    if (etat) etat.textContent = `Avis non transmis : ${String(e.message || e)}`;
  }
}

lancerAvis(ID, { turnstile: donnees.turnstile || "", recaptcha: donnees.recaptcha || "" },
  (turnstile) => transmettre({ turnstile, recaptcha: dernier ? dernier.recaptcha : null })).then(transmettre);

/* Groupe « avis » : ce que deux anti-bots du commerce pensent de ce navigateur (critères E1, E2).
 *
 * - Cloudflare Turnstile, en mode « Managed » : en gratuit, pas de score, mais on sait s'il a
 *   exigé une interaction (rappel before-interactive-callback). Le widget n'apparaît que dans ce
 *   cas (appearance: interaction-only).
 * - Google reCAPTCHA v3 : un score (0,1 / 0,3 / 0,7 / 0,9 en gratuit), sans rien montrer.
 * La page ne fait qu'obtenir les jetons ; le serveur les fait vérifier par Cloudflare et Google
 * (siteverify) avec les clés secrètes, et ne garde que leur réponse, jamais le jeton.
 */
const DELAI_TURNSTILE_MS = 9500;
const DELAI_RECAPTCHA_MS = 12000;   // par un modem 4G, 3 à 5 s, et plus de 6 s un passage sur deux (18/12)
const T0 = performance.now();

function chargerScript(adresse, delai) {
  return new Promise((resolve, reject) => {
    const s = document.createElement("script");
    s.src = adresse;
    s.async = true;
    const minuterie = setTimeout(() => reject(new Error(`script non chargé en ${delai / 1000} s`)), delai);
    s.onload = () => { clearTimeout(minuterie); resolve(); };
    s.onerror = () => { clearTimeout(minuterie); reject(new Error("script bloqué ou injoignable")); };
    document.head.appendChild(s);
  });
}

const ms = () => Math.round(performance.now() - T0);

// `quandJetonTardif(etat)` : un jeton (ou un refus) arrivé après la réponse, quand un défi interactif
// est résolu ou échoue plus tard.
function lancerTurnstile(cle, passage, quandJetonTardif) {
  const etat = { etat: "en cours", interactif: false, apres_interactif: false, jeton: null, erreur: null, code: null,
    debut_ms: ms(), fin_ms: null, appels: [] };
  let repondu = false;
  return new Promise((resolve) => {
    const finir = (quoi) => {
      etat.etat = quoi;
      etat.fin_ms = ms();
      if (!repondu) {
        repondu = true;
        resolve({ ...etat });
      } else if (quandJetonTardif) {
        quandJetonTardif({ ...etat });          // jeton ou refus arrivés après la réponse (défi interactif)
      }
    };
    setTimeout(() => { if (!repondu) { repondu = true; resolve({ ...etat, etat: etat.interactif ? "attend une interaction" : "délai dépassé" }); } },
      DELAI_TURNSTILE_MS);
    chargerScript("https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit", 8000).then(() => {
      const appel = (nom) => etat.appels.push(`${nom}@${ms()}`);
      window.turnstile.render("#turnstile", {
        sitekey: cle, action: "banc", cData: passage, appearance: "interaction-only", language: "fr",
        "refresh-expired": "never", retry: "never",
        callback: (jeton) => { appel("jeton"); etat.jeton = jeton; finir("jeton"); },
        "error-callback": (code) => { appel(`erreur ${code}`); etat.erreur = "refus ou erreur"; etat.code = String(code); finir("erreur"); return true; },
        // Défi interactif : on répond tout de suite (le robot ne cliquera pas) ; si quelqu'un le
        // résout ensuite, le jeton part plus tard (quandJetonTardif).
        "before-interactive-callback": () => {
          appel("interactif");
          etat.interactif = true;
          etat.fin_ms = ms();
          if (!repondu) { repondu = true; resolve({ ...etat, etat: "attend une interaction" }); }
          else if (quandJetonTardif) quandJetonTardif({ ...etat, etat: "attend une interaction" });     // défi après le délai
        },
        "after-interactive-callback": () => { appel("après interactif"); etat.apres_interactif = true; },
        "timeout-callback": () => { appel("délai du défi"); etat.erreur = "défi interactif non résolu à temps"; finir("délai du défi"); },
        "unsupported-callback": () => { appel("non pris en charge"); etat.erreur = "navigateur non pris en charge"; finir("non pris en charge"); },
        "expired-callback": () => appel("expiré"),
      });
    }).catch((e) => { etat.erreur = String(e.message || e).slice(0, 80); finir("script"); });
  });
}

function lancerRecaptcha(cle) {
  const debut = ms();
  const minuterie = new Promise((_, refuser) => setTimeout(() => refuser(new Error(`pas de jeton en ${DELAI_RECAPTCHA_MS / 1000} s`)),
    DELAI_RECAPTCHA_MS));
  const obtenir = chargerScript(`https://www.google.com/recaptcha/api.js?render=${encodeURIComponent(cle)}&hl=fr`, DELAI_RECAPTCHA_MS)
    .then(() => new Promise((resolve, reject) => {
      window.grecaptcha.ready(() => {
        window.grecaptcha.execute(cle, { action: "banc" }).then(resolve, reject);
      });
    }));
  return Promise.race([obtenir, minuterie])
    .then((jeton) => ({ jeton, erreur: null, debut_ms: debut, fin_ms: ms() }))
    .catch((e) => ({ jeton: null, erreur: String((e && (e.message || e)) || "erreur").slice(0, 80), debut_ms: debut, fin_ms: ms() }));
}

export function lancerAvis(passage, cles, quandJetonTardif) {
  const turnstile = cles.turnstile ? lancerTurnstile(cles.turnstile, passage, quandJetonTardif) : Promise.resolve(null);
  const recaptcha = cles.recaptcha ? lancerRecaptcha(cles.recaptcha) : Promise.resolve(null);
  return Promise.all([turnstile, recaptcha]).then(([t, r]) => ({ turnstile: t, recaptcha: r }));
}

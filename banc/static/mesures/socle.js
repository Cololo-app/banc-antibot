/* Groupe « socle » : JavaScript, cookies, stockage (critère H1). */
import { nomErreur } from "../outils.js";

function testerStockage(nom) {
  try {
    const s = window[nom];
    s.setItem("banc_essai", "1");
    const ok = s.getItem("banc_essai") === "1";
    s.removeItem("banc_essai");
    return ok || "relu différent";
  } catch (e) {
    return nomErreur(e);
  }
}

function testerCookieJS() {
  const securise = location.protocol === "https:" ? "; Secure" : "";
  try {
    document.cookie = `banc_js=1; path=/; SameSite=Lax${securise}`;
    const ok = document.cookie.split(";").some((c) => c.trim() === "banc_js=1");
    document.cookie = `banc_js=; path=/; max-age=0; SameSite=Lax${securise}`;
    return ok;
  } catch (e) {
    return false;
  }
}

function testerIndexedDB() {
  return new Promise((resolve) => {
    let fini = false;
    const finir = (valeur) => {
      if (!fini) {
        fini = true;
        resolve(valeur);
      }
    };
    setTimeout(() => finir("délai dépassé (3 s)"), 3000);
    try {
      const requete = indexedDB.open("banc_essai", 1);
      requete.onupgradeneeded = () => {
        try { requete.result.createObjectStore("essai"); } catch (e) { /* déjà là */ }
      };
      requete.onsuccess = () => {
        try {
          requete.result.close();
          indexedDB.deleteDatabase("banc_essai");
        } catch (e) { /* sans effet sur le verdict */ }
        finir(true);
      };
      requete.onerror = () => finir(nomErreur(requete.error) || "erreur");
      requete.onblocked = () => finir("bloqué");
    } catch (e) {
      finir(nomErreur(e));
    }
  });
}

export async function mesurerSocle() {
  return {
    js: true,
    cookie_actif: navigator.cookieEnabled === true,
    cookie_js: testerCookieJS(),
    local_storage: testerStockage("localStorage"),
    session_storage: testerStockage("sessionStorage"),
    indexed_db: await testerIndexedDB(),
    adresse: location.href.slice(0, 300),
    referent: document.referrer.slice(0, 300),
    chargement_ms: Math.round(performance.now()),
  };
}

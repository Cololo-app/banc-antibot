/* Outils partagés par les modules du banc : lectures protégées, délais, Workers éphémères. */

// Début de la mesure (au chargement du module) : sert aux durées affichées.
export const T0 = performance.now();

export function nomErreur(e) {
  return String((e && (e.name || e.message)) || e).slice(0, 60);
}

// Lecture protégée : une erreur devient la valeur « erreur : … » que le serveur voit.
export function essayer(f, defaut = null) {
  try {
    const v = f();
    return v === undefined ? defaut : v;
  } catch (e) {
    return `erreur : ${nomErreur(e)}`;
  }
}

export const attendre = (ms) => new Promise((resolve) => setTimeout(() => resolve(null), ms));

// SHA-256 en hexadécimal (page en HTTPS) ; sans crypto.subtle, une empreinte courte de secours.
export async function empreinteTexte(texte) {
  const contenu = String(texte);
  try {
    const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(contenu));
    return Array.from(new Uint8Array(d)).map((o) => o.toString(16).padStart(2, "0")).join("");
  } catch (e) {
    let h = 0x811c9dc5;
    for (let i = 0; i < contenu.length; i += 1) h = Math.imul(h ^ contenu.charCodeAt(i), 0x01000193) >>> 0;
    return `fnv-${h.toString(16)}`;
  }
}

// Exécute `code` dans un Worker jetable, lui envoie un message et rend sa première réponse.
export function lancerWorker(code, delai = 2000) {
  return new Promise((resolve) => {
    let url = null;
    let worker = null;
    const finir = (valeur) => {
      try { if (worker) worker.terminate(); if (url) URL.revokeObjectURL(url); } catch (e) { /* rien */ }
      resolve(valeur);
    };
    try {
      url = URL.createObjectURL(new Blob([code], { type: "text/javascript" }));
      worker = new Worker(url);
      worker.onmessage = (m) => finir(m.data);
      worker.onerror = (e) => finir({ erreur: `Worker en erreur (${(e && e.message) || "?"})` });
      worker.postMessage(0);
      setTimeout(() => finir({ erreur: `pas de réponse du Worker en ${delai / 1000} s` }), delai);
    } catch (e) {
      finir({ erreur: `Worker impossible (${nomErreur(e)})` });
    }
  });
}

/* Banc anti-bot : mesures du navigateur, envoi au serveur, affichage des verdicts.
 *
 * Le serveur décide (banc/regles.py) : ce script ne fait que mesurer, envoyer les mesures
 * brutes par groupe, et réafficher la boîte de synthèse avec les verdicts reçus. Quand le
 * verdict est définitif, il ajoute #verdict-final (à attendre avec wait_selector).
 */
"use strict";

(() => {
  const ID = document.body.dataset.passage;
  const T0 = performance.now();
  const ETATS = { reussi: "RÉUSSI", echec: "ÉCHEC", non_mesure: "NON MESURÉ", en_attente: "EN COURS" };

  // ---------------------------------------------------------------------------------------
  // Envoi
  // ---------------------------------------------------------------------------------------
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
  // Groupe « socle » : JavaScript, cookies, stockage (critère H1)
  // ---------------------------------------------------------------------------------------
  function nomErreur(e) {
    return String((e && (e.name || e.message)) || e).slice(0, 60);
  }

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

  async function mesurerSocle() {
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

  // ---------------------------------------------------------------------------------------
  // Affichage
  // ---------------------------------------------------------------------------------------
  function element(balise, classe, texte) {
    const e = document.createElement(balise);
    if (classe) e.className = classe;
    if (texte !== undefined) e.textContent = texte;
    return e;
  }

  function afficherVerdicts(v) {
    const boite = document.getElementById("synthese");
    boite.className = `synthese ${v.statut}`;
    document.getElementById("resultat-libelle").textContent = v.libelle;
    document.getElementById("resultat-niveaux").textContent = v.resume_niveaux;
    for (const axe of ["anonymat", "humanisation"]) {
      const liste = document.getElementById(`axe-${axe}`);
      liste.replaceChildren();
      for (const c of v.criteres.filter((x) => x.axe === axe)) {
        const li = element("li", `critere ${c.statut}`);
        li.dataset.code = c.code;
        li.append(element("span", "icone"));
        const corps = element("span", "corps");
        const titre = element("span", "titre");
        titre.append(element("span", "code", c.code), document.createTextNode(` ${c.titre}`));
        corps.append(titre, element("span", "detail", c.detail));
        li.append(corps, element("span", "etat", ETATS[c.statut] || c.statut));
        liste.append(li);
      }
    }
  }

  function afficherFinal(v, erreur) {
    let ligne = document.getElementById("verdict-final");
    if (!ligne) {
      ligne = element("p", "final");
      ligne.id = "verdict-final";
      document.getElementById("synthese").append(ligne);
    }
    const ms = performance.now() - T0;
    const duree = ms < 1000 ? `${Math.round(ms)} ms` : `${(ms / 1000).toFixed(1).replace(".", ",")} s`;
    if (erreur) {
      ligne.dataset.statut = "erreur";
      ligne.textContent = `Mesures interrompues : ${erreur}.`;
      return;
    }
    ligne.dataset.statut = v.statut;
    ligne.dataset.echecs = String(v.echecs.length);
    const echecs = v.echecs.length ? ` (${v.echecs.join(", ")})` : "";
    ligne.textContent = `Verdict final : ${v.libelle}${echecs}. Contrôles faits en ${duree}.`;
  }

  function afficherMesuresSocle(s) {
    const table = document.getElementById("mesures-socle");
    if (!table) return;
    const oui = (x) => (x === true ? "oui" : x === false ? "non" : String(x));
    const lignes = [
      ["JavaScript", "exécuté"],
      ["Cookies (navigator.cookieEnabled)", oui(s.cookie_actif)],
      ["Cookie écrit puis relu en JavaScript", oui(s.cookie_js)],
      ["localStorage", oui(s.local_storage)],
      ["sessionStorage", oui(s.session_storage)],
      ["IndexedDB", oui(s.indexed_db)],
      ["Page chargée en", `${s.chargement_ms} ms`],
      ["Référent", s.referent || "(aucun)"],
    ];
    table.replaceChildren();
    for (const [nom, valeur] of lignes) {
      const tr = element("tr");
      tr.append(element("th", "", nom), element("td", "", valeur));
      table.append(tr);
    }
  }

  // ---------------------------------------------------------------------------------------
  // Déroulé
  // ---------------------------------------------------------------------------------------
  async function principal() {
    try {
      const socle = await mesurerSocle();
      afficherMesuresSocle(socle);
      const v = await envoyer("socle", socle, true);
      afficherVerdicts(v);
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
})();

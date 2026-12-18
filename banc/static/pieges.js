/* Pièges pour les scripts d'un robot (critère H7), posés dès le chargement et actifs toute la visite.
 *
 * Un robot qui lit la page avec page.evaluate() (Puppeteer, Playwright) exécute son script dans la
 * page elle-même : la pile d'appels porte alors la marque de l'outil (« pptr: »,
 * « __playwright_evaluation_script__ », « UtilityScript », « debugger eval code line N > eval »). Les fonctions de lecture de document et
 * les propriétés de texte de <html> et <body> sont doublées ici d'un relevé de la pile, sans rien
 * changer à ce qu'elles rendent. Les sélecteurs de Playwright (wait_for_selector, inner_text…)
 * tournent dans un monde isolé : ils ne passent pas par ici et ne sont pas comptés.
 * Un observateur note aussi les éléments et attributs que les outils ajoutent (x-pw-*, …).
 */

// Sous Firefox, le script utilitaire de Playwright (Juggler, aussi dans Camoufox) passe par l'API
// Debugger puis par eval : « debugger eval code line 311 > eval ». La console des outils de
// développement donne « debugger eval code » sans « > eval » : appel anonyme, pour information.
const MARQUES = [
  ["Playwright", /__playwright_evaluation_script__|UtilityScript\.|__playwright__binding__|debugger eval code line \d+ > eval/],
  ["Puppeteer", /pptr:|__puppeteer_evaluation_script__/],
];
const FONCTIONS = ["querySelector", "querySelectorAll", "getElementById", "getElementsByTagName",
  "getElementsByClassName", "evaluate"];
const PROPRIETES = ["innerText", "textContent", "innerHTML", "outerHTML"];
const MAX_TRACES = 12;

function descripteur(objet, nom) {
  for (let o = objet; o; o = Object.getPrototypeOf(o)) {
    const d = Object.getOwnPropertyDescriptor(o, nom);
    if (d) return d;
  }
  return null;
}

function extrait(pile, motif) {
  const ligne = pile.split("\n").find((l) => motif.test(l)) || "";
  return ligne.trim().slice(0, 160);
}

// `signaler(traces)` est appelé (au plus toutes les 400 ms) quand une trace nouvelle apparaît.
export function poserPieges(signaler) {
  const traces = [];
  let attente = null;
  const ajouter = (trace) => {
    const cle = `${trace.outil}|${trace.appel}|${trace.anonyme ? 1 : 0}`;
    if (traces.length >= MAX_TRACES || traces.some((t) => t.cle === cle)) return;
    traces.push({ ...trace, cle, ms: Math.round(performance.now()) });
    if (!attente) {
      attente = setTimeout(() => {
        attente = null;
        signaler(traces.map(({ cle, ...t }) => t));
      }, 400);
    }
  };
  const relever = (appel) => {
    let pile = "";
    try {
      pile = String(new Error().stack || "");
    } catch (e) {
      return;
    }
    for (const [outil, motif] of MARQUES) {
      if (motif.test(pile)) {
        ajouter({ outil, appel, extrait: extrait(pile, motif) });
        return;
      }
    }
    // Aucune adresse dans la pile : script injecté (console, extension, outil de pilotage).
    // Noté pour information seulement, sans conclusion.
    const lignes = pile.split("\n").filter((l) => l.trim() && l.trim() !== "Error" && !l.includes("pieges.js"));
    if (lignes.length && !lignes.some((l) => /https?:\/\//.test(l))) {
      ajouter({ outil: null, anonyme: true, appel, extrait: lignes[0].trim().slice(0, 160) });
    }
  };

  for (const nom of FONCTIONS) {
    const natif = Document.prototype[nom];
    if (typeof natif !== "function") continue;
    const enveloppe = { [nom](...args) { relever(`document.${nom}`); return natif.apply(this, args); } }[nom];
    try {
      Object.defineProperty(document, nom, { value: enveloppe, configurable: true, writable: true, enumerable: false });
    } catch (e) { /* propriété verrouillée : piège non posé */ }
  }
  for (const [cible, nomCible] of [[document.documentElement, "html"], [document.body, "body"]]) {
    for (const nom of PROPRIETES) {
      const d = cible && descripteur(cible, nom);
      if (!d || typeof d.get !== "function") continue;
      try {
        Object.defineProperty(cible, nom, {
          configurable: true,
          enumerable: d.enumerable,
          get() { relever(`${nomCible}.${nom}`); return d.get.call(this); },
          set: d.set ? function (valeur) { d.set.call(this, valeur); } : undefined,
        });
      } catch (e) { /* idem */ }
    }
  }
  try {
    new MutationObserver((mutations) => {
      for (const m of mutations) {
        if (m.type === "attributes" && /^(__playwright\w*|webdriver|selenium|driver|cdc_\w*)$/i.test(m.attributeName || "")) {
          ajouter({ outil: /playwright/i.test(m.attributeName) ? "Playwright" : "Selenium", appel: `attribut ${m.attributeName}` });
        }
        for (const n of m.addedNodes || []) {
          if (n.nodeType === 1 && /^X-PW-/i.test(n.tagName)) ajouter({ outil: "Playwright", appel: `élément <${n.tagName.toLowerCase()}>` });
        }
      }
    }).observe(document.documentElement, { subtree: true, childList: true, attributes: true });
  } catch (e) { /* observateur indisponible */ }
  return () => traces.map(({ cle, ...t }) => t);
}

/* Comportement (critères C1 à C5) : page visible et au premier plan, souris, défilement, clics,
 * frappe dans le champ d'essai.
 *
 * Les écouteurs sont posés dès le chargement et restent actifs toute la visite : un robot agit
 * souvent après le verdict (le MCP attend #verdict-final, puis bouge la souris et fait défiler).
 * La page ne garde que des mesures : positions et instants de la souris, causes des défilements,
 * durées des clics et des frappes. Le texte tapé n'est jamais lu, seulement l'instant de chaque
 * touche. Le serveur décide (banc/regles.py) ; banc.js lui renvoie le résumé à chaque nouveauté.
 */

const PAUSE_TRAIT_MS = 250;        // au-delà, un nouveau trait de souris commence
const FENETRE_ENTREE_MS = 1000;    // un défilement est expliqué par une entrée de moins d'1 s
const SAUT_APRES_PAUSE_PX = 150;   // le curseur ne peut pas changer de place sans bouger
const SAUT_DANS_TRAIT_PX = 200;    // …ni franchir 200 px d'un coup : le navigateur fournit les positions
const VITESSE_SAUT = 8;            // intermédiaires (getCoalescedEvents) ; sans elles, plus de 8000 px/s
const MAX_TRAITS = 40;
const MAX_POINTS_TRACE = 300;
const TOUCHES_DEFILEMENT = new Set(["PageDown", "PageUp", " ", "Spacebar", "ArrowDown", "ArrowUp", "Home", "End", "Tab"]);
const TYPES_SURVEILLES = ["pointermove", "pointerdown", "pointerup", "mousemove", "mousedown", "mouseup", "click",
  "dblclick", "contextmenu", "wheel", "keydown", "keyup", "keypress", "input", "beforeinput", "touchstart",
  "touchmove", "touchend", "scroll", "focus", "blur"];

const T0 = performance.now();
let version = 0;
let auChangement = () => {};

const ms = (t) => Math.round(t - T0);
const arrondi = (x, n = 0) => (Number.isFinite(x) ? Math.round(x * 10 ** n) / 10 ** n : null);
const distance = (a, b) => Math.hypot(b.x - a.x, b.y - a.y);

function mediane(valeurs) {
  if (!valeurs.length) return null;
  const v = [...valeurs].sort((a, b) => a - b);
  const m = Math.floor(v.length / 2);
  return v.length % 2 ? v[m] : (v[m - 1] + v[m]) / 2;
}

function variation(valeurs) {          // coefficient de variation (écart type / moyenne)
  if (valeurs.length < 3) return null;
  const moyenne = valeurs.reduce((s, x) => s + x, 0) / valeurs.length;
  if (moyenne <= 0) return null;
  const variance = valeurs.reduce((s, x) => s + (x - moyenne) ** 2, 0) / valeurs.length;
  return Math.sqrt(variance) / moyenne;
}

function signaler(important) {
  version += 1;
  try { auChangement(important); } catch (e) { /* l'envoi ne doit pas casser la mesure */ }
}

// ---------------------------------------------------------------------------------------
// C1 : page visible et au premier plan
// ---------------------------------------------------------------------------------------
const lireFocus = () => { try { return document.hasFocus(); } catch (e) { return null; } };
const vue = {
  initiale: document.visibilityState, changements: 0, a_ete_visible: document.visibilityState === "visible",
  cachee_ms: 0, cachee_depuis: document.visibilityState === "visible" ? null : performance.now(),
};
const focus = { initial: lireFocus(), a_eu_focus: lireFocus() === true, gains: 0, pertes: 0 };
let pendantCachee = 0;
let touchesSansFocus = 0;

// ---------------------------------------------------------------------------------------
// C2 : souris
// ---------------------------------------------------------------------------------------
const souris = {
  points: 0, traits: [], trait: null, sauts: [], sorties: 0, coalesces_max: 0, coalesces_multiples: 0,
  mouvement_nul: 0, mouvement_total: 0, ecran_egal: 0, ecran_ecarts: [], trace: [],
};
let dernier = null;         // dernière position connue du curseur {x, y, t}
let dernierSaut = null;     // position atteinte par le dernier saut du curseur
let intermediaires = false; // le navigateur donne les positions intermédiaires (getCoalescedEvents)
let sorti = false;          // le curseur a quitté la fenêtre depuis
let recents = [];           // instants des derniers points (pour les clics)

function mesurerTrait(points) {
  const n = points.length;
  const premier = points[0];
  const fin = points[n - 1];
  let longueur = 0;
  let sautMax = 0;
  const vitesses = [];
  const ecarts = [];
  for (let i = 1; i < n; i += 1) {
    const d = distance(points[i - 1], points[i]);
    const dt = points[i].t - points[i - 1].t;
    longueur += d;
    sautMax = Math.max(sautMax, d);
    ecarts.push(dt);
    if (dt > 0 && d > 0) vitesses.push(d / dt);
  }
  const corde = distance(premier, fin);
  let ecartMax = 0;
  if (corde > 0) {
    for (const p of points) {
      const e = Math.abs((fin.x - premier.x) * (premier.y - p.y) - (premier.x - p.x) * (fin.y - premier.y)) / corde;
      ecartMax = Math.max(ecartMax, e);
    }
  }
  return {
    n, debut_ms: ms(premier.t), duree_ms: arrondi(fin.t - premier.t), longueur: arrondi(longueur), corde: arrondi(corde),
    rectitude: longueur > 0 ? arrondi(corde / longueur, 3) : null, ecart_max: arrondi(ecartMax, 1),
    cv_vitesse: arrondi(variation(vitesses), 2), vitesse_px_ms: longueur > 0 && fin.t > premier.t ? arrondi(longueur / (fin.t - premier.t), 2) : null,
    dt_median: arrondi(mediane(ecarts), 1), saut_max: arrondi(sautMax),
  };
}

function finirTrait() {
  if (souris.trait && souris.trait.length) {
    souris.traits.push(mesurerTrait(souris.trait));
    if (souris.traits.length > MAX_TRAITS) souris.traits.shift();
  }
  souris.trait = null;
}

function noterSaut(saut, p) {
  dernierSaut = p;
  if (souris.sauts.length < 12) souris.sauts.push(saut);
}

function ajouterPoint(x, y, t) {
  const p = { x, y, t };
  if (dernier && t - dernier.t > PAUSE_TRAIT_MS) finirTrait();
  if (!souris.trait) {
    if (dernier && !sorti && distance(dernier, p) >= SAUT_APRES_PAUSE_PX) {
      noterSaut({ de: [arrondi(dernier.x), arrondi(dernier.y)], a: [arrondi(x), arrondi(y)], distance: arrondi(distance(dernier, p)),
        apres_ms: arrondi(t - dernier.t), ms: ms(t), genre: "après une pause" }, p);
    }
    souris.trait = [];
  } else if (dernier) {
    const d = distance(dernier, p);
    const dt = t - dernier.t;
    if (d >= SAUT_DANS_TRAIT_PX && (intermediaires || dt <= 0 || d / dt >= VITESSE_SAUT)) {
      noterSaut({ de: [arrondi(dernier.x), arrondi(dernier.y)], a: [arrondi(x), arrondi(y)], distance: arrondi(d),
        apres_ms: arrondi(dt, 1), ms: ms(t), genre: "en plein mouvement" }, p);
    }
  }
  souris.trait.push(p);
  souris.points += 1;
  dernier = p;
  sorti = false;
  recents.push(t);
  if (recents.length > 200) recents = recents.slice(-100);
  souris.trace.push([arrondi(x), arrondi(y), ms(t)]);
  if (souris.trace.length > MAX_POINTS_TRACE * 2) souris.trace = souris.trace.filter((_, i) => i % 2 === 0);
}

function surMouvement(e) {
  if (!e.isTrusted) return;
  if (e.pointerType === "touch") { dernier = null; return; }     // le toucher replace aussi le curseur
  intermediaires = intermediaires || typeof e.getCoalescedEvents === "function";
  const liste = typeof e.getCoalescedEvents === "function" ? e.getCoalescedEvents() : [];
  const evenements = liste && liste.length ? liste : [e];
  souris.coalesces_max = Math.max(souris.coalesces_max, evenements.length);
  if (evenements.length > 1) souris.coalesces_multiples += 1;
  for (const c of evenements) ajouterPoint(c.clientX, c.clientY, c.timeStamp || e.timeStamp);
  souris.mouvement_total += 1;
  if (e.movementX === 0 && e.movementY === 0) souris.mouvement_nul += 1;
  if (e.screenX === e.clientX && e.screenY === e.clientY) souris.ecran_egal += 1;
  if (souris.ecran_ecarts.length < 40) souris.ecran_ecarts.push([arrondi(e.screenX - e.clientX), arrondi(e.screenY - e.clientY)]);
  signaler(false);
}

// ---------------------------------------------------------------------------------------
// C3 : défilement, et ce qui l'a causé
// ---------------------------------------------------------------------------------------
const entree = { molette: -Infinity, clavier: -Infinity, toucher: -Infinity, souris: -Infinity, redimension: -Infinity };
let boutonEnfonce = false;
let autodefilement = false;        // clic du milieu : la page défile en suivant la souris
const defilement = {
  evenements: 0, gestes: 0, script: 0, gestes_script: [], causes: {}, ajustements: 0, y_max: 0,
  molette: { n: 0, modes: {}, exemples: [] },
};
let dernierY = window.scrollY;
let derniereHauteur = document.documentElement.scrollHeight;
let dernierDefilement = -Infinity;
let dernierScript = -Infinity;

function surDefilement(e) {
  if (!e.isTrusted) return;
  const y = window.scrollY;
  const t = performance.now();
  const hauteur = document.documentElement.scrollHeight;
  if (Math.abs(y - dernierY) < 1) return;
  // Contenu raccourci alors que la page était en bas : le navigateur recale lui-même la page.
  if (hauteur < derniereHauteur - 1 && y < dernierY && Math.abs(y - (hauteur - window.innerHeight)) < 2) {
    defilement.ajustements += 1;
  } else {
    if (t - dernierDefilement > 400) defilement.gestes += 1;
    let cause = boutonEnfonce || autodefilement ? "souris" : null;
    if (!cause) {
      const recentes = Object.entries(entree).filter(([, quand]) => t - quand <= FENETRE_ENTREE_MS);
      recentes.sort((a, b) => b[1] - a[1]);
      cause = recentes.length ? recentes[0][0] : null;
    }
    if (cause) {
      defilement.causes[cause] = (defilement.causes[cause] || 0) + 1;
    } else {
      defilement.script += 1;
      const dernierGeste = defilement.gestes_script[defilement.gestes_script.length - 1];
      if (t - dernierScript > 400 || !dernierGeste) {
        if (defilement.gestes_script.length < 12) defilement.gestes_script.push({ ms: ms(t), de: Math.round(dernierY), a: Math.round(y) });
      } else {
        dernierGeste.a = Math.round(y);
      }
      dernierScript = t;
    }
    defilement.evenements += 1;
    dernierDefilement = t;
  }
  defilement.y_max = Math.max(defilement.y_max, Math.round(y));
  dernierY = y;
  derniereHauteur = hauteur;
  signaler(true);
}

function surMolette(e) {
  if (!e.isTrusted) return;
  entree.molette = performance.now();
  const m = defilement.molette;
  m.n += 1;
  m.modes[e.deltaMode] = (m.modes[e.deltaMode] || 0) + 1;
  if (m.exemples.length < 12) m.exemples.push(arrondi(e.deltaY, 1));
}

// ---------------------------------------------------------------------------------------
// C4 : clics (et événements fabriqués, comptés pour tous les types surveillés)
// ---------------------------------------------------------------------------------------
const clics = [];
const nonFiables = {};
let appui = null;

function surAppui(e) {
  if (!e.isTrusted) return;
  entree.souris = performance.now();
  if (e.pointerType === "touch") { dernier = null; toucher.appuis += 1; return; }
  const t = e.timeStamp;
  const p = { x: e.clientX, y: e.clientY };
  appui = {
    t, ms: ms(t), x: arrondi(e.clientX, 1), y: arrondi(e.clientY, 1), bouton: e.button,
    mouvements_avant: recents.filter((q) => t - q <= 1500 && q <= t).length,
    ecart_curseur: dernier ? arrondi(distance(dernier, p), 1) : null,
    apres_saut: Boolean(dernier && dernierSaut === dernier),      // aucun mouvement depuis le saut
  };
  boutonEnfonce = true;
  autodefilement = e.button === 1;
}

function surRelachement(e) {
  if (!e.isTrusted || e.pointerType === "touch") return;
  entree.souris = performance.now();
  boutonEnfonce = false;
  if (appui) appui.duree_ms = arrondi(e.timeStamp - appui.t, 1);
}

function surClic(e) {
  if (!e.isTrusted) return;
  const cible = e.target instanceof Element ? e.target : null;
  const r = cible ? cible.getBoundingClientRect() : null;
  const clic = {
    ms: ms(e.timeStamp), x: arrondi(e.clientX, 1), y: arrondi(e.clientY, 1), clavier: e.detail === 0,
    cible: cible ? `${cible.tagName.toLowerCase()}${cible.id ? `#${cible.id}` : ""}` : null,
    taille: r ? [arrondi(r.width), arrondi(r.height)] : null,
    centre_ecart: r ? [arrondi(e.clientX - (r.left + r.width / 2), 2), arrondi(e.clientY - (r.top + r.height / 2), 2)] : null,
  };
  if (appui && e.timeStamp - appui.t < 3000) {
    Object.assign(clic, { duree_ms: appui.duree_ms ?? null, mouvements_avant: appui.mouvements_avant, ecart_curseur: appui.ecart_curseur,
      apres_saut: appui.apres_saut });
  }
  appui = null;
  if (clics.length < 20) clics.push(clic);
  signaler(true);
}

// ---------------------------------------------------------------------------------------
// C5 : frappe dans le champ d'essai (instants seulement, jamais le texte)
// ---------------------------------------------------------------------------------------
const frappe = { touches: 0, appuis_ms: [], intervalles_ms: [], insertions_sans_touche: 0, insertions_avec_touche: 0, colles: 0,
  bloc_max_sans_touche: 0 };
let derniereToucheQuelconque = -Infinity;     // toute touche, même « Unidentified » (claviers des mobiles)
const enfoncees = new Map();
let derniereTouche = -Infinity;
const dansLeChamp = (e) => e.target instanceof Element && e.target.id === "essai-texte";

function surTouche(e) {
  if (!e.isTrusted) return;
  if (lireFocus() === false) touchesSansFocus += 1;      // un vrai clavier n'écrit que dans la fenêtre active
  const tag = e.target instanceof Element ? e.target.tagName : "";
  if (TOUCHES_DEFILEMENT.has(e.key) && tag !== "INPUT" && tag !== "TEXTAREA") entree.clavier = performance.now();
  if (e.key === "Tab") entree.clavier = performance.now();
  if (!dansLeChamp(e)) return;
  derniereToucheQuelconque = e.timeStamp;
  if (e.repeat) return;
  if (e.key.length === 1 || e.key === "Backspace") {
    if (Number.isFinite(derniereTouche)) frappe.intervalles_ms.push(arrondi(e.timeStamp - derniereTouche, 1));
    derniereTouche = e.timeStamp;
    enfoncees.set(e.code || e.key, e.timeStamp);
    frappe.touches += 1;
    if (frappe.intervalles_ms.length > 300) frappe.intervalles_ms.shift();
    signaler(true);
  }
}

function surToucheRelachee(e) {
  if (!e.isTrusted || !dansLeChamp(e)) return;
  const cle = e.code || e.key;
  if (enfoncees.has(cle)) {
    frappe.appuis_ms.push(arrondi(e.timeStamp - enfoncees.get(cle), 1));
    enfoncees.delete(cle);
    if (frappe.appuis_ms.length > 300) frappe.appuis_ms.shift();
  }
}

function surSaisie(e) {
  if (!e.isTrusted || !dansLeChamp(e)) return;
  // Texte inséré sans aucune touche juste avant : page.fill (insertText sous Chrome, composition
  // sous Firefox), insertText. Les claviers des mobiles et les méthodes de saisie composent aussi,
  // mais envoient toujours une touche (« Unidentified », « Process ») avant. Les remplacements
  // (correcteur), le glisser-déposer et le collage restent à part.
  const type = e.inputType || "";
  if (type === "insertFromPaste") frappe.colles += 1;
  else if (type === "insertText" || type === "insertCompositionText") {
    if (e.timeStamp - derniereToucheQuelconque > 150) {
      frappe.insertions_sans_touche += 1;
      frappe.bloc_max_sans_touche = Math.max(frappe.bloc_max_sans_touche, (e.data || "").length);
    } else {
      frappe.insertions_avec_touche += 1;
    }
  }
  signaler(true);
}

const toucher = { appuis: 0, mouvements: 0 };

// ---------------------------------------------------------------------------------------
// Pose des écouteurs, résumé
// ---------------------------------------------------------------------------------------
export function demarrerComportement(quandCaChange) {
  if (typeof quandCaChange === "function") auChangement = quandCaChange;
  try { history.scrollRestoration = "manual"; } catch (e) { /* sans effet sur la mesure */ }
  const option = { capture: true, passive: true };
  for (const type of TYPES_SURVEILLES) {
    window.addEventListener(type, (e) => {
      if (!e.isTrusted) {
        nonFiables[type] = (nonFiables[type] || 0) + 1;
        signaler(true);
      } else if (document.visibilityState === "hidden" && type !== "scroll" && type !== "focus" && type !== "blur") {
        pendantCachee += 1;
      }
    }, option);
  }
  window.addEventListener("pointermove", surMouvement, option);
  window.addEventListener("pointerdown", surAppui, option);
  window.addEventListener("pointerup", surRelachement, option);
  window.addEventListener("click", surClic, option);
  window.addEventListener("wheel", surMolette, option);
  window.addEventListener("scroll", surDefilement, option);
  window.addEventListener("keydown", surTouche, option);
  window.addEventListener("keyup", surToucheRelachee, option);
  window.addEventListener("input", surSaisie, option);
  window.addEventListener("touchstart", (e) => { if (e.isTrusted) { entree.toucher = performance.now(); dernier = null; } }, option);
  window.addEventListener("touchmove", (e) => { if (e.isTrusted) { entree.toucher = performance.now(); toucher.mouvements += 1; } }, option);
  // Le curseur peut réapparaître ailleurs sans saut : sortie de la fenêtre, menu contextuel,
  // fenêtre qui perd le focus ou change de taille. La position suivante repart de zéro.
  const repartir = () => { sorti = true; finirTrait(); };
  window.addEventListener("resize", () => { entree.redimension = performance.now(); repartir(); }, option);
  window.addEventListener("contextmenu", (e) => { if (e.isTrusted) repartir(); }, option);
  window.addEventListener("blur", (e) => { if (e.target === window) repartir(); }, option);
  document.addEventListener("mouseout", (e) => {
    // Sortie de la fenêtre, ou entrée dans un cadre (avis extérieurs) : la page ne voit plus le curseur.
    if (e.isTrusted && (!e.relatedTarget || e.relatedTarget.tagName === "IFRAME")) { souris.sorties += 1; repartir(); }
  }, true);
  document.addEventListener("visibilitychange", () => {
    vue.changements += 1;
    if (document.visibilityState === "visible") {
      vue.a_ete_visible = true;
      if (vue.cachee_depuis !== null) vue.cachee_ms += performance.now() - vue.cachee_depuis;
      vue.cachee_depuis = null;
    } else if (vue.cachee_depuis === null) {
      vue.cachee_depuis = performance.now();
    }
    signaler(true);
  }, true);
  window.addEventListener("focus", (e) => { if (e.target === window) { focus.gains += 1; focus.a_eu_focus = true; signaler(true); } }, true);
  window.addEventListener("blur", (e) => { if (e.target === window) { focus.pertes += 1; signaler(true); } }, true);
  setInterval(() => { if (!focus.a_eu_focus && lireFocus() === true) { focus.a_eu_focus = true; signaler(true); } }, 1000);
}

export function resumeComportement() {
  const traits = [...souris.traits];
  if (souris.trait && souris.trait.length) traits.push(mesurerTrait(souris.trait));
  const visibleMaintenant = document.visibilityState === "visible";
  const cachee = vue.cachee_ms + (vue.cachee_depuis !== null ? performance.now() - vue.cachee_depuis : 0);
  let trace = souris.trace;
  if (trace.length > MAX_POINTS_TRACE) {
    const pas = trace.length / MAX_POINTS_TRACE;
    trace = Array.from({ length: MAX_POINTS_TRACE }, (_, i) => souris.trace[Math.floor(i * pas)]);
  }
  return {
    version,
    duree_ms: ms(performance.now()),
    fenetre: [window.innerWidth, window.innerHeight],
    visibilite: { initiale: vue.initiale, actuelle: document.visibilityState, a_ete_visible: vue.a_ete_visible || visibleMaintenant,
      changements: vue.changements, cachee_ms: Math.round(cachee) },
    focus: { initial: focus.initial, actuel: lireFocus(), a_eu_focus: focus.a_eu_focus || lireFocus() === true,
      gains: focus.gains, pertes: focus.pertes },
    pendant_cachee: pendantCachee,
    touches_sans_focus: touchesSansFocus,
    souris: {
      points: souris.points, traits: traits.slice(-30), sauts: souris.sauts, sorties: souris.sorties,
      coalesces_max: souris.coalesces_max, coalesces_multiples: souris.coalesces_multiples,
      mouvement_nul: souris.mouvement_nul, mouvement_total: souris.mouvement_total,
      ecran_egal: souris.ecran_egal, ecran_ecarts: souris.ecran_ecarts.slice(0, 8), trace,
    },
    defilement: { ...defilement, molette: { ...defilement.molette } },
    clics: [...clics],
    frappe: { ...frappe, appuis_ms: frappe.appuis_ms.slice(-120), intervalles_ms: frappe.intervalles_ms.slice(-120) },
    toucher: { ...toucher },
    non_fiables: { ...nonFiables },
  };
}

export const versionComportement = () => version;

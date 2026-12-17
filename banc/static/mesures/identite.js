/* Groupe « identite » : navigateur, moteur réel, Client Hints, écran, matériel, permissions,
 * mensonges, iframe et Worker (critères H2, H3, H4). Chaque lecture est protégée : une erreur
 * devient une valeur « erreur : … » que le serveur voit, sans arrêter le reste. */
import { attendre, essayer, lancerWorker, nomErreur } from "../outils.js";

function lireNavigateur(nav) {
  return {
    ua: essayer(() => nav.userAgent),
    app_version: essayer(() => nav.appVersion),
    platform: essayer(() => nav.platform),
    oscpu: essayer(() => nav.oscpu),
    vendor: essayer(() => nav.vendor),
    product_sub: essayer(() => nav.productSub),
    build_id: essayer(() => nav.buildID),
    langues: essayer(() => Array.from(nav.languages || []), []),
    coeurs: essayer(() => nav.hardwareConcurrency),
    memoire: essayer(() => nav.deviceMemory),
    points_tactiles: essayer(() => nav.maxTouchPoints),
    webdriver: essayer(() => nav.webdriver),
    lecteur_pdf: essayer(() => nav.pdfViewerEnabled),
    plugins: essayer(() => (nav.plugins ? nav.plugins.length : null)),
    types_mime: essayer(() => (nav.mimeTypes ? nav.mimeTypes.length : null)),
    ne_pas_suivre: essayer(() => nav.doNotTrack),
    gpc: essayer(() => nav.globalPrivacyControl),
  };
}

function moteurReel() {
  const style = document.documentElement.style;
  return {
    eval_longueur: essayer(() => eval.toString().length),
    gecko: essayer(() => typeof window.mozInnerScreenX === "number" || "MozAppearance" in style
      || CSS.supports("-moz-appearance", "none")),
    blink: essayer(() => typeof window.chrome === "object" || typeof navigator.userAgentData === "object"),
    webkit: essayer(() => typeof window.safari === "object" || typeof window.ApplePaySession === "function"),
  };
}

async function lireClientHints() {
  const d = navigator.userAgentData;
  if (!d) return null;
  const sortie = {
    marques: essayer(() => (d.brands || []).map((b) => `${b.brand} ${b.version}`), []),
    mobile: essayer(() => d.mobile),
    plateforme: essayer(() => d.platform),
  };
  try {
    const h = await Promise.race([d.getHighEntropyValues(["architecture", "bitness", "model",
      "platformVersion", "fullVersionList", "wow64", "formFactors"]), attendre(1500)]);
    if (h) {
      Object.assign(sortie, {
        architecture: h.architecture ?? null, bits: h.bitness ?? null, modele: h.model ?? null,
        version_plateforme: h.platformVersion ?? null, wow64: h.wow64 ?? null, formats: h.formFactors ?? null,
        versions_completes: (h.fullVersionList || []).map((b) => `${b.brand} ${b.version}`),
      });
    }
  } catch (e) {
    sortie.erreur = nomErreur(e);
  }
  return sortie;
}

function lireEcran() {
  const media = (q) => essayer(() => matchMedia(q).matches);
  return {
    largeur: essayer(() => screen.width), hauteur: essayer(() => screen.height),
    largeur_dispo: essayer(() => screen.availWidth), hauteur_dispo: essayer(() => screen.availHeight),
    haut_dispo: essayer(() => screen.availTop), gauche_dispo: essayer(() => screen.availLeft),
    profondeur: essayer(() => screen.colorDepth), profondeur_pixels: essayer(() => screen.pixelDepth),
    ratio: essayer(() => window.devicePixelRatio),
    orientation: essayer(() => screen.orientation && screen.orientation.type),
    interieur: [window.innerWidth, window.innerHeight],
    exterieur: [window.outerWidth, window.outerHeight],
    position: [window.screenX, window.screenY],
    pointeur_fin: media("(pointer: fine)"), pointeur_grossier: media("(pointer: coarse)"),
    survol: media("(hover: hover)"), theme_sombre: media("(prefers-color-scheme: dark)"),
    tactile_evenement: "ontouchstart" in window,
    connexion: essayer(() => (navigator.connection ? { type: navigator.connection.effectiveType,
      debit: navigator.connection.downlink, rtt: navigator.connection.rtt } : null)),
  };
}

async function lirePermissions() {
  const sortie = { notification: essayer(() => (typeof Notification !== "undefined" ? Notification.permission : null)) };
  if (!navigator.permissions) return sortie;
  for (const nom of ["geolocation", "notifications", "camera", "microphone", "persistent-storage", "midi"]) {
    try {
      const etat = await Promise.race([navigator.permissions.query({ name: nom }), attendre(800)]);
      sortie[nom] = etat ? etat.state : "pas de réponse";
    } catch (e) {
      sortie[nom] = "non pris en charge";
    }
  }
  return sortie;
}

// iframe vierge : mêmes valeurs que la page chez un vrai navigateur ; un maquillage posé en
// JavaScript sur la page seule s'y voit. Sa fonction toString sert aussi de second avis.
function ouvrirIframe() {
  const cadre = document.createElement("iframe");
  cadre.style.display = "none";
  document.body.appendChild(cadre);
  const w = cadre.contentWindow;
  return {
    cadre,
    toString: w.Function.prototype.toString,
    valeurs: {
      ua: essayer(() => w.navigator.userAgent), platform: essayer(() => w.navigator.platform),
      langues: essayer(() => Array.from(w.navigator.languages || []), []),
      coeurs: essayer(() => w.navigator.hardwareConcurrency), memoire: essayer(() => w.navigator.deviceMemory),
      webdriver: essayer(() => w.navigator.webdriver),
      ecran: [essayer(() => w.screen.width), essayer(() => w.screen.height)],
      fuseau: essayer(() => w.Intl.DateTimeFormat().resolvedOptions().timeZone),
    },
  };
}

const NATIF = /^function (?:get |set )?[\w$]*\(\) \{\s*\[native code\]\s*\}$/;
const PROPRIETES = [
  ["Navigator", ["userAgent", "appVersion", "platform", "languages", "language", "hardwareConcurrency",
    "deviceMemory", "maxTouchPoints", "webdriver", "vendor", "plugins", "oscpu", "userAgentData", "pdfViewerEnabled"]],
  ["Screen", ["width", "height", "availWidth", "availHeight", "colorDepth", "pixelDepth"]],
];
const FONCTIONS = [
  ["HTMLCanvasElement.toDataURL", () => HTMLCanvasElement.prototype.toDataURL],
  ["HTMLCanvasElement.getContext", () => HTMLCanvasElement.prototype.getContext],
  ["CanvasRenderingContext2D.getImageData", () => CanvasRenderingContext2D.prototype.getImageData],
  ["WebGLRenderingContext.getParameter", () => WebGLRenderingContext.prototype.getParameter],
  ["AudioBuffer.getChannelData", () => AudioBuffer.prototype.getChannelData],
  ["Element.getBoundingClientRect", () => Element.prototype.getBoundingClientRect],
  ["Date.getTimezoneOffset", () => Date.prototype.getTimezoneOffset],
  ["Intl.DateTimeFormat.resolvedOptions", () => Intl.DateTimeFormat.prototype.resolvedOptions],
  ["Permissions.query", () => Permissions.prototype.query],
  ["Function.toString", () => Function.prototype.toString],
];

function detecterMensonges(toStringCadre) {
  const toString = Function.prototype.toString;
  const mensonges = [];
  let verifies = 0;
  const examiner = (nom, f, faux_this) => {
    if (typeof f !== "function") return;
    verifies += 1;
    let texte = "";
    try {
      texte = toString.call(f);
    } catch (e) {
      mensonges.push(`${nom} : toString impossible (${nomErreur(e)})`);
      return;
    }
    if (!NATIF.test(texte)) mensonges.push(`${nom} : code non natif`);
    if (toStringCadre) {
      try {
        if (!NATIF.test(toStringCadre.call(f))) mensonges.push(`${nom} : non natif vu depuis un iframe (toString falsifié)`);
      } catch (e) { /* une autre fenêtre peut refuser : sans conclusion */ }
    }
    if ("prototype" in f) mensonges.push(`${nom} : porte une propriété prototype`);
    if (faux_this) {
      try {
        f.call(Object.create(null));
        mensonges.push(`${nom} : accepte un faux objet (getter réécrit en JavaScript)`);
      } catch (e) {
        if (!(e instanceof TypeError)) mensonges.push(`${nom} : erreur inattendue ${nomErreur(e)}`);
      }
    }
  };
  for (const [interfaceNom, proprietes] of PROPRIETES) {
    const proto = window[interfaceNom] && window[interfaceNom].prototype;
    if (!proto) continue;
    for (const p of proprietes) {
      const d = Object.getOwnPropertyDescriptor(proto, p);
      if (!d) continue;                                     // absente de ce navigateur
      if (d.get) examiner(`${interfaceNom}.${p}`, d.get, true);
      if (d.set) mensonges.push(`${interfaceNom}.${p} : modifiable (setter ajouté)`);
      if ("value" in d) mensonges.push(`${interfaceNom}.${p} : valeur fixe au lieu d'un getter`);
    }
  }
  for (const [nom, objet] of [["navigator", navigator], ["screen", screen]]) {
    const propres = essayer(() => Object.getOwnPropertyNames(objet), []);
    if (Array.isArray(propres) && propres.length) {
      mensonges.push(`${nom} : propriétés posées sur l'objet lui-même (${propres.slice(0, 5).join(", ")})`);
    }
  }
  for (const [nom, obtenir] of FONCTIONS) examiner(nom, essayer(obtenir), false);
  return { verifies, mensonges: mensonges.slice(0, 30) };
}

function lireWorker() {
  return lancerWorker(`self.onmessage = () => {
    let fuseau = null;
    try { fuseau = Intl.DateTimeFormat().resolvedOptions().timeZone; } catch (e) {}
    self.postMessage({ ua: navigator.userAgent, platform: navigator.platform,
      langues: Array.from(navigator.languages || []), coeurs: navigator.hardwareConcurrency,
      memoire: navigator.deviceMemory ?? null, fuseau,
      ch_plateforme: navigator.userAgentData ? navigator.userAgentData.platform : null });
  };`);
}

export async function mesurerIdentite() {
  let cadre = null;
  let iframe = null;
  try {
    cadre = ouvrirIframe();
    iframe = cadre.valeurs;
  } catch (e) {
    iframe = { erreur: `iframe impossible (${nomErreur(e)})` };
  }
  const mensonges = essayer(() => detecterMensonges(cadre && cadre.toString), { erreur: "contrôle impossible" });
  if (cadre) cadre.cadre.remove();
  const [clientHints, permissions, worker] = await Promise.all([lireClientHints(), lirePermissions(), lireWorker()]);
  return {
    navigateur: lireNavigateur(navigator),
    moteur: moteurReel(),
    client_hints: clientHints,
    ecran: lireEcran(),
    permissions,
    mensonges,
    iframe,
    worker,
  };
}

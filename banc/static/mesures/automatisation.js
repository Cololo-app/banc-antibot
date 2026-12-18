/* Groupe « automatisation » (critères H7, H8, H9) : traces des outils de pilotage (webdriver,
 * Selenium, Playwright, Puppeteer, protocole CDP), indices de navigateur sans affichage, et avis
 * de deux détecteurs libres hébergés ici : BotD 2.0.0 (FingerprintJS, licence MIT, réglé pour ne
 * rien envoyer à son éditeur) et fpscanner 1.0.8 (Antoine Vastel, licence MIT).
 * Chaque lecture est protégée : une erreur devient une valeur que le serveur voit. */
import { attendre, essayer, lancerWorker, nomErreur } from "../outils.js";

// Noms que les outils d'automatisation laissent dans la page : [outil, où, motif].
const TRACES = [
  ["Selenium", "window", /^(_Selenium_IDE_Recorder|_selenium|calledSelenium|__selenium_\w+)$/],
  ["ChromeDriver", "window", /^\$?cdc_|^[a-z]{3}_\w*_(Array|Promise|Symbol)$/],
  ["WebDriver", "window", /^(webdriver|__webdriverFunc|__lastWatir(Alert|Confirm|Prompt)|_WEBDRIVER_ELEM_CACHE|ChromeDriverw|__webdriver_\w+|__driver_\w+|__fxdriver_\w+)$/],
  ["WebDriver", "document", /^(__webdriver_\w+|__driver_\w+|__fxdriver_\w+|__selenium_\w+|selenium-evaluate|\$cdc_\w+|\$wdc_\w+|\$chrome_asyncScriptInfo|__\$webdriverAsyncExecutor)$/],
  ["Playwright", "window", /^(__pwInitScripts|__playwright\w*|__pw_\w+)$/],
  ["Puppeteer", "window", /^(__puppeteer\w*|puppeteer_\w+)$/],
  ["Chrome piloté", "window", /^(domAutomation|domAutomationController)$/],
  ["PhantomJS", "window", /^(callPhantom|_phantom|__phantomas)$/],
  ["Nightmare", "window", /^(__nightmare|nightmare)$/],
  ["WebdriverIO", "window", /^wdioElectron$/],
];

function chercherTraces() {
  const traces = [];
  const noter = (outil, ou, nom) => {
    if (traces.length < 20) traces.push({ outil, ou, nom: String(nom).slice(0, 60) });
  };
  const noms = {
    window: essayer(() => Object.getOwnPropertyNames(window), []),
    document: essayer(() => Object.getOwnPropertyNames(document), []),
  };
  for (const [outil, ou, motif] of TRACES) {
    for (const nom of Array.isArray(noms[ou]) ? noms[ou] : []) if (motif.test(nom)) noter(outil, ou, nom);
  }
  // Variantes héritées (définies ailleurs que sur window lui-même), comme les cherche fpscanner.
  for (const nom of ["__pwInitScripts", "__playwright__binding__"]) {
    if (essayer(() => nom in window, false) === true && !traces.some((t) => t.nom === nom)) noter("Playwright", "window", nom);
  }
  for (const nom of essayer(() => document.documentElement.getAttributeNames(), [])) {
    if (/^(webdriver|selenium|driver)$/i.test(nom)) noter("Selenium", "attribut de <html>", nom);
  }
  const balises = essayer(() => Array.from(document.querySelectorAll("*"), (e) => e.tagName), []);
  const pw = Array.isArray(balises) && balises.find((b) => /^X-PW-/i.test(b));
  if (pw) noter("Playwright", "élément", pw.toLowerCase());
  return traces;
}

function lireWebdriver() {
  const d = essayer(() => Object.getOwnPropertyDescriptor(Navigator.prototype, "webdriver"), null);
  return {
    page: essayer(() => navigator.webdriver),
    dans_prototype: Boolean(d && typeof d === "object"),
    getter: Boolean(d && typeof d === "object" && typeof d.get === "function"),
    propre: essayer(() => Object.prototype.hasOwnProperty.call(navigator, "webdriver"), false),
  };
}

function webdriverIframe() {
  let cadre = null;
  try {
    cadre = document.createElement("iframe");
    cadre.style.display = "none";
    document.body.appendChild(cadre);
    const v = cadre.contentWindow.navigator.webdriver;
    return v === undefined ? null : v;
  } catch (e) {
    return `erreur : ${nomErreur(e)}`;
  } finally {
    if (cadre) cadre.remove();
  }
}

// Le journal de la console n'est lu que si un programme l'écoute : protocole de pilotage de
// Chrome (CDP : Puppeteer, Playwright, Selenium 4…) ou outils de développement ouverts.
function detecterCDP() {
  const sortie = { pile: null, getter: null };
  // 1. V8 seulement : l'inspecteur met en forme la pile de l'erreur affichée (méthode de fpscanner).
  if (typeof Error.captureStackTrace === "function") {
    const avant = Object.getOwnPropertyDescriptor(Error, "prepareStackTrace");
    let lue = false;
    try {
      Error.prepareStackTrace = () => {
        lue = true;
        return "";
      };
      console.debug(new Error("banc anti-bot : essai du journal"));
    } catch (e) { /* sans conclusion */ }
    finally {
      try {
        if (avant) Object.defineProperty(Error, "prepareStackTrace", avant);
        else delete Error.prepareStackTrace;
      } catch (e) { /* rien */ }
    }
    sortie.pile = lue;
  }
  // 2. Tous moteurs : un programme qui lit les objets du journal appelle le getter « stack ».
  let lu = false;
  try {
    const erreur = new Error("banc anti-bot : essai du journal");
    Object.defineProperty(erreur, "stack", { configurable: false, enumerable: false, get() { lu = true; return ""; } });
    console.debug(erreur);
  } catch (e) { /* sans conclusion */ }
  sortie.getter = lu;
  return sortie;
}

async function compterPeripheriques() {
  try {
    if (!navigator.mediaDevices || !navigator.mediaDevices.enumerateDevices) return null;
    const liste = await Promise.race([navigator.mediaDevices.enumerateDevices(), attendre(1500)]);
    if (!liste) return "pas de réponse";
    const compte = { audiooutput: 0, audioinput: 0, videoinput: 0 };
    for (const p of liste) if (p.kind in compte) compte[p.kind] += 1;
    return { hautparleurs: compte.audiooutput, micros: compte.audioinput, cameras: compte.videoinput };
  } catch (e) {
    return `erreur : ${nomErreur(e)}`;
  }
}

async function avisBotD() {
  const debut = performance.now();
  try {
    const { load } = await import("../vendor/botd-2.0.0.esm.js");
    const detecteur = await load({ monitoring: false });      // aucun envoi à FingerprintJS
    const verdict = detecteur.detect();
    const toutes = detecteur.getDetections() || {};
    return {
      robot: verdict.bot === true,
      type: verdict.botKind || null,
      detections: Object.entries(toutes).filter(([, d]) => d && d.bot).map(([nom, d]) => `${nom} (${d.botKind})`),
      detecteurs: Object.keys(toutes).length,
      duree_ms: Math.round(performance.now() - debut),
    };
  } catch (e) {
    return { erreur: nomErreur(e) };
  }
}

async function avisFpscanner() {
  const debut = performance.now();
  // fpscanner remplace Error.prepareStackTrace (essai CDP) sans le remettre : on le remet.
  const avant = Object.getOwnPropertyDescriptor(Error, "prepareStackTrace");
  try {
    const { default: Scanner } = await import("../vendor/fpscanner-1.0.8.es.js");
    const fp = await Promise.race([new Scanner().collectFingerprint({ encrypt: false }), attendre(5000)]);
    if (!fp) return { erreur: "pas de réponse en 5 s" };
    const regles = fp.fastBotDetectionDetails || {};
    return {
      robot: fp.fastBotDetection === true,
      detections: Object.entries(regles).filter(([, d]) => d && d.detected).map(([nom, d]) => ({ nom, gravite: d.severity })),
      regles: Object.keys(regles).length,
      fsid: String(fp.fsid || "").slice(0, 240),
      duree_ms: Math.round(performance.now() - debut),
    };
  } catch (e) {
    return { erreur: nomErreur(e) };
  } finally {
    try {
      if (avant) Object.defineProperty(Error, "prepareStackTrace", avant);
      else delete Error.prepareStackTrace;
    } catch (e) { /* rien */ }
  }
}

export async function mesurerAutomatisation() {
  const debut = performance.now();
  // Nos propres contrôles d'abord : les détecteurs libres touchent à la page (iframe, Error).
  const sortie = {
    webdriver: lireWebdriver(),
    traces: essayer(chercherTraces, []),
    cdp: essayer(detecterCDP, { erreur: "contrôle impossible" }),
    chrome_objet: essayer(() => typeof window.chrome),
    focus: essayer(() => document.hasFocus()),
    visibilite: essayer(() => document.visibilityState),
  };
  sortie.webdriver.iframe = webdriverIframe();
  const [worker, peripheriques] = await Promise.all([
    lancerWorker("self.onmessage = () => self.postMessage({ webdriver: navigator.webdriver ?? null });", 1500),
    compterPeripheriques(),
  ]);
  sortie.webdriver.worker = worker && "webdriver" in worker ? worker.webdriver : `erreur : ${(worker && worker.erreur) || "?"}`;
  sortie.peripheriques = peripheriques;
  sortie.botd = await avisBotD();
  sortie.fpscanner = await avisFpscanner();
  sortie.duree_ms = Math.round(performance.now() - debut);
  return sortie;
}

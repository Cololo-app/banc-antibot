/* Groupe « empreinte » : canvas, WebGL, audio, polices, voix, carte graphique vue d'un Worker
 * (critères H5 et H6), dans l'esprit de l'outil Fingerprint de Proxidize.
 *
 * Canvas, WebGL et audio dessinent d'abord des valeurs connues, puis les relisent : un écart
 * veut dire qu'un bruit a été ajouté (verdict « brouille »), même s'il est stable d'une lecture
 * à l'autre, comme le fait Brave. Chaque rendu est fait deux fois dans un contexte neuf : deux
 * résultats différents donnent « instable ». Autres verdicts : « lu », « bloque » (refus du
 * navigateur), « absent » (API manquante).
 */
import { attendre, empreinteTexte, essayer, lancerWorker, nomErreur } from "../outils.js";

// ---------------------------------------------------------------------------------------------
// Canvas
// ---------------------------------------------------------------------------------------------
const COULEURS = [[255, 0, 0], [0, 128, 255], [17, 34, 51], [200, 180, 90]];

function dessinerCanvas() {
  const aplats = document.createElement("canvas");
  aplats.width = 64;
  aplats.height = 16;
  const ctx = aplats.getContext("2d");
  if (!ctx) return null;
  COULEURS.forEach(([r, v, b], i) => {
    ctx.fillStyle = `rgb(${r},${v},${b})`;
    ctx.fillRect(i * 16, 0, 16, 16);
  });
  const px = ctx.getImageData(0, 0, 64, 16).data;
  let ecarts = 0;
  for (let i = 0; i < px.length; i += 4) {
    const [r, v, b] = COULEURS[Math.floor(((i / 4) % 64) / 16)];
    if (px[i] !== r || px[i + 1] !== v || px[i + 2] !== b || px[i + 3] !== 255) ecarts += 1;
  }

  const dessin = document.createElement("canvas");
  dessin.width = 300;
  dessin.height = 80;
  const k = dessin.getContext("2d");
  const degrade = k.createLinearGradient(0, 0, 300, 0);
  degrade.addColorStop(0, "#f60");
  degrade.addColorStop(1, "#069");
  k.fillStyle = degrade;
  k.fillRect(10, 8, 140, 26);
  k.textBaseline = "alphabetic";
  k.fillStyle = "#069";
  k.font = "15px Arial";
  k.fillText("Banc anti-bot, éàç ü 123 😀🇫🇷", 8, 28);
  k.fillStyle = "rgba(102, 204, 0, 0.6)";
  k.font = "18px 'Times New Roman'";
  k.fillText("Cwm fjordbank glyphs vext quiz", 12, 60);
  k.globalCompositeOperation = "multiply";
  for (const [couleur, x] of [["#f2f", 200], ["#2ff", 220], ["#ff2", 210]]) {
    k.fillStyle = couleur;
    k.beginPath();
    k.arc(x, 40, 22, 0, Math.PI * 2, true);
    k.closePath();
    k.fill();
  }
  return { ecarts, rendu: dessin.toDataURL() };
}

async function testerCanvas() {
  try {
    const a = dessinerCanvas();
    const b = dessinerCanvas();
    if (!a || !b) return { verdict: "absent" };
    const base = { ecarts: a.ecarts, hash: await empreinteTexte(a.rendu) };
    if (a.ecarts || b.ecarts) return { ...base, verdict: "brouille" };
    return { ...base, verdict: a.rendu === b.rendu ? "lu" : "instable" };
  } catch (e) {
    return { verdict: "bloque", erreur: nomErreur(e) };
  }
}

// ---------------------------------------------------------------------------------------------
// WebGL et WebGL 2
// ---------------------------------------------------------------------------------------------
const PARAMETRES_GL = ["VERSION", "SHADING_LANGUAGE_VERSION", "MAX_TEXTURE_SIZE", "MAX_CUBE_MAP_TEXTURE_SIZE",
  "MAX_RENDERBUFFER_SIZE", "MAX_VERTEX_ATTRIBS", "MAX_VERTEX_UNIFORM_VECTORS", "MAX_VARYING_VECTORS",
  "MAX_FRAGMENT_UNIFORM_VECTORS", "MAX_VERTEX_TEXTURE_IMAGE_UNITS", "MAX_TEXTURE_IMAGE_UNITS",
  "MAX_COMBINED_TEXTURE_IMAGE_UNITS"];
const ZONES = [[0, 0, [51, 102, 153]], [32, 0, [204, 0, 255]], [0, 32, [0, 153, 51]], [32, 32, [255, 204, 102]]];

const SOMMETS = "attribute vec2 p; varying vec2 v; void main() { v = p; gl_Position = vec4(p, 0.0, 1.0); }";
const FRAGMENTS = `precision highp float; varying vec2 v;
  void main() { gl_FragColor = vec4(fract(sin(v.x * 12.9898 + v.y * 78.233) * 43758.5453), v.y * 0.5 + 0.5, length(v) * 0.7, 1.0); }`;

function compiler(gl, type, source) {
  const s = gl.createShader(type);
  gl.shaderSource(s, source);
  gl.compileShader(s);
  return s;
}

export function carteGraphique(gl) {
  const d = gl.getExtension("WEBGL_debug_renderer_info");
  return {
    vendeur: d ? gl.getParameter(d.UNMASKED_VENDOR_WEBGL) : gl.getParameter(gl.VENDOR),
    carte: d ? gl.getParameter(d.UNMASKED_RENDERER_WEBGL) : gl.getParameter(gl.RENDERER),
  };
}

function dessinerWebGL(type) {
  const c = document.createElement("canvas");
  c.width = 64;
  c.height = 64;
  const gl = c.getContext(type, { preserveDrawingBuffer: true, antialias: false, alpha: false });
  if (!gl) return null;
  try {
    // 1. Quatre aplats connus, relus : un arrondi uniforme du GPU (±1) passe, un bruit non.
    gl.enable(gl.SCISSOR_TEST);
    for (const [x, y, [r, v, b]] of ZONES) {
      gl.scissor(x, y, 32, 32);
      gl.clearColor(r / 255, v / 255, b / 255, 1);
      gl.clear(gl.COLOR_BUFFER_BIT);
    }
    gl.disable(gl.SCISSOR_TEST);
    const px = new Uint8Array(64 * 64 * 4);
    gl.readPixels(0, 0, 64, 64, gl.RGBA, gl.UNSIGNED_BYTE, px);
    let ecarts = 0;
    for (const [x0, y0, attendu] of ZONES) {
      const o0 = (y0 * 64 + x0) * 4;
      const uni = [px[o0], px[o0 + 1], px[o0 + 2]];
      const proche = uni.every((valeur, i) => Math.abs(valeur - attendu[i]) <= 1);
      for (let y = y0; y < y0 + 32; y += 1) {
        for (let x = x0; x < x0 + 32; x += 1) {
          const o = (y * 64 + x) * 4;
          if (!proche || px[o] !== uni[0] || px[o + 1] !== uni[1] || px[o + 2] !== uni[2] || px[o + 3] !== 255) ecarts += 1;
        }
      }
    }
    // 2. Rendu par shader : l'empreinte propre à la carte et à son pilote.
    const programme = gl.createProgram();
    gl.attachShader(programme, compiler(gl, gl.VERTEX_SHADER, SOMMETS));
    gl.attachShader(programme, compiler(gl, gl.FRAGMENT_SHADER, FRAGMENTS));
    gl.linkProgram(programme);
    let rendu = "";
    if (gl.getProgramParameter(programme, gl.LINK_STATUS)) {
      gl.useProgram(programme);
      const tampon = gl.createBuffer();
      gl.bindBuffer(gl.ARRAY_BUFFER, tampon);
      gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 3, -1, -1, 3]), gl.STATIC_DRAW);
      const p = gl.getAttribLocation(programme, "p");
      gl.enableVertexAttribArray(p);
      gl.vertexAttribPointer(p, 2, gl.FLOAT, false, 0, 0);
      gl.drawArrays(gl.TRIANGLES, 0, 3);
      gl.readPixels(0, 0, 64, 64, gl.RGBA, gl.UNSIGNED_BYTE, px);
      rendu = px.join(",");
    } else {
      rendu = `shader refusé : ${gl.getProgramInfoLog(programme)}`;
    }
    const precision = gl.getShaderPrecisionFormat(gl.FRAGMENT_SHADER, gl.HIGH_FLOAT);
    const parametres = {};
    for (const nom of PARAMETRES_GL) parametres[nom] = essayer(() => gl.getParameter(gl[nom]));
    parametres.MAX_VIEWPORT_DIMS = essayer(() => Array.from(gl.getParameter(gl.MAX_VIEWPORT_DIMS)));
    parametres.ANTIALIAS = essayer(() => gl.getContextAttributes().antialias);
    return {
      ecarts, rendu, parametres, ...carteGraphique(gl),
      precision: precision ? [precision.precision, precision.rangeMin, precision.rangeMax] : null,
      extensions: gl.getSupportedExtensions() || [],
    };
  } finally {
    const perte = gl.getExtension("WEBGL_lose_context");
    if (perte) perte.loseContext();                 // les navigateurs limitent le nombre de contextes
  }
}

async function testerWebGL(type) {
  try {
    const a = dessinerWebGL(type);
    const b = dessinerWebGL(type);
    if (!a || !b) return { verdict: "absent" };
    const base = {
      ecarts: a.ecarts, hash: await empreinteTexte(a.rendu), vendeur: a.vendeur, carte: a.carte,
      parametres: a.parametres, precision: a.precision, extensions: a.extensions.length,
      hash_extensions: await empreinteTexte([...a.extensions].sort().join(",")),
    };
    if (a.ecarts || b.ecarts) return { ...base, verdict: "brouille" };
    const pareil = a.rendu === b.rendu && a.carte === b.carte && a.vendeur === b.vendeur;
    return { ...base, verdict: pareil ? "lu" : "instable" };
  } catch (e) {
    return { verdict: "bloque", erreur: nomErreur(e) };
  }
}

// ---------------------------------------------------------------------------------------------
// Audio
// ---------------------------------------------------------------------------------------------
async function rendreAudio() {
  const Contexte = window.OfflineAudioContext || window.webkitOfflineAudioContext;
  if (!Contexte) return null;
  // 1. Un signal connu traverse le moteur audio sans traitement : il doit ressortir intact.
  const n = 4096;
  const ctx = new Contexte(1, n, 44100);
  const tampon = ctx.createBuffer(1, n, 44100);
  const entree = tampon.getChannelData(0);
  for (let i = 0; i < n; i += 1) entree[i] = 0.5 * Math.sin(i / 7) + 0.25 * Math.cos(i / 13);
  const attendu = Float32Array.from(entree);
  const source = ctx.createBufferSource();
  source.buffer = tampon;
  source.connect(ctx.destination);
  source.start();
  const sortie = (await ctx.startRendering()).getChannelData(0);
  let ecart = 0;
  for (let i = 0; i < n; i += 1) ecart = Math.max(ecart, Math.abs(sortie[i] - attendu[i]));
  // 2. Oscillateur et compresseur : l'empreinte audio classique.
  const f = new Contexte(1, 44100, 44100);
  const oscillateur = f.createOscillator();
  oscillateur.type = "triangle";
  oscillateur.frequency.value = 10000;
  const compresseur = f.createDynamicsCompressor();
  compresseur.threshold.value = -50;
  compresseur.knee.value = 40;
  compresseur.ratio.value = 12;
  compresseur.attack.value = 0;
  compresseur.release.value = 0.25;
  oscillateur.connect(compresseur);
  compresseur.connect(f.destination);
  oscillateur.start(0);
  const rendu = (await f.startRendering()).getChannelData(0);
  let somme = 0;
  for (let i = 4500; i < 5000; i += 1) somme += Math.abs(rendu[i]);
  return { ecart, somme, frequence: ctx.sampleRate };
}

async function testerAudio() {
  try {
    const lectures = await Promise.race([(async () => [await rendreAudio(), await rendreAudio()])(), attendre(4000)]);
    if (!lectures) return { verdict: "instable", erreur: "rendu de plus de 4 s" };
    const [a, b] = lectures;
    if (!a) return { verdict: "absent" };
    const base = { ecart: a.ecart, somme: a.somme, frequence: a.frequence, hash: await empreinteTexte(String(a.somme)) };
    if (a.ecart > 1e-6 || b.ecart > 1e-6) return { ...base, verdict: "brouille" };
    return { ...base, verdict: a.somme === b.somme ? "lu" : "instable" };
  } catch (e) {
    return { verdict: "bloque", erreur: nomErreur(e) };
  }
}

// ---------------------------------------------------------------------------------------------
// Polices : présente si un texte change de largeur quand on la demande avant une police générique
// ---------------------------------------------------------------------------------------------
const POLICES = {
  Windows: ["Segoe UI", "Segoe UI Emoji", "Segoe UI Symbol", "Calibri", "Cambria", "Consolas", "Candara",
    "Constantia", "Corbel", "Ebrima", "Gabriola", "Gadugi", "Leelawadee UI", "Malgun Gothic", "Marlett",
    "Microsoft Himalaya", "Microsoft Sans Serif", "MS Gothic", "MV Boli", "Nirmala UI", "SimSun", "Sylfaen",
    "Webdings", "Yu Gothic", "Bahnschrift"],
  macOS: ["Helvetica Neue", "Menlo", "Monaco", "Geneva", "Avenir", "Avenir Next", "Optima", "Futura", "Gill Sans",
    "Hiragino Sans", "PingFang SC", "Apple Color Emoji", "Lucida Grande", "Skia", "Zapfino"],
  Linux: ["DejaVu Sans", "DejaVu Serif", "DejaVu Sans Mono", "Liberation Sans", "Liberation Serif",
    "Liberation Mono", "Ubuntu", "Ubuntu Mono", "Cantarell", "Noto Color Emoji", "FreeSans", "Nimbus Sans",
    "Droid Sans"],
  Communes: ["Arial", "Helvetica", "Times New Roman", "Courier New", "Georgia", "Verdana", "Tahoma",
    "Comic Sans MS", "Trebuchet MS", "Impact"],
};

function detecterPolices() {
  const ctx = document.createElement("canvas").getContext("2d");
  const generiques = ["monospace", "sans-serif", "serif"];
  const mesurer = (famille) => {
    ctx.font = `72px ${famille}`;
    const m = ctx.measureText("mmmmmmmmmmlli WQ@éÀ0123");
    return [m.width, m.actualBoundingBoxAscent, m.actualBoundingBoxDescent].map((x) => Math.round(x * 100)).join("/");
  };
  const bases = generiques.map(mesurer);
  const presentes = {};
  let testees = 0;
  for (const [famille, noms] of Object.entries(POLICES)) {
    presentes[famille] = noms.filter((nom) => generiques.some((g, i) => mesurer(`"${nom}", ${g}`) !== bases[i]));
    testees += noms.length;
  }
  return { presentes, testees };
}

// ---------------------------------------------------------------------------------------------
// Voix de synthèse, et carte graphique vue depuis un Worker
// ---------------------------------------------------------------------------------------------
function lireVoix() {
  return new Promise((resolve) => {
    if (!("speechSynthesis" in window)) {
      resolve({ absente: true, nombre: 0, noms: [] });
      return;
    }
    const synthese = window.speechSynthesis;
    const formater = () => {
      const voix = synthese.getVoices() || [];
      return { nombre: voix.length, noms: voix.slice(0, 60).map((v) => `${v.name} (${v.lang})`) };
    };
    if ((synthese.getVoices() || []).length) {
      resolve(formater());
      return;
    }
    // Chargées en différé : on attend l'événement, au plus 1,2 s.
    let fini = false;
    const finir = () => {
      if (!fini) {
        fini = true;
        resolve(formater());
      }
    };
    synthese.addEventListener("voiceschanged", finir);
    setTimeout(finir, 1200);
  });
}

function lireCarteDansWorker() {
  return lancerWorker(`self.onmessage = () => {
    try {
      const gl = new OffscreenCanvas(16, 16).getContext("webgl");
      if (!gl) { self.postMessage({ absente: true }); return; }
      const d = gl.getExtension("WEBGL_debug_renderer_info");
      self.postMessage({
        vendeur: d ? gl.getParameter(d.UNMASKED_VENDOR_WEBGL) : gl.getParameter(gl.VENDOR),
        carte: d ? gl.getParameter(d.UNMASKED_RENDERER_WEBGL) : gl.getParameter(gl.RENDERER) });
    } catch (e) { self.postMessage({ erreur: String((e && e.name) || e) }); }
  };`, 2500);
}

// ---------------------------------------------------------------------------------------------
export async function mesurerEmpreinte() {
  const [canvas, webgl, webgl2, audio, voix, carteWorker] = await Promise.all([
    testerCanvas(), testerWebGL("webgl"), testerWebGL("webgl2"), testerAudio(),
    lireVoix().catch((e) => ({ erreur: nomErreur(e), nombre: 0, noms: [] })), lireCarteDansWorker(),
  ]);
  const polices = essayer(detecterPolices, { presentes: {}, testees: 0 });
  // Empreinte de l'instantané : mêmes valeurs, même empreinte (change quand l'identité change).
  const instantane = await empreinteTexte(JSON.stringify([canvas.hash, webgl.hash, webgl.carte, webgl.parametres,
    audio.somme, polices.presentes, voix.noms, screen.width, screen.height, window.devicePixelRatio,
    navigator.hardwareConcurrency, navigator.languages]));
  return { canvas, webgl, webgl2, audio, polices, voix, carte_worker: carteWorker, instantane };
}

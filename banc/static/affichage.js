/* Affichage : boîte de synthèse, sections de détail. Les verdicts viennent du serveur. */
import { T0 } from "./outils.js";

const ETATS = { reussi: "RÉUSSI", echec: "ÉCHEC", non_mesure: "NON MESURÉ", en_attente: "EN COURS" };

function element(balise, classe, texte) {
  const e = document.createElement(balise);
  if (classe) e.className = classe;
  if (texte !== undefined) e.textContent = texte;
  return e;
}

export function afficherVerdicts(v) {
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

export function afficherFinal(v, erreur) {
  let ligne = document.getElementById("verdict-final");
  if (!ligne) {
    ligne = element("p", "final");
    ligne.id = "verdict-final";
    document.getElementById("synthese").append(ligne);
  }
  // Durée des contrôles : celle du premier verdict final (les pièges peuvent le mettre à jour ensuite).
  if (!ligne.dataset.duree) {
    const ms = performance.now() - T0;
    ligne.dataset.duree = ms < 1000 ? `${Math.round(ms)} ms` : `${(ms / 1000).toFixed(1).replace(".", ",")} s`;
  }
  const duree = ligne.dataset.duree;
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

export function afficherMesuresSocle(s) {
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

export function remplir(id, texte) {
  const cellule = document.getElementById(id);
  if (cellule) cellule.textContent = texte;
}

export function utc(decalageJs) {
  const minutes = -decalageJs;
  if (minutes === 0) return "UTC";
  const h = Math.floor(Math.abs(minutes) / 60);
  const m = Math.abs(minutes) % 60;
  return `UTC${minutes > 0 ? "+" : "-"}${h}${m ? ":" + String(m).padStart(2, "0") : ""}`;
}

export function afficherFicheIP(fiche, geo) {
  const avis = fiche && fiche.proxycheck;
  if (!avis) {
    remplir("ip-proxycheck", "pas de réponse à temps");
  } else if (!avis.ok) {
    remplir("ip-proxycheck", `indisponible (${avis.erreur})`);
  } else {
    const d = avis.detections || {};
    const oui = (x) => (x ? "oui" : "non");
    remplir("ip-proxycheck",
      `${avis.type || "?"} · ${avis.fournisseur || "?"} · proxy ${oui(d.proxy)}, VPN ${oui(d.vpn)}, ` +
      `Tor ${oui(d.tor)}, hébergeur ${oui(d.hosting)}, anonymiseur ${oui(d.anonymous)} · ` +
      `risque ${d.risk ?? "?"}/100${avis.cache ? " (avis gardé moins de 24 h)" : ""}`);
  }
  if (geo) {
    remplir("ip-fuseau", `${geo.fuseau || "(aucun)"} · décalage ${utc(geo.decalage_min)} · ${geo.date_texte}`);
    remplir("ip-langues", `${(geo.langues || []).join(", ") || "(aucune)"} · navigator.language : ` +
      `${geo.langue || "(aucune)"} · locale Intl : ${geo.intl_locale || "(aucune)"}`);
  }
  const ecart = fiche && fiche.horloge_ecart_ms;
  if (typeof ecart === "number") {
    remplir("ip-horloge", `écart de ${(ecart / 1000).toFixed(1).replace(".", ",")} s avec le serveur ` +
      "(le trajet de la requête compte dedans)");
  }
}

export function texte(x) {
  if (x === null || x === undefined) return "(absent)";
  if (x === true) return "oui";
  if (x === false) return "non";
  if (Array.isArray(x)) return x.join(", ") || "(vide)";
  return String(x);
}

export function afficherIdentite(d) {
  const n = d.navigateur || {};
  const e = d.ecran || {};
  const ch = d.client_hints;
  remplir("id-js", `platform ${texte(n.platform)} · oscpu ${texte(n.oscpu)} · vendor « ${n.vendor ?? ""} » · ` +
    `productSub ${texte(n.product_sub)} · buildID ${texte(n.build_id)}`);
  const m = d.moteur || {};
  const reel = m.gecko === true ? "Gecko" : m.blink === true ? "Blink" : m.webkit === true ? "WebKit" : "inconnu";
  remplir("id-moteur-reel", `${reel} (eval.toString() : ${texte(m.eval_longueur)} caractères)`);
  if (!ch) {
    remplir("id-client-hints", "non pris en charge par ce navigateur (normal pour Firefox et Safari)");
  } else {
    remplir("id-client-hints", `${texte(ch.marques)} · mobile ${texte(ch.mobile)} · ${texte(ch.plateforme)} ` +
      `${texte(ch.version_plateforme)} · ${texte(ch.architecture)} ${texte(ch.bits)} bits` +
      (ch.modele ? ` · modèle ${ch.modele}` : ""));
  }
  remplir("id-ecran", `${e.largeur}×${e.hauteur} · zone utile ${e.largeur_dispo}×${e.hauteur_dispo} · ` +
    `rapport de pixels ${String(e.ratio).replace(".", ",")} · ${e.profondeur} bits · ${texte(e.orientation)}`);
  remplir("id-fenetre", `intérieure ${texte(e.interieur).replace(", ", "×")} · extérieure ` +
    `${texte(e.exterieur).replace(", ", "×")} · position ${texte(e.position)}`);
  const connexion = e.connexion && typeof e.connexion === "object" ? `${e.connexion.type}` : "non exposée";
  remplir("id-materiel", `${texte(n.coeurs)} cœurs · mémoire ${n.memoire == null ? "non exposée" : n.memoire + " Go"} · ` +
    `${texte(n.points_tactiles)} point(s) tactile(s) · pointeur ${e.pointeur_fin ? "fin" : e.pointeur_grossier ? "grossier" : "aucun"} · ` +
    `survol ${texte(e.survol)} · connexion estimée ${connexion}`);
  const p = d.permissions || {};
  remplir("id-permissions", `géolocalisation ${texte(p.geolocation)} · notifications ${texte(p.notifications)} ` +
    `(Notification : ${texte(p.notification)}) · caméra ${texte(p.camera)} · micro ${texte(p.microphone)}`);
  const mg = d.mensonges || {};
  const nb = Array.isArray(mg.mensonges) ? mg.mensonges.length : "?";
  remplir("id-mensonges", `${texte(mg.verifies)} propriétés et fonctions vérifiées · ${nb} anomalie(s)` +
    (nb && nb !== "?" ? ` : ${mg.mensonges.slice(0, 3).join(" ; ")}` : ""));
  const ctx = (c) => (!c ? "absent" : c.erreur ? c.erreur : `UA ${c.ua === n.ua ? "identique" : "DIFFÉRENT"}, ` +
    `${texte(c.coeurs)} cœurs, ${texte(c.langues)}, ${texte(c.fuseau)}`);
  remplir("id-contextes", `iframe : ${ctx(d.iframe)} · Worker : ${ctx(d.worker)}`);
}

const VERDICTS_EMPREINTE = {
  lu: "lu, deux fois à l'identique", brouille: "BROUILLÉ (un bruit a été ajouté)",
  instable: "INSTABLE (deux lectures différentes)", bloque: "BLOQUÉ par le navigateur", absent: "ABSENT",
};

export function afficherEmpreinte(e) {
  const verdict = (v) => (v ? VERDICTS_EMPREINTE[v.verdict] || texte(v.verdict) : "(absent)");
  const court = (h) => (h ? ` · empreinte ${String(h).slice(0, 16)}` : "");
  const p = e.polices || {};
  const presentes = p.presentes || {};
  const nbPolices = Object.values(presentes).reduce((n, l) => n + l.length, 0);
  const vecteurs = [e.canvas, e.webgl, e.audio].filter((v) => v && v.verdict === "lu").length
    + (nbPolices > 0 ? 1 : 0) + (e.voix && e.voix.nombre > 0 ? 1 : 0);
  const alteres = [e.canvas, e.webgl, e.webgl2, e.audio].filter((v) => v && ["brouille", "instable", "bloque"].includes(v.verdict)).length;
  remplir("emp-resume", `${vecteurs} vecteurs sur 5 lus (canvas, WebGL, audio, polices, voix) · ${alteres} altéré(s) ou bloqué(s)`);
  remplir("emp-canvas", `${verdict(e.canvas)}${court(e.canvas && e.canvas.hash)}`);
  const g = e.webgl || {};
  remplir("emp-webgl", `${verdict(g)}${court(g.hash)}`);
  remplir("emp-carte", `${texte(g.carte)} · ${texte(g.vendeur)}`);
  const w = e.carte_worker || {};
  remplir("emp-worker", w.erreur ? w.erreur : w.absente ? "WebGL absent dans le Worker"
    : w.carte === g.carte && w.vendeur === g.vendeur ? "identique à la page" : `DIFFÉRENTE : ${texte(w.carte)}`);
  const g2 = e.webgl2 || {};
  const pr = g2.parametres || g.parametres || {};
  remplir("emp-webgl2", `${verdict(g2)}${court(g2.hash)} · texture max ${texte(pr.MAX_TEXTURE_SIZE)} · ` +
    `${texte(g2.extensions ?? g.extensions)} extensions · ${texte(pr.VERSION)}`);
  const a = e.audio || {};
  remplir("emp-audio", `${verdict(a)}${a.somme ? ` · valeur ${a.somme}` : ""} · ${texte(a.frequence)} Hz`);
  const parOS = Object.entries(presentes).map(([os, l]) => `${os} ${l.length}`).join(", ");
  remplir("emp-polices", `${nbPolices} présentes sur ${texte(p.testees)} testées (${parOS || "aucune"}) : ` +
    `${Object.values(presentes).flat().slice(0, 40).join(", ")}`);
  const v = e.voix || {};
  remplir("emp-voix", v.absente ? "API absente" : `${texte(v.nombre)} voix${v.nombre ? ` : ${(v.noms || []).slice(0, 8).join(", ")}` : ""}`);
  remplir("emp-instantane", texte(e.instantane));
}

export function afficherWebRTC(w, reseau) {
  const r = reseau || {};
  const fiches = r.fiches || {};
  const nommer = (ip) => (fiches[ip] && fiches[ip].operateur ? `${ip} (${fiches[ip].operateur})` : ip);
  if (w.absent) {
    remplir("wr-etat", "WebRTC absent de ce navigateur");
    return;
  }
  const publique = w.publics || {};
  const secondes = (ms) => `${((ms || 0) / 1000).toFixed(1).replace(".", ",")} s`;
  remplir("wr-etat", publique.erreur ? `échec : ${publique.erreur}` : `« ${publique.etat} » en ${secondes(publique.duree_ms)} ` +
    "(STUN de Google et Cloudflare)");
  const candidats = publique.candidats || [];
  const publics = candidats.filter((c) => c.type !== "host");
  remplir("wr-publics", publics.length ? publics.map((c) =>
    `${nommer(c.adresse)}:${c.port} en ${c.protocole.toUpperCase()}, +${c.delai_ms} ms`).join(" ; ")
    : "aucune : aucun serveur STUN public n'a donné d'adresse");
  const locaux = candidats.filter((c) => c.type === "host").map((c) =>
    `${/\.local$/.test(c.adresse || "") ? "masquée (.local)" : `EXPOSÉE : ${c.adresse}`} en ${c.protocole.toUpperCase()}`);
  remplir("wr-locaux", locaux.filter((x, i) => locaux.indexOf(x) === i).join(" ; ") || "aucune");
  const sources = r.sources || [];
  remplir("wr-stun", !r.stun_actif ? "non activé" : sources.length ? sources.map((s) =>
    `UDP reçu de ${nommer(s.ip)}:${s.port} (preuve : ${s.preuve})` +
    (s.machine_du_banc ? ", depuis la machine du banc : chemin direct, sans valeur de preuve" : "")).join(" ; ")
    : "rien reçu de ce navigateur");
  const annoncees = r.annoncees_pour_le_leurre || [];
  remplir("wr-leurre", !annoncees.length ? "pas de réponse reçue de notre serveur" : annoncees.every((a) => a === r.leurre)
    ? `fidèle : notre serveur a répondu l'adresse leurre ${r.leurre}, le navigateur l'annonce telle quelle`
    : `RÉÉCRITE : notre serveur a répondu ${r.leurre}, le navigateur annonce ${annoncees.join(", ")}`);
  const erreurs = [...(publique.erreurs || []), ...((w.notre || {}).erreurs || [])].filter((x) => x.code !== 486);
  remplir("wr-erreurs", erreurs.length ? erreurs.slice(0, 4).map((x) => `${x.serveur || "?"} : ${x.code} ${x.texte}`).join(" ; ") : "aucune");
}

export function afficherDNS(d, resolveurs) {
  remplir("dns-requetes", `${d.reponses} réponses sur ${d.reponses + d.perdues} en ${(d.duree_ms / 1000).toFixed(1).replace(".", ",")} s`);
  const liste = resolveurs || [];
  remplir("dns-resolveurs", liste.length ? liste.slice(0, 8).map((x) =>
    `${x.ip} (${x.operateur || "opérateur inconnu"}${x.pays_code ? `, ${x.pays_code}` : ""})${x.surveillee ? " — CHEZ NOUS" : ""}`).join(" ; ")
    : "aucun vu");
}

export function afficherAutomatisation(a) {
  const w = a.webdriver || {};
  const lu = (x) => (x === null || x === undefined ? "non exposé" : texte(x));
  remplir("auto-webdriver", `page ${lu(w.page)} · iframe ${lu(w.iframe)} · Worker ${lu(w.worker)} · ` +
    (w.dans_prototype ? "propriété d'origine du navigateur" : "PROPRIÉTÉ SUPPRIMÉE du navigateur") +
    (w.propre ? " · REDÉFINIE sur l'objet navigator" : ""));
  const traces = Array.isArray(a.traces) ? a.traces : [];
  remplir("auto-traces", traces.length ? traces.map((t) => `${t.outil} : ${t.nom} (${t.ou})`).join(" ; ")
    : "aucune (Selenium, ChromeDriver, WebDriver, Playwright, Puppeteer, PhantomJS, Nightmare)");
  const c = a.cdp || {};
  remplir("auto-cdp", c.erreur ? c.erreur : (c.pile || c.getter)
    ? `LU par un programme (${[c.pile && "pile mise en forme", c.getter && "objet inspecté"].filter(Boolean).join(", ")}) : ` +
      "protocole de pilotage actif, ou outils de développement ouverts"
    : "personne ne lit le journal de la console (ni protocole de pilotage, ni outils de développement)");
  const p = a.peripheriques;
  const peripheriques = p && typeof p === "object"
    ? `${p.hautparleurs} haut-parleur(s), ${p.micros} micro(s), ${p.cameras} caméra(s)` : texte(p);
  remplir("auto-affichage", `window.chrome : ${texte(a.chrome_objet)} · page au premier plan : ${texte(a.focus)} · ` +
    `visibilité : ${texte(a.visibilite)} · périphériques : ${peripheriques}`);
  const b = a.botd || {};
  remplir("auto-botd", b.erreur ? `erreur : ${b.erreur}` : `${b.robot ? `ROBOT « ${b.type} »` : "pas un robot"} · ` +
    `${texte(b.detecteurs)} détecteurs${(b.detections || []).length ? ` : ${b.detections.join(", ")}` : ""} · ${texte(b.duree_ms)} ms`);
  const f = a.fpscanner || {};
  remplir("auto-fpscanner", f.erreur ? `erreur : ${f.erreur}` : `${f.robot ? "ROBOT" : "pas un robot"} · ${texte(f.regles)} règles` +
    `${(f.detections || []).length ? ` : ${f.detections.map((d) => `${d.nom} (${d.gravite})`).join(", ")}` : ""} · ` +
    `${texte(f.duree_ms)} ms · fsid ${String(f.fsid || "?").slice(0, 48)}…`);
}

export function afficherPieges(traces) {
  const liste = Array.isArray(traces) ? traces : [];
  const outils = liste.filter((t) => t.outil);
  const anonymes = liste.filter((t) => !t.outil);
  const morceaux = outils.map((t) => `${t.outil.toUpperCase()} : ${t.appel}${t.extrait ? ` (${t.extrait})` : ""}`);
  if (anonymes.length) {
    morceaux.push(`pour information, appel par un script sans adresse (console, extension ou outil) : ${anonymes.map((t) => t.appel).join(", ")}`);
  }
  remplir("auto-pieges", morceaux.join(" ; ") || "aucun pour l'instant");
}

const RESSOURCES = [
  ["res-style", "style.css", "style"], ["res-image", "image.png", "image"],
  ["res-police", "police.woff", "font"], ["res-favicon", "favicon.svg", "image"],
];

export function afficherRessources(r) {
  const vues = r && typeof r === "object" ? r : {};
  for (const [id, nom, attendue] of RESSOURCES) {
    const x = vues[nom];
    if (!x) {
      remplir(id, nom === "favicon.svg" ? "pas encore demandée" : "NON CHARGÉE");
      continue;
    }
    const dest = x.dest ? `Sec-Fetch-Dest ${x.dest}${x.dest === attendue ? "" : ` (ATTENDU : ${attendue})`}` : "sans en-têtes Sec-Fetch";
    remplir(id, `chargée ${x.ms} ms après la page · ${dest}` +
      (x.ua_identique === false ? " · AUTRE User-Agent" : "") + (x.autre_ip ? ` · AUTRE IP : ${x.ip}` : "") +
      (x.nombre > 1 ? ` · ${x.nombre} fois` : ""));
  }
}

// ---------------------------------------------------------------------------------------
// Comportement (C1 à C5) : chiffres et trajectoire de la souris, en direct
// ---------------------------------------------------------------------------------------
const virgule = (x, n = 0) => (x === null || x === undefined ? "?" : Number(x).toFixed(n).replace(".", ","));
const CAUSES = { molette: "molette", clavier: "clavier", souris: "souris", toucher: "toucher", redimension: "fenêtre redimensionnée" };

function medianeDe(valeurs) {
  const v = (valeurs || []).filter((x) => typeof x === "number").sort((a, b) => a - b);
  if (!v.length) return null;
  const m = Math.floor(v.length / 2);
  return v.length % 2 ? v[m] : (v[m - 1] + v[m]) / 2;
}

function dessinerTrajectoire(r) {
  const svg = document.getElementById("trajectoire");
  if (!svg) return;
  const [l, h] = r.fenetre || [1280, 720];
  const ns = "http://www.w3.org/2000/svg";
  svg.setAttribute("viewBox", `0 0 ${l} ${h}`);
  svg.replaceChildren();
  const trace = (r.souris && r.souris.trace) || [];
  let trait = [];
  const tracer = () => {
    if (trait.length > 1) {
      const ligne = document.createElementNS(ns, "polyline");
      ligne.setAttribute("points", trait.map(([x, y]) => `${x},${y}`).join(" "));
      ligne.setAttribute("class", "trajet");
      svg.append(ligne);
    }
    trait = [];
  };
  for (let i = 0; i < trace.length; i += 1) {
    if (i && trace[i][2] - trace[i - 1][2] > 250) tracer();
    trait.push(trace[i]);
  }
  tracer();
  for (const s of (r.souris && r.souris.sauts) || []) {
    const ligne = document.createElementNS(ns, "line");
    [["x1", s.de[0]], ["y1", s.de[1]], ["x2", s.a[0]], ["y2", s.a[1]]].forEach(([a, v]) => ligne.setAttribute(a, v));
    ligne.setAttribute("class", "saut");
    svg.append(ligne);
  }
  for (const c of r.clics || []) {
    if (c.clavier) continue;
    const rond = document.createElementNS(ns, "circle");
    [["cx", c.x], ["cy", c.y], ["r", 9]].forEach(([a, v]) => rond.setAttribute(a, v));
    rond.setAttribute("class", "clic");
    svg.append(rond);
  }
}

export function afficherComportement(r) {
  const vue = r.visibilite || {};
  const f = r.focus || {};
  remplir("comp-vue", `${vue.a_ete_visible ? "visible" : "JAMAIS VISIBLE"} (au chargement : ${vue.initiale}) · ` +
    `${f.a_eu_focus ? "au premier plan" : "JAMAIS AU PREMIER PLAN"} (focus gagné ${f.gains} fois, perdu ${f.pertes} fois)` +
    (vue.cachee_ms ? ` · cachée ${virgule(vue.cachee_ms / 1000, 1)} s` : "") +
    (r.pendant_cachee ? ` · ${r.pendant_cachee} ÉVÉNEMENT(S) PENDANT QUE LA PAGE ÉTAIT CACHÉE` : ""));
  const s = r.souris || {};
  const traits = s.traits || [];
  const juges = traits.filter((t) => t.n >= 8 && t.corde >= 150);
  remplir("comp-souris", !s.points ? "aucun mouvement pour l'instant" : `${s.points} positions en ${traits.length} trajet(s) · ` +
    (juges.length ? `rectitude médiane ${virgule(medianeDe(juges.map((t) => t.rectitude)), 3)} (1 = ligne droite) · ` +
      `variation de vitesse ${virgule(medianeDe(juges.map((t) => t.cv_vitesse)), 2)} · ` +
      `écart à la ligne droite ${virgule(medianeDe(juges.map((t) => t.ecart_max)), 1)} px · ` : "trajets trop courts pour juger leur forme · ") +
    `${(s.sauts || []).length ? `${s.sauts.length} SAUT(S) DU CURSEUR` : "aucun saut"} · ` +
    `jusqu'à ${s.coalesces_max} position(s) par image · movementX/Y nuls ${s.mouvement_nul}/${s.mouvement_total}`);
  const d = r.defilement || {};
  const causes = Object.entries(d.causes || {}).map(([c, n]) => `${CAUSES[c] || c} ${n}`).join(", ");
  const m = d.molette || {};
  remplir("comp-defilement", !d.evenements ? "aucun pour l'instant" : `${d.evenements} défilement(s) en ${d.gestes} geste(s) · ` +
    `causes : ${causes || "aucune"}${d.script ? ` · ${d.script} PAR SCRIPT (aucune molette, touche ni souris)` : ""}` +
    (m.n ? ` · molette : ${m.n} cran(s), deltas ${(m.exemples || []).slice(0, 5).join(" ; ")}` : "") +
    (d.ajustements ? ` · ${d.ajustements} recalage(s) par le navigateur` : ""));
  const clics = r.clics || [];
  remplir("comp-clics", !clics.length ? "aucun pour l'instant" : clics.slice(-4).map((c) => (c.clavier ? `clavier sur ${c.cible}`
    : `${c.cible || "?"} : appui ${virgule(c.duree_ms)} ms, ${c.mouvements_avant ?? "?"} position(s) dans les 1,5 s avant, ` +
      `à ${virgule(c.ecart_curseur, 1)} px du curseur, ${c.centre_ecart ? `à (${virgule(c.centre_ecart[0], 1)} ; ${virgule(c.centre_ecart[1], 1)}) px du centre` : ""}`)).join(" · "));
  const fr = r.frappe || {};
  remplir("comp-frappe", !fr.touches && !fr.insertions_sans_touche && !fr.colles ? "aucune pour l'instant (champ d'essai facultatif)"
    : `${fr.touches} touche(s) · appui médian ${virgule(medianeDe(fr.appuis_ms))} ms · intervalle médian ` +
      `${virgule(medianeDe(fr.intervalles_ms))} ms` + (fr.insertions_sans_touche ? ` · ${fr.insertions_sans_touche} INSERTION(S) SANS TOUCHE` : "") +
      (fr.colles ? ` · ${fr.colles} collage(s)` : ""));
  const nf = Object.entries(r.non_fiables || {});
  remplir("comp-fabriques", nf.length ? nf.map(([t, n]) => `${t} ×${n}`).join(", ") + " (isTrusted faux)" : "aucun (tous les événements viennent du navigateur)");
  dessinerTrajectoire(r);
}

// ---------------------------------------------------------------------------------------
// Réseau (A11, A12, H11) : TLS vu par Cloudflare, SYN TCP et latences vus par proxydetect
// ---------------------------------------------------------------------------------------
export function afficherReseau(r) {
  const tr = r.trace || {};
  remplir("net-tls", tr.erreur ? `trace de Cloudflare illisible : ${tr.erreur}` : `${texte(tr.tls)} · ${texte(tr.http)} · ` +
    `échange de clés ${texte(tr.kex)}${/MLKEM|Kyber/i.test(tr.kex || "") ? " (hybride post-quantique)" : ""} · ` +
    `SNI ${tr.sni === "encrypted" ? "chiffré (ECH)" : texte(tr.sni)} · vu par Cloudflare (${texte(tr.colo)}) depuis ${texte(tr.ip)}`);
  const pd = r.proxydetect || {};
  if (pd.erreur) {
    ["net-tcp", "net-latences", "net-avis"].forEach((id) => remplir(id, `proxydetect.live injoignable : ${pd.erreur}`));
    return;
  }
  const t = pd.tests || {};
  const syn = (t.tcpip_fp && t.tcpip_fp.info) || {};
  const scores = Object.entries(syn.avg_score_os_class || {}).sort((a, b) => b[1] - a[1])
    .map(([os, s]) => `${os} ${virgule(s, 1)}`).join(", ");
  const fp = syn.fp || {};
  remplir("net-tcp", !t.tcpip_fp ? "pas de mesure" : `ressemble à ${texte(syn.tcpIpHighestOs)} (${scores}) · annoncé : ` +
    `${texte(syn.userAgentOs)} · probabilité de relais ${virgule(syn.relayProbability, 3)}` +
    (fp.ttl ? ` · TTL ${fp.ttl}, fenêtre ${fp.fenetre}, options ${fp.options}` : ""));
  const tls = (t.tls_rtt && t.tls_rtt.info) || {};
  const h2 = (t.h2_ping && t.h2_ping.info) || {};
  const verdict = (v) => ({ direct: "direct", suspicious: "douteux", proxy: "RELAIS" }[v] || texte(v));
  remplir("net-latences", `aller-retour TCP ${virgule(tls.tcpRtt ?? h2.tcpRtt, 1)} ms · poignée de main TLS ` +
    `${virgule(tls.tlsMs, 1)} ms (${verdict(tls.verdict)}) · PING HTTP/2 ${virgule(h2.h2Med, 1)} ms, rapport ` +
    `${virgule(h2.ratio, 2)} pour un seuil de ${virgule(h2.threshold, 1)} (${verdict(h2.verdict)})`);
  remplir("net-avis", `${pd.proxy ? pd.proxy.avis : "?"} · ${pd.vpn ? pd.vpn.avis : "?"} · adresse vue : ${texte(pd.ip)}` +
    (pd.client && pd.client.menaces && pd.client.menaces.length ? ` · menaces : ${pd.client.menaces.join(", ")}` : ""));
}

// ---------------------------------------------------------------------------------------
// Avis extérieurs (E1, E2) : Turnstile et reCAPTCHA, vérifiés par le serveur
// ---------------------------------------------------------------------------------------
const CODES_TURNSTILE = { 3: "le défi a échoué dans le navigateur", 6: "défi refusé : comportement jugé non humain",
  110500: "navigateur non pris en charge", 110510: "navigateur non pris en charge", 110600: "défi trop long",
  110620: "interaction trop longue", 110200: "nom d'hôte non autorisé pour cette clé", 110100: "clé de site invalide" };

function lireCodeTurnstile(code) {
  const n = Number(code);
  return CODES_TURNSTILE[n] || CODES_TURNSTILE[Math.floor(n / 100000)] || "erreur";
}

export function afficherAvis(client, serveur) {
  const c = client || {};
  const s = serveur || {};
  const secondes = (a, b) => (typeof a === "number" && typeof b === "number" ? `${virgule((b - a) / 1000, 1)} s` : "?");
  const t = c.turnstile;
  const vt = s.turnstile;
  remplir("ext-turnstile", !t ? "non configuré (clés absentes)" : [
    t.interactif ? "DÉFI INTERACTIF EXIGÉ (case à cocher)" : "sans défi interactif",
    t.code ? `code ${t.code} : ${lireCodeTurnstile(t.code)}` : t.erreur || null,
    `réponse en ${secondes(t.debut_ms, t.fin_ms)}`,
    !vt ? null : !vt.ok ? `vérification impossible (${vt.erreur})` : vt.succes
      ? `jeton validé par Cloudflare${vt.essai ? " (clés d'essai)" : ""}` : `jeton REFUSÉ par Cloudflare (${(vt.codes || []).join(", ")})`,
  ].filter(Boolean).join(" · "));
  const r = c.recaptcha;
  const vr = s.recaptcha;
  remplir("ext-recaptcha", !r ? "non configuré (clés absentes)" : r.erreur ? `pas de jeton : ${r.erreur}` : [
    `jeton obtenu en ${secondes(r.debut_ms, r.fin_ms)}`,
    !vr ? "vérification en cours" : !vr.ok ? `vérification impossible (${vr.erreur})` : vr.succes
      ? `score ${virgule(vr.score, 1)} sur 1 (action ${texte(vr.action)})${vr.quota ? " · QUOTA GRATUIT DÉPASSÉ : score sans valeur" : ""}`
      : `jeton REFUSÉ par Google (${(vr.codes || []).join(", ")})`,
  ].join(" · "));
}

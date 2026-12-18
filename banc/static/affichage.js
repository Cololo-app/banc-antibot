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

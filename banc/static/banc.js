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
  // Groupe « geo » : fuseau, décalage, horloge, langues (critères A3 et A4)
  // ---------------------------------------------------------------------------------------
  function mesurerGeo() {
    let fuseau = null;
    let locale = null;
    try {
      const options = Intl.DateTimeFormat().resolvedOptions();
      fuseau = options.timeZone || null;
      locale = options.locale || null;
    } catch (e) { /* Intl absent : le serveur le verra */ }
    return {
      fuseau,
      decalage_min: new Date().getTimezoneOffset(),
      intl_locale: locale,
      langue: navigator.language || null,
      langues: Array.from(navigator.languages || []).slice(0, 20),
      date_texte: String(new Date()).slice(0, 120),
      horloge_ms: Date.now(),          // en dernier : le serveur mesure l'écart à la réception
    };
  }

  // ---------------------------------------------------------------------------------------
  // Groupe « identite » : navigateur, moteur réel, Client Hints, écran, matériel, permissions,
  // mensonges, iframe et Worker (critères H2, H3, H4). Chaque lecture est protégée : une
  // erreur devient une valeur « erreur : … » que le serveur voit, sans arrêter le reste.
  // ---------------------------------------------------------------------------------------
  function essayer(f, defaut = null) {
    try {
      const v = f();
      return v === undefined ? defaut : v;
    } catch (e) {
      return `erreur : ${nomErreur(e)}`;
    }
  }

  const attendre = (ms) => new Promise((resolve) => setTimeout(() => resolve(null), ms));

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
    const code = `self.onmessage = () => {
      let fuseau = null;
      try { fuseau = Intl.DateTimeFormat().resolvedOptions().timeZone; } catch (e) {}
      self.postMessage({ ua: navigator.userAgent, platform: navigator.platform,
        langues: Array.from(navigator.languages || []), coeurs: navigator.hardwareConcurrency,
        memoire: navigator.deviceMemory ?? null, fuseau,
        ch_plateforme: navigator.userAgentData ? navigator.userAgentData.platform : null });
    };`;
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
        setTimeout(() => finir({ erreur: "pas de réponse du Worker en 2 s" }), 2000);
      } catch (e) {
        finir({ erreur: `Worker impossible (${nomErreur(e)})` });
      }
    });
  }

  async function mesurerIdentite() {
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

  function remplir(id, texte) {
    const cellule = document.getElementById(id);
    if (cellule) cellule.textContent = texte;
  }

  function utc(decalageJs) {
    const minutes = -decalageJs;
    if (minutes === 0) return "UTC";
    const h = Math.floor(Math.abs(minutes) / 60);
    const m = Math.abs(minutes) % 60;
    return `UTC${minutes > 0 ? "+" : "-"}${h}${m ? ":" + String(m).padStart(2, "0") : ""}`;
  }

  function afficherFicheIP(fiche, geo) {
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

  function texte(x) {
    if (x === null || x === undefined) return "(absent)";
    if (x === true) return "oui";
    if (x === false) return "non";
    if (Array.isArray(x)) return x.join(", ") || "(vide)";
    return String(x);
  }

  function afficherIdentite(d) {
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

  // ---------------------------------------------------------------------------------------
  // Déroulé : un envoi par groupe de mesures, le dernier marqué « fin »
  // ---------------------------------------------------------------------------------------
  async function principal() {
    try {
      const socle = await mesurerSocle();
      afficherMesuresSocle(socle);
      let v = await envoyer("socle", socle);
      afficherVerdicts(v);
      const identite = await mesurerIdentite();
      try { afficherIdentite(identite); } catch (e) { /* l'affichage ne doit pas bloquer l'envoi */ }
      v = await envoyer("identite", identite);
      afficherVerdicts(v);
      const geo = mesurerGeo();
      v = await envoyer("geo", geo, true);
      afficherVerdicts(v);
      afficherFicheIP(v.fiche_ip, geo);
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

/* Groupe « reseau » : TLS, HTTP et TCP de la connexion du navigateur (critères A11, A12, H11).
 *
 * Notre serveur est derrière Cloudflare : il ne voit ni le TLS ni le TCP du visiteur. Deux
 * témoins les voient à sa place, sans clé et sans rien ouvrir chez nous :
 * - la trace de Cloudflare sur notre propre domaine (/cdn-cgi/trace) : version TLS, échange de
 *   clés, HTTP/2 ou 3, SNI chiffré ou non, telle que Cloudflare a reçu cette requête ;
 * - le test passif de proxydetect.live (incolumitas, même auteur), appelé par le navigateur :
 *   empreinte du SYN TCP comparée au système annoncé (Zardaxt), et deux tests de relais par les
 *   latences (poignée de main TLS contre TCP, PING HTTP/2 contre TCP).
 */
const PROXYDETECT = "https://engine.proxydetect.live/nojs?json=1";

function avecDelai(promesse, ms) {
  return Promise.race([promesse, new Promise((_, refuser) => setTimeout(() => refuser(new Error(`pas de réponse en ${ms / 1000} s`)), ms))]);
}

async function lireTrace() {
  const debut = performance.now();
  const r = await avecDelai(fetch("/cdn-cgi/trace", { cache: "no-store", credentials: "omit" }), 4000);
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  const champs = {};
  for (const ligne of (await r.text()).split("\n")) {
    const i = ligne.indexOf("=");
    if (i > 0) champs[ligne.slice(0, i)] = ligne.slice(i + 1).trim().slice(0, 200);
  }
  const garder = ["ip", "http", "tls", "kex", "sni", "colo", "loc", "warp", "gateway", "uag", "visit_scheme"];
  return { ...Object.fromEntries(garder.filter((k) => k in champs).map((k) => [k, champs[k]])), duree_ms: Math.round(performance.now() - debut) };
}

// On garde les verdicts et les mesures, sans les descriptions en HTML ni tout le paquet SYN.
function resumerProxydetect(d) {
  const tests = {};
  for (const [nom, t] of Object.entries(d.tests || {})) {
    if (!t || typeof t !== "object") continue;
    const info = t.info && typeof t.info === "object" ? { ...t.info } : null;
    if (info && info.fp && typeof info.fp === "object") {
      const fp = info.fp;
      info.fp = { ttl: fp.ip_ttl, fenetre: fp.tcp_window_size, options: fp.tcp_options, mss: fp.tcp_mss,
        echelle: fp.tcp_window_scaling, df: fp.ip_df, id: fp.ip_id, drapeaux: fp.tcp_flags, longueur: fp.ip_total_length };
    }
    tests[nom] = { is_proxy: t.is_proxy ?? null, is_vpn: t.is_vpn ?? null, info };
  }
  return {
    ip: d.ip ?? null, fini: d.finished === true, en_attente: d.pending || [], tests,
    proxy: d.proxy ? { est: d.proxy.isProxy, score: d.proxy.score, avis: d.proxy.informal } : null,
    vpn: d.vpn ? { est: d.vpn.isVpn, score: d.vpn.score, avis: d.vpn.informal } : null,
    client: d.client ? { menaces: (d.client.threats || []).slice(0, 10) } : null,
    ipapi: d.ipapi ? { asn: d.ipapi.asn, org: d.ipapi.org, type: d.ipapi.type } : null,
    version: d.meta ? d.meta.version : null,
  };
}

async function lireProxydetect() {
  const debut = performance.now();
  const r = await avecDelai(fetch(PROXYDETECT, { cache: "no-store", credentials: "omit", mode: "cors" }), 9000);
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  return { ...resumerProxydetect(await r.json()), duree_ms: Math.round(performance.now() - debut) };
}

export async function mesurerReseau() {
  const [trace, proxydetect] = await Promise.allSettled([lireTrace(), lireProxydetect()]);
  const erreur = (x) => String((x.reason && (x.reason.message || x.reason.name)) || x.reason).slice(0, 80);
  return {
    trace: trace.status === "fulfilled" ? trace.value : { erreur: erreur(trace) },
    proxydetect: proxydetect.status === "fulfilled" ? proxydetect.value : { erreur: erreur(proxydetect) },
  };
}

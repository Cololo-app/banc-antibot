/* Groupe « dns » : qui résout les noms de domaine de ce navigateur ? (critères A9, A10 et A6)
 *
 * Méthode d'ipleak.net, sans clé : des noms jamais vus (40 caractères au hasard, puis un numéro)
 * obligent le résolveur du visiteur à interroger leurs serveurs, qui notent son adresse et la
 * rendent en JSON. Elle apparaît parfois avec quelques secondes de retard (constaté avec le DNS
 * de Google) : on redemande jusqu'à voir un résolveur, 8 s au plus.
 */
const ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789";

export async function mesurerDNS() {
  const debut = performance.now();
  const session = Array.from(crypto.getRandomValues(new Uint8Array(40))).map((o) => ALPHABET[o % 36]).join("");
  const resolveurs = {};
  let reponses = 0;
  let perdues = 0;
  const interroger = async (n) => {
    const controle = new AbortController();
    const minuterie = setTimeout(() => controle.abort(), 4000);
    try {
      const r = await fetch(`https://${session}-${n}.ipleak.net/dnsdetection/`, {
        cache: "no-store", credentials: "omit", referrerPolicy: "no-referrer", signal: controle.signal,
      });
      const d = await r.json();
      reponses += 1;
      for (const [ip, nombre] of Object.entries((d && d.ip) || {})) {
        resolveurs[ip] = Math.max(resolveurs[ip] || 0, Number(nombre) || 1);
      }
    } catch (e) {
      perdues += 1;                      // une requête perdue ne fausse pas les autres
    } finally {
      clearTimeout(minuterie);
    }
  };
  let n = 0;
  const serie = (combien) => Promise.all(Array.from({ length: combien }, () => interroger((n += 1))));
  await serie(4);
  await serie(4);
  let vu = 0;
  while (performance.now() - debut < 8000) {
    if (Object.keys(resolveurs).length && !vu) vu = performance.now();
    if (vu && performance.now() - vu > 1200) break;           // un peu plus de temps pour les voir tous
    await new Promise((resolve) => setTimeout(resolve, 700));
    await serie(2);
  }
  return { session: session.slice(0, 8), resolveurs, reponses, perdues, duree_ms: Math.round(performance.now() - debut) };
}

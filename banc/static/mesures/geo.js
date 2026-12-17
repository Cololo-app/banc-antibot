/* Groupe « geo » : fuseau, décalage, horloge, langues (critères A3 et A4). */

export function mesurerGeo() {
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

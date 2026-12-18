# Banc anti-bot : plan en lots (validé par Bastien le 17/12/2026)

> **Avancement** : lots 1 à 5 en ligne le 17/12 (A1 à A10, H1 à H6), lots 6 à 9 le 18/12 (H7 à
> H11, C1 à C5, A11, A12, E1, E2 ; clés Turnstile et reCAPTCHA créées par Bastien le 18/12). Lot 10
> (passage du matin à 6 h, alerte Discord) : minuteur `banc-antibot-matin.timer` installé le 18/12
> avec l'accord de Bastien, premier passage le 19/12 à 6 h ; webhook Discord fourni par Bastien le
> 18/12, message d'essai reçu (HTTP 204). Le service TCP d'incolumitas s'appelle désormais proxydetect.live (même
> auteur) : son test passif sans clé sert à A11 et A12.
> Recette du 18/12 (lot 9) : 11 contrôles OK, 1 à surveiller (le MCP), 0 en échec. Depuis la mise en
> ligne de la molette (MCP, 18/12 09:37), **le MCP Camoucat n'est plus repéré que par A12** : PING
> HTTP/2 trop lent face au TCP, le relais hub → Pi se voit (voir « Constats »).
> Au lot 6, quatre indices de navigateur sans affichage sont passés dans H8, pour ne compter
> qu'une fois : écran 800×600, fenêtre nulle et notifications incohérentes (avant dans H4),
> carte graphique logicielle ou virtuelle (avant dans H6).

## Constats (mesurés sur le vrai système)

| Date | Navigateur | Constat |
|---|---|---|
| 17/12 | MCP Camoucat (modem Free 1) | Anonymat 6/6 : IP Free Mobile « Wireless », ni proxy ni VPN, Saint-Raphaël, Europe/Paris, horloge à 0,1 s, langues fr-FR et fr cohérentes. |
| 17/12 | MCP Camoucat | H2 et H3 réussis : Firefox 159 cohérent (moteur réel Gecko, oscpu, pas de Client Hints), aucun mensonge, iframe et Worker identiques à la page. |
| 17/12 | MCP Camoucat | **H4 en échec : géolocalisation déjà autorisée** sur un site qui ne l'a jamais demandée. Cause : Camoucat règle `permissions.default.geo = 1` quand il simule la position (`camoucore/camoucat/utils.py`, vers la ligne 1990). Correction possible côté MCP : `permissions.default.geo = 0` dans ses préférences Firefox (Camoucat garde le réglage de l'appelant). |
| 17/12 | MCP Camoucat, corrigé | **H4 réussi** (passage 20261217-211619-367e09) : `permissions.default.geo = 0` côté MCP (commit b2aec8c), la permission vaut « prompt » comme au premier passage d'un vrai Firefox. Verdict « Passe pour un humain », 12 critères sur 12. Trace restante, visible seulement d'un site qui demande la position : elle est donnée en 8 à 16 ms, sans invite, avec une précision de 0,8 m, invraisemblable pour un PC. |
| 17/12 | MCP Camoucat | **H5 et H6 réussis** : canvas, WebGL, WebGL 2 et audio sans aucun bruit (valeur audio 35,7499720938…, celle d'un Firefox) ; 25 polices Windows sur 25 et aucune de Linux ; carte Intel HD Graphics en Direct3D11, identique dans un Worker ; 4 voix Microsoft. À surveiller, sans échec : une voix tchèque (« Microsoft Jakub ») parmi les voix françaises, peu courante sur un Windows français. |
| 17/12 | MCP Camoucat | **WebRTC réussi (A7, A8)** : adresse publique = IP du modem, trouvée en 222 ms par les STUN de Google et Cloudflare ; Camoucat annonce notre adresse leurre telle quelle, il ne réécrit donc pas ses adresses. |
| 17/12 | MCP Camoucat | A9 réussi (rien ne passe par nos résolveurs) mais **A10 en échec** : DNS de Google (172.253.12.19), car le 3proxy du Pi résout par 8.8.8.8. Correction côté Master Proxy : donner aux proxys le DNS de Free, par le réglage « DNS » du dashboard. |
| 17/12 | Banc, notre STUN | Le premier passage du MCP après l'ouverture du port montrait l'UDP partant du hub : fausse fuite, car notre serveur tourne sur la machine du bot, et Camoucat joint ses propres adresses en direct. Corrigé : STUN publics et nôtre interrogés à part, paquets locaux sans valeur de preuve, adresse leurre contre la réécriture. |
| 17/12 | Chrome du hub, bruit injecté | Contrôle du banc : un bruit stable sur le canvas et l'audio (façon Brave) est vu « brouillé » par H5, les fonctions réécrites par H3, une fausse carte NVIDIA par H6 (impossible sous Linux, contredite par le vendeur, absente du Worker). |
| 17/12 | Chrome du hub sans fenêtre | Repéré : « HeadlessChrome » dans le User-Agent (H2), Accept-Language `fr-FR,fr` mais `navigator.languages` = `fr-FR` (A4), fenêtre extérieure = page (pas d'onglets ni de barre d'adresse : indice pour le lot 6), carte graphique logicielle SwiftShader (H6). Aucun mensonge (H3), aucun bruit (H5). |
| 18/12 | MCP Camoucat (modem Free 1, IP 37.167.39.82) | **Passe pour un humain, 20 critères sur 20** (passage 20261218-081008-268f76). H7 à H10 réussis : webdriver faux dans la page, l'iframe et le Worker, aucune trace d'outil, journal de la console lu par personne, BotD et fpscanner « pas un robot », les 4 ressources témoins chargées par le moteur avec les bons en-têtes (favicon 1 s après la page). Le MCP lit la page depuis un monde isolé : les pièges ne voient rien. |
| 18/12 | MCP Camoucat | **A10 réussi**, deux passages (08:10 et 08:13, 20261218-081300-dd8118) : 6 à 7 résolveurs de Free SAS (213.36.16.x et 213.36.17.x, AS12322) pour une IP Free Mobile (AS51207), couple reconnu par la règle comme le même opérateur. Depuis le 18/12 à 07:49, avec l'accord de Bastien, les proxys des 4 modems résolvent par le DNS de l'opérateur (réglage dns = 192.168.1.1, relayé par le modem ; session Master Proxy). DB-IP range aussi les résolveurs du modem Orange (90.84.9.38, 193.252.68.251) dans AS3215 « Orange S.A. ». |
| 18/12 | Chrome du hub (Playwright, sans fenêtre, puis avec fenêtre sous Xvfb) | Repéré par H7 (webdriver ; journal lu par le protocole CDP ; un `page.evaluate` vu par les pièges : « UtilityScript.evaluate »), H8 (fenêtre = page quand il n'a pas de fenêtre ; carte SwiftShader dans les deux cas) et H9 (BotD « headless_chrome » ; fpscanner hasWebdriver, hasCDP…). Il charge ses 4 ressources, favicon comprise : H10 réussi. |
| 18/12 | Chrome lancé à la main sur le hub (Xvfb, sans pilotage) | Contrôle du banc : H7 et H10 réussis, aucune fausse alerte ; seuls H8 et H9 (fpscanner, gravité basse) tombent sur la carte logicielle SwiftShader d'un serveur sans GPU. |
| 18/12 | Firefox de Playwright (Juggler) | webdriver vrai même lancé à la main (version modifiée pour l'automatisation), aucun plugin PDF ; journal de la console non lu ; un `page.evaluate` laisse « debugger eval code line 311 > eval » dans la pile, reconnu par les pièges. Firefox charge les 4 ressources avec les bons en-têtes (favicon : `Sec-Fetch-Dest: image`). |
| 18/12 | MCP Camoucat (modem Free 1, IP 37.167.39.82) | **C3 en échec, seul critère sur 24 mesurés** (passage 20261218-084254-e42403) : 10 défilements par `window.scrollTo` (de 0 à 5292 px par pas de 80 % d'écran, puis 6140, puis retour en haut), sans molette ni touche. Le bot lit lui-même le verdict mis à jour : « Repérable comme robot : 1 critère en échec (C3) ». Correction côté MCP : défiler à la molette (`page.mouse.wheel`, crans d'environ 100 px à intervalles irréguliers) ou au clavier, au lieu de `window.scrollTo` (`engine._scroll_page`, retour en haut `_HAUT_DE_PAGE_JS`, `screenshots.py`). |
| 18/12 | MCP Camoucat | C1, C2 et C4 réussis : page visible et au premier plan ; son unique trajet de souris (curseur « humain » de Camoufox : 55 positions en 985 ms, courbe, rectitude 0,894, vitesse très variable, jusqu'à 2 positions par image) passe pour humain ; événements authentiques. C5 non mesuré : il ne tape rien. |
| 18/12 | Chrome du hub et robot Playwright (Chrome, Firefox) | Repérés sur C2 à C5 : curseur téléporté (`mouse.move` d'un seul pas), ligne droite parfaite (`steps=25`, écart < 0,1 px), `window.scrollTo`, `page.click` au centre exact juste après un saut, `page.fill` (insertText sous Chrome, composition sous Firefox), `keyboard.type` (appui de 2 à 4 ms, 4 à 7 ms entre deux touches). |
| 18/12 | Humain simulé (Xvfb + vrais événements du système, Chrome et Firefox) | Contrôle des fausses alertes : C1 à C5 réussis (trajets courbes à 125 Hz, jusqu'à 4 positions par image, molette, clics de 70 à 130 ms, frappe irrégulière). La capture d'un élément par Playwright fait, elle, défiler la page sans molette : vue en C3. |
| 18/12 | MCP Camoucat (modem Free 1) | **A11, A12 et H11 réussis** (passage 20261218-085517-d7b7e3) : SYN TCP de Windows (score 15,0 contre 4,7 pour Linux ; TTL 113, fenêtre 64240, options `M1460,N,W8,N,N,S`, l'empreinte des modems), probabilité de relais 0,001 ; TLS 1.3, HTTP/2, X25519MLKEM768, cohérent avec Firefox ; avis général de proxydetect.live : 0/100. **À surveiller** : PING HTTP/2 en 80 ms pour un aller-retour TCP de 46 ms, rapport 1,53 pour un seuil de 1,65 (« douteux ») : le trajet hub → Pi ajoute environ 24 ms, et un trajet plus lent ferait passer A12 en échec. |
| 18/12 | Chrome du hub, Firefox de Playwright, curl | Chrome 142 et Firefox 153 en direct : TLS 1.3, HTTP/3 (QUIC), X25519MLKEM768, Firefox avec SNI chiffré (ECH). curl du hub : X25519 et HTTP/2. Le modèle de relais de Zardaxt donne 0,99 au Chrome direct du hub (Linux) : il n'est pas jugé pour Linux. |
| 18/12 | MCP Camoucat | **Incident** : à 09:11, la première version du lot 9 mettait Turnstile et reCAPTCHA dans la page. Le MCP y a vu des marques de mur de captcha (`g-recaptcha-response`, `cf-chl-widget`) et a **changé l'IP du modem 1** (37.167.39.82 → 37.167.46.232) avant d'abandonner. Page remise au lot 8 à 09:17, puis captchas isolés dans un cadre de notre domaine (`/r/<passage>/avis`) ; la recette n'envoie plus le MCP si la page porte une marque de mur. |
| 18/12 | MCP Camoucat (modem Free 1, IP 37.167.46.232) | **E1 et E2 réussis** (passage 20261218-091822-ee3ebb) : Turnstile validé sans défi en 7,5 s, jeton vérifié par Cloudflare ; reCAPTCHA 0,9. **A12 en échec** : PING HTTP/2 en 83,7 ms pour un aller-retour TCP de 43,2 ms (rapport 1,71, seuil 1,65) : la marge signalée au lot 8 a cédé, proxydetect.live voit le relais (trajet hub → Pi). C3 toujours en échec. |
| 18/12 | Chrome du hub sans fenêtre | Turnstile exige un défi interactif (E1 en échec), mais reCAPTCHA lui donne 0,9 : **avec une clé neuve, le score reCAPTCHA ne distingue encore rien** (Google apprend sur le trafic du site). E2 à revoir dans quelques jours. |
| 18/12 | MCP Camoucat, version de développement « molette » (session MCP) | C3 réussi sur 6 des 7 passages. Le seul échec (passage mcp-molette-essai-091120, 2 défilements sur 228) est tombé pendant la première version du lot 9, avec les captchas dans la page : quand un pilote est attaché, Juggler fait tourner les cadres dans le processus de la page, les captchas la figent, et la fin de l'animation d'un cran arrive plus d'1 s après la molette. Depuis que les captchas sont dans le cadre `/r/<passage>/avis` : 3 passages sur 3 réussis. Piste si besoin : allonger la fenêtre d'1 s de C3 quand la page vient d'être bloquée (écart anormal entre deux `requestAnimationFrame`). Un humain n'est pas concerné, son navigateur isole ces cadres. |
| 18/12 | MCP Camoucat, molette en production (session MCP, 09:37) | **C3 réussi** : 336 défilements, tous causés par la molette (326) ou le clavier (10) (passage 20261218-094235-c1bee3) ; humanisation 17 sur 17. Seul échec restant : **A12** (PING HTTP/2 en 80 à 88 ms pour un aller-retour TCP de 42 ms, rapport 1,67 à 1,83 pour un seuil de 1,65 : le trajet hub → Pi se voit). |
| 18/12 | PC de Bastien (Firefox 162, box Orange) | **Fausse alerte C2 corrigée** : « positions en rafale, 0,0 ms entre deux positions » sur ses 3 visites avec la souris (passages 20261218-091916-7acbca, -102103-6e3f8b, -102642-2ec718). Firefox date de la même heure toutes les positions d'une image (jusqu'à 10 par image avec sa souris), et une souris à 1000 Hz les espace de 1 ms dans Chrome. Règle des rafales retirée (règles v10) ; rejugés, ses 3 passages réussissent C2 et tous les robots des essais restent en échec (curseur téléporté). |
| 18/12 | MCP Camoucat (modem Free 1) | **reCAPTCHA trop lent pour 6 s** : quand le jeton arrive, 3,1 à 4,9 s, mais 8 passages sur 14 sans jeton en 6 s (relevé de la session Master Proxy ; depuis le PC de Bastien, 0,6 s). Attente portée à 12 s à la demande de Bastien, et la page attend le cadre des avis 14 s au plus. Turnstile reste à 9,5 s : par le modem il met 6,8 à 8,7 s, parfois 12,6 ou 15,6 s, et ces jetons tardifs sont déjà vérifiés après coup. |
| 18/12 | MCP Camoucat | **Bascule du MCP sur le modem 4, dans les règles** (journal du MCP) : à 10:16, sur les appels d'un client claude.ai, il a changé l'IP du modem 1, tombé ensuite en panne (« data déconnecté » à 10:17:59, rétabli à 10:24 par la surveillance) ; il a basculé sur le 4 et en a changé l'IP 13 fois jusqu'à 10:37. J'ai cru le 4 encore loué (brief du 17/12) : fausse alerte, sa location a pris fin à 08:05 (Bastien a mis fin à l'accès 2 dans ProxySim, vérifié par la session Master Proxy), et le MCP écarte bien les modems loués (route d'état du Pi). **Garde du modem** ajoutée au banc : il n'envoie pas le MCP sur un modem loué ni hors de ses modems utilisables, d'après l'outil `status` du MCP. |

Une page de test qui dit si un navigateur passe pour un humain derrière nos
proxys mobiles, sur deux axes :

- **anonymat** : rien ne trahit le proxy, le hub ni le VPS des sites ;
- **humanisation** : un vrai navigateur, cohérent, utilisé comme par quelqu'un.

Premier client : le MCP Camoucat (connecteur « Navigateur + proxy », modem
Free 1). Rien n'est codé ni installé tant que ce plan n'est pas validé.

## Comment on s'en servira

1. Envoyer le bot : dans Claude, connecteur « Navigateur + proxy », outil
   `screenshot` (ou `scrape`) sur `https://antibot.naturef.fr/?etiquette=essai1`
   avec `wait_selector="#verdict-final"`.
2. Lire la **boîte de synthèse** en haut de la page : une coche verte par
   critère qui passe, une croix rouge sinon, un tiret gris quand le critère
   n'a pas pu être mesuré (non compté, avec la raison). Résultat en une ligne :
   « Passe pour un humain » ou « Repérable comme robot : N critères en échec »
   suivi de leur liste, plus deux niveaux, anonymat X/Y et humanisation X/Y.
3. Revoir n'importe quel passage plus tard sur `/passages` (mot de passe) :
   détail de chaque mesure, et ce qui a changé depuis le passage précédent.

## Ce que j'ai relevé en lisant l'existant (sans rien modifier)

- Le MCP en service est `/home/ubuntu/mcp-camoucat-master-proxy` (service
  `mcp-camoucat-proxy`). `/home/ubuntu/camoufox-mcp` est l'ancien, arrêté.
- Il défile avec `window.scrollTo`, par pas de 80 % d'écran, après une seule
  trajectoire de souris ; ses outils ne savent ni cliquer ni taper sur une
  page quelconque. La partie « comportement » le mesurera.
- Sur sa capture Proxidize WebRTC du 17/12 au matin : un seul candidat, en TCP,
  masqué (`.local`), aucune adresse publique (« couldn't check »).
- **Mise à jour du 17/12, 18:10 (session Master Proxy)** : le relais UDP est en
  service pour les programmes du hub, et le MCP est passé en SOCKS5 (ports
  3200N). Le test WebRTC de Proxidize passe : deux candidats `srflx` en UDP
  portent l'IP du modem. Juggler, le pilote de Camoucat, déclare le proxy avec
  `TRANSPARENT_PROXY_RESOLVES_HOST` (lu dans son code) : même en SOCKS5, les
  noms des pages sont résolus par le 3proxy, pas par le hub.
- Sur sa capture Proxidize Fingerprint du 17/12 : la permission de
  géolocalisation est déjà « granted », alors qu'un vrai premier passage
  répond « prompt » ; le reste a l'air d'un PC Windows (WebGL ANGLE
  Direct3D11, polices Windows, 1920 × 1080 avec barre des tâches).
- Le 3proxy du Pi est en mode anonyme (il n'ajoute aucun en-tête), autorise
  tous les ports publics, et résout les noms avec le DNS réglé dans le
  dashboard Master Proxy, 8.8.8.8 par défaut : un test DNS verra alors Google,
  pas les DNS de Free.
- Camoucat remplace l'adresse annoncée par WebRTC par l'IP du proxy (réglage
  `webrtc:ipv4`, lu dans son code) : une page qui ne regarde que les
  candidats WebRTC ne peut pas voir une fuite de l'UDP par le hub.
- Les modems Free sortent avec une empreinte TCP Windows depuis le 10/12
  (`Master_proxy/docs/empreinte-tcp.md`).
- Lire le SYN TCP d'un visiteur sans droits root marche (essai local avec
  `TCP_SAVE_SYN` : TTL, fenêtre, ordre des options).
- **Le hub tourne sous Ubuntu 25.04, en fin de vie : ses dépôts de mises à
  jour, sécurité comprise, sont figés depuis le 19/01/2026** (vérifié). Tout
  port ouvert à tous expose un système qui ne reçoit plus de correctifs.
- Ports : 8000 à 8022 pris par le tunnel, **8023 libre**. Dans ufw, 80, 443 et
  3478 sont fermés.

## Architecture

- Dossier `/home/ubuntu/banc-antibot`, git local (GitHub si tu crées le dépôt).
- Une appli Python (Starlette et uvicorn) sur `127.0.0.1:8023`, service
  systemd `banc-antibot`, publiée par le tunnel Cloudflare comme les autres.
- Base SQLite `var/banc.sqlite` : un « passage » par visite (IP, en-têtes,
  mesures du navigateur, verdicts), gardé 30 jours. Page en `noindex`.
- La page envoie des **mesures brutes** ; **les règles qui donnent coche ou
  croix sont côté serveur** : un seul endroit, testé, versionné, et
  l'historique se recalcule quand une règle change.
- Page en HTML et JavaScript simples, sans framework ni étape de construction.
- Repère `#verdict-final` quand tous les contrôles sont faits, en 12 s au plus
  (le MCP attend 15 s). La boîte continue de se mettre à jour pendant la
  visite (comportement), et le passage est complété à la fermeture.
- IP : bases DB-IP Lite (pays, ville, opérateur, AS ; sans clé, mises à jour
  chaque mois, licence CC BY 4.0 avec lien affiché ; ce sont celles de
  Proxidize).
- Mot de passe de l'historique et clés éventuelles dans `.env`, jamais dans git.

## Les critères de la boîte de synthèse

### Anonymat : le site ne voit qu'un abonné mobile français

| # | Critère | Lot |
|---|---|---|
| A1 | IP d'un opérateur mobile (ni hébergeur, ni box fixe) | 2 |
| A2 | IP absente des listes de proxys, VPN et Tor | 2 |
| A3 | Pays de l'IP = France ; fuseau, décalage et horloge du navigateur cohérents | 2 |
| A4 | Langues du navigateur = en-tête Accept-Language, cohérentes avec le pays | 2 |
| A5 | Aucun en-tête de proxy (Via, X-Forwarded-For, Forwarded…) | 1 |
| A6 | Aucune adresse du hub ni du VPS des sites, nulle part | 1, 5 |
| A7 | WebRTC : aucune adresse autre que celle de la connexion (pas de fuite) | 5 |
| A8 | WebRTC : répond comme chez un abonné (adresse publique = IP mobile) | 5 |
| A9 | DNS : aucun résolveur du hub ni d'un hébergeur à nous (pas de fuite) | 5 |
| A10 | DNS : résolveur de l'opérateur, comme chez un abonné | 5 |
| A11 | SYN TCP = OS annoncé (Windows) | 8 |
| A12 | Pas de relais détectable (latences) | 8 |

### Humanisation : un vrai navigateur, utilisé par quelqu'un

| # | Critère | Lot |
|---|---|---|
| H1 | JavaScript exécuté, cookies et stockage acceptés | 1 |
| H2 | User-Agent cohérent : en-tête = JavaScript, plateforme, moteur réel = navigateur annoncé, Client Hints présents seulement sur Chrome | 3 |
| H3 | Aucun mensonge détectable : propriétés natives, mêmes valeurs dans un iframe et un Worker | 3 |
| H4 | Écran, fenêtre, matériel et permissions plausibles (barre des tâches, bordures, cœurs, tactile, géolocalisation « prompt » au premier passage) | 3 |
| H5 | Canvas, WebGL et audio lus sans bruit (ni « brouillé » ni « instable ») | 4 |
| H6 | Polices, carte graphique et voix cohérentes avec l'OS annoncé | 4 |
| H7 | Aucune trace d'automatisation (webdriver, Selenium, Puppeteer, Playwright, CDP) | 6 |
| H8 | Aucun indice de navigateur sans affichage (headless, rendu logiciel) | 6 |
| H9 | Détecteurs libres BotD et fpscanner : « pas un robot » | 6 |
| H10 | Ressources chargées comme un navigateur (feuille de style, image, police, favicon) | 6 |
| H11 | TLS d'un navigateur récent (TLS 1.3, échange de clés hybride, HTTP/2) ; JA4 complet avec la sonde directe | 8 |
| C1 | Page visible et au premier plan | 7 |
| C2 | Souris : mouvements présents, trajectoire courbe, vitesse variable, sans téléportation | 7 |
| C3 | Défilement à la molette ou au clavier, pas par script | 7 |
| C4 | Événements authentiques (`isTrusted`), clics précédés d'un mouvement | 7 |
| C5 | Frappe au rythme humain (si le bot tape dans le champ d'essai) | 7 |
| E1 | Cloudflare Turnstile passé sans défi interactif | 9 |
| E2 | reCAPTCHA v3 : score ≥ 0,7 | 9 |

## Les lots

Un lot n'est « fait » qu'en ligne, avec un vrai passage du MCP lu dans la page
et dans `/passages`, puis la recette (`recette/recette.py`) au vert. La recette
passe par le vrai service, l'URL publique et le vrai MCP, et gagne un contrôle
à chaque lot.

**Lot 1 — Socle visible.** Appli, base, page avec la boîte de synthèse et le
repère `#verdict-final`, enregistrement des passages, historique `/passages`
protégé par mot de passe, détail et JSON d'un passage. Premiers critères : H1,
A5, A6. Tests des règles, recette : service, URL publique, passage `curl`
(attendu : « sans JavaScript »), passage réel du MCP.
Accords à ce moment-là : installer le service `banc-antibot` sur le hub
(127.0.0.1:8023, rien d'ouvert) ; la route Cloudflare Tunnel, dont je te
prépare les commandes.
Tu vérifies : (1) tu ouvres la page sur ton PC, la boîte s'affiche avec ses
trois critères ; (2) tu demandes à Claude une capture de la page par le
connecteur « Navigateur + proxy » : mêmes critères, vus par le bot ;
(3) `/passages` montre les deux passages, celui du bot avec son IP Free.

**Lot 2 — IP et géographie** (l'IP checker de Proxidize, avec un verdict en
plus). IP, ville, région, pays, continent, opérateur, AS ; type mobile, box
fixe ou hébergeur (DB-IP, liste des AS mobiles français, et l'avis de
proxycheck.io, sans clé jusqu'à 100 vérifications par jour) ; listes proxy,
VPN et Tor (liste officielle des sorties Tor) ; fuseau, horloge et langues du
navigateur comparés au pays. Critères A1 à A4.
Tu vérifies : bot → coches Free Mobile, France, Europe/Paris ; ton PC → croix
« box fixe » sur A1 (normal) ; un `curl` depuis le hub → croix « hébergeur OVH ».

**Lot 3 — User-Agent et identité** (le User-Agent de Proxidize, plus la
détection de mensonges à la manière de CreepJS). Décodage navigateur, moteur,
OS, appareil ; Client Hints ; langues, écran, matériel, permissions ;
cohérence entre en-têtes, JavaScript, moteur réel, iframe et Worker ; getters
natifs. Critères H2 à H4.
Tu vérifies : bot → Firefox 159, Windows, bureau ; ton navigateur avec une
extension qui change le User-Agent → croix « mensonge ».

**Lot 4 — Empreinte** (le Fingerprint de Proxidize, mêmes verdicts : lu,
brouillé, instable, bloqué, absent). Canvas, WebGL et WebGL 2, audio, polices,
voix, lus deux fois dans des contextes neufs, hash de l'instantané ; cohérence
de l'OS annoncé avec les polices, la carte graphique et les voix. Critères H5
et H6.
Tu vérifies : bot → rien de brouillé ; Brave, ou Firefox avec
`privacy.resistFingerprinting`, → croix « brouillé ».

**Lot 5 — WebRTC et DNS** (le WebRTC leak de Proxidize, mêmes cas : fuite,
double pile, réseau local, plage partagée, muet…). STUN publics de Google et
Cloudflare, journal des candidats, comparaison avec l'IP de la connexion,
adresse du hub en rouge. DNS : résolveurs vus par ipleak.net, appelé par la
page (sans clé). Critères A7 à A10.
Tu vérifies : bot → coches A7 (pas de fuite) et A8 (adresse publique = IP du
modem, grâce au relais UDP de Master Proxy en service depuis le 17/12), coche
A9, et probablement une croix A10 (avec son réglage par défaut, le 3proxy
résout par 8.8.8.8, chez Google, et non par les DNS de Free) ; le même bot
repassé en proxy HTTP → croix A8 « WebRTC muet » ; ton PC → coches.

**Lot 6 — Traces d'automatisation.** webdriver, Selenium, Puppeteer,
Playwright, CDP, headless, rendu logiciel (SwiftShader, llvmpipe), ressources
réellement chargées, et deux détecteurs libres hébergés chez nous : BotD et
fpscanner (licence MIT tous les deux ; BotD réglé pour ne rien envoyer à son
éditeur). Critères H7 à H10.
Tu vérifies : bot → coches ; la recette lance aussi le Chrome du hub en
headless brut → croix webdriver et headless.

**Lot 7 — Comportement.** Souris (trajectoire, vitesse, téléportation),
défilement (molette ou script), clics, frappe dans un champ d'essai
facultatif, page visible et au premier plan, `isTrusted`. La boîte se met à
jour pendant la visite. Critères C1 à C5.
Tu vérifies : bot → ce que fait vraiment le MCP (je m'attends à une croix C3,
puisqu'il défile avec `window.scrollTo` : à confirmer par la mesure) ; toi à
la souris → coches.

**Lot 8 — Réseau : TLS, HTTP/2 et TCP** (selon ton choix 2). Sans rien ouvrir :
ce que Cloudflare voit de la connexion (version TLS, échange de clés, HTTP/2
ou 3, SNI chiffré ou non) et l'OS déduit du SYN TCP avec la probabilité de
relais, par incolumitas (service gratuit sans clé). Critères A11, A12, H11.
Tu vérifies : bot → Windows (empreinte des modems) et TLS récent ; `curl`
depuis le hub → Linux.

**Lot 9 — Avis extérieurs** (si tu crées les clés). Turnstile : pas de score
en gratuit, mais on sait s'il a exigé une interaction. reCAPTCHA v3 : score
sur 4 niveaux (0,1 / 0,3 / 0,7 / 0,9), 10 000 évaluations gratuites par mois ;
au-delà, Google renvoie un score sans valeur, que la page marquera « non
mesuré ». Critères E1 et E2.
Tu vérifies : score reCAPTCHA du bot comparé au tien.

**Lot 10 — Passage automatique** (facultatif, à décider plus tard). Un passage
du MCP chaque matin, alerte si un critère passe au rouge.

## Les choix qui te reviennent

1. **Adresse publique** : `antibot.naturef.fr` (recommandé), par le tunnel
   Cloudflare sur le port 8023.
2. **Mesures TLS, HTTP/2 et TCP (lot 8).** Derrière Cloudflare, notre serveur
   ne voit ni le TLS ni le TCP du bot. Et aucun des services publics testés
   (tls.peet.ws, BrowserLeaks, BrowserScan, Scrapfly) ne laisse une autre page
   lire le JA4 et l'empreinte HTTP/2 qu'il mesure.
   - (a) Ne rien mesurer.
   - (b) **Sans rien ouvrir (recommandé pour commencer)** : la trace de
     Cloudflare et incolumitas, comme décrit au lot 8. Limites : pas de JA4
     complet ni d'empreinte HTTP/2 ; incolumitas est un service tiers au code
     fermé, qui lit le dernier SYN vu pour l'IP (ambigu derrière le CGNAT de
     Free) et dont le modèle de relais a déjà signalé à tort une connexion
     directe.
   - (b+) En plus, un **Worker Cloudflare** gratuit sur ton compte : empreinte
     TLS partielle (suites et extensions) et latence TCP mesurée par
     Cloudflare, comparée à celle de la page (relais). Tu crées le Worker, ou
     tu me donnes un jeton Cloudflare limité aux Workers.
   - (c) Une **sonde directe** `sonde.naturef.fr` : tout, exactement (JA3 et
     JA4, HTTP/2, SYN TCP, latences), en Python sans rien installer. Il faut un
     enregistrement DNS A vers 51.68.127.238 sans proxy Cloudflare, le port
     443/tcp ouvert à tous, et un jeton Cloudflare limité au DNS de naturef.fr
     pour le certificat. **Déconseillée tant que le hub n'est pas mis à
     niveau** : ce serait un serveur TLS public sur un OpenSSL sans correctifs
     depuis janvier. Pas de JA4T ni de JA4H dans tous les cas : leur licence
     (FoxIO) interdit tout usage monétisé, même indirect, par exemple
     qualifier des proxys loués par ProxySim ; JA3 et JA4 sont libres.
3. **DNS (lot 5)** : ipleak.net appelé par la page (recommandé : sans clé,
   rien à ouvrir) ; ou rien ; ou notre propre serveur DNS (port 53 ouvert et
   délégation d'une sous-zone : déconseillé, même raison).
4. **Notre propre serveur STUN (lot 5).** Camoucat remplace l'adresse
   annoncée par WebRTC par l'IP du proxy : si l'UDP partait un jour
   directement du hub, les STUN de Google ne le montreraient pas, un STUN à
   nous si (il voit l'adresse réelle d'où part l'UDP). Le relais UDP de
   Master Proxy marche depuis le 17/12 à 18:10 : c'est donc au lot 5 qu'il
   faudra décider. Recommandé : l'ajouter à ce moment-là (port 3478/udp ouvert
   à tous, avec ton accord) ; il confirmera côté serveur que l'UDP sort bien
   par le modem.
5. **Services à clés (lot 9)** : Turnstile (ton compte Cloudflare, gratuit) et
   reCAPTCHA v3 (projet Google Cloud, gratuit jusqu'à 10 000 par mois).
   Recommandé : oui, au lot 9 ; tu crées les clés à ce moment-là.
6. **Dépôt GitHub** : tu crées `Cololo-app/banc-antibot` (privé) avec une clé
   de déploiement en écriture, comme pour le MCP, et je pousse à chaque lot
   (recommandé) ; ou on reste en git local sur le hub.

## Accords à demander au fil des lots

Rien de tout cela n'est fait avant ton accord, au moment du lot concerné :

- lot 1 : installer et démarrer le service systemd `banc-antibot` sur le hub
  (écoute sur 127.0.0.1:8023 seulement) ; la route Cloudflare Tunnel
  `antibot.naturef.fr` → 127.0.0.1:8023 (tu lances les commandes) ;
- lot 8, option (b+) ou (c) : le Worker, ou l'enregistrement DNS, le port
  443/tcp et le jeton ;
- lot 5, plus tard : le port 3478/udp ;
- lot 9 : les clés.

## Ce que je ne touche pas

- `/home/ubuntu/Master_proxy`, les modems (aucune rotation : les passages
  prennent le modem 1 tel qu'il est), le VPS des sites.
- Le MCP Camoucat : je le lis et je l'utilise, sans le modifier. Ses constats
  (défilement par script, pas d'outil pour cliquer et taper, géolocalisation
  déjà accordée) te sont rapportés.
- Le relais UDP de WebRTC (en service depuis le 17/12, 18:10) et le
  résolveur DNS du 3proxy restent à la session Master Proxy ; la page dira
  simplement ce qu'elle voit (A8, A10).

## Sources et licences vérifiées le 17/12/2026

- BotD : MIT (`@fingerprintjs/botd` 2.0.0) ; ne voit que les robots basiques.
- fpscanner : MIT ; webdriver, traces CDP et Playwright, cohérence page,
  iframe et Worker.
- CreepJS : code MIT, mais son auteur demande de ne pas en héberger de copie
  publique et protège le nom ; le MCP le passe déjà sur le site officiel.
- JA3 et JA4 (client TLS) : BSD-3 ; JA4T, JA4H et les autres JA4+ : licence
  FoxIO 1.1, usage non monétisé seulement.
- p0f : base de 2016, ne connaît ni Windows 10/11 ni Linux récent ; non retenu.
- DB-IP Lite : CC BY 4.0, sans compte. proxycheck.io : 100 requêtes par jour
  sans clé, pas d'interdiction commerciale. ip-api.com (utilisé par le MCP) :
  non retenu ici, ses conditions excluent tout usage commercial, et citent
  nommément la lutte contre la fraude aux commandes en ligne.
- Turnstile gratuit : pas de score, rappels qui disent si un défi interactif
  s'est affiché. reCAPTCHA v3 : 10 000 évaluations par mois et par
  organisation, 4 niveaux de score sans facturation. hCaptcha gratuit : pas de
  score, non retenu.

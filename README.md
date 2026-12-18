# Banc anti-bot

Une page de test qui dit si un navigateur passe pour un humain derrière nos proxys
mobiles : **anonymat** (rien ne trahit le proxy, le hub ni le VPS des sites) et
**humanisation** (un vrai navigateur, cohérent, utilisé comme par quelqu'un).

- Page de test : `https://antibot.naturef.fr/` (publique, `noindex`)
- Historique : `https://antibot.naturef.fr/passages/` (utilisateur `bastien`, mot de passe
  dans `.env`, ligne `BANC_MOT_DE_PASSE`)
- Plan et choix validés : [PLAN.md](PLAN.md)

## Envoyer un bot sur la page

Avec le connecteur « Navigateur + proxy » (MCP Camoucat) :

- outil `screenshot`, `url` = `https://antibot.naturef.fr/?etiquette=essai1`,
  `wait_selector` = `#verdict-final` ;
- ou outil `scrape` avec les mêmes `url` et `wait_selector` : le texte rendu contient la
  boîte de synthèse et la ligne « Verdict final : … ».

L'étiquette (lettres, chiffres, `.`, `-`, `_`, 40 caractères au plus) sert à retrouver le
passage dans l'historique et dans `/passages.json?etiquette=essai1`.

## La boîte de synthèse

En haut de la page : une coche verte par critère réussi, une croix rouge par critère en échec,
un tiret gris quand la mesure n'a pas pu se faire (ni pour ni contre). Résultat en une ligne,
« Passe pour un humain » ou « Repérable comme robot : N critères en échec », et deux niveaux,
anonymat et humanisation. Quand tout est mesuré, la page ajoute la ligne `#verdict-final`
(attributs `data-statut` = `humain` ou `robot`, et `data-echecs`).

Critères en place (lots 1 à 9) :

| Code | Critère | Comment |
|---|---|---|
| A1 | IP d'un opérateur mobile | AS de la base DB-IP (Free Mobile = mobile ; OVH, AWS… = hébergeur ; Orange, SFR, Bouygues = fixe ou mobile), départagé par proxycheck.io (« Wireless » = mobile, « Residential » = box, « Hosting », « Business ») |
| A2 | IP absente des listes de proxys, VPN et Tor | liste officielle des sorties Tor ; proxycheck.io : proxy, VPN, Tor, machine compromise, scraper, anonymiseur, risque ≥ 67/100 |
| A3 | Pays, fuseau et horloge cohérents | pays de l'IP = `BANC_PAYS_ATTENDU` (FR) ; fuseau du navigateur parmi ceux du pays (`zone.tab`) ; `getTimezoneOffset()` conforme au fuseau ; horloge à moins de 60 s de celle du serveur |
| A4 | Langues cohérentes | `navigator.languages` non vide, égal à l'en-tête Accept-Language (sans les poids), première langue plausible pour le pays |
| A5 | Aucun en-tête de proxy | Via, Forwarded, X-Real-IP… ; X-Forwarded-For autre que celui que pose Cloudflare |
| A6 | Aucune adresse du hub ni du VPS des sites | IP de la connexion, valeurs des en-têtes, candidats WebRTC, UDP vu par notre STUN, résolveurs DNS et ressources témoins, comparés à `BANC_ADRESSES_SURVEILLEES` |
| A7 | WebRTC sans fuite d'adresse | toute adresse publique trouvée = IP de la connexion (ou IPv4/IPv6 du même opérateur) ; adresses locales masquées (`.local`) ; aucun UDP parti d'ailleurs, vu par notre STUN |
| A8 | WebRTC répond comme chez un abonné | adresse publique trouvée par STUN, celle d'où part l'UDP vu par notre serveur ; muet, absent ou adresse réécrite = échec |
| A9 | DNS : aucune résolution par nos serveurs | résolveurs vus par ipleak.net : aucun dans `BANC_ADRESSES_SURVEILLEES` ni dans nos AS (`BANC_AS_A_NOUS`, OVH) |
| A10 | DNS : résolveur de l'opérateur | un résolveur du même opérateur que la connexion (Free fixe et mobile comptent ensemble, etc.) |
| A11 | SYN TCP du système annoncé | premier paquet TCP de la connexion, vu par proxydetect.live (Zardaxt, auteur d'incolumitas) : son système le plus probable (Windows ; macOS et iOS ensemble ; Linux et Android ensemble) = celui du User-Agent ; probabilité de relais < 0,8 (jugée pour Windows et Apple seulement : le modèle prend des Linux directs pour des relais) |
| A12 | Aucun relais visible aux latences | proxydetect.live : poignée de main TLS et PING HTTP/2 (qui vont jusqu'au navigateur) comparés à l'aller-retour TCP (qui s'arrête à un relais) ; même sortie (ou même opérateur) pour notre serveur et pour un site tiers |
| H1 | JavaScript, cookies et stockage acceptés | cookie du serveur revenu, cookie JavaScript, localStorage, sessionStorage, IndexedDB ; sans JavaScript au bout de 30 s : échec |
| H2 | User-Agent cohérent | robot déclaré (curl, HeadlessChrome…) ; en-tête = `navigator.userAgent` ; moteur réel (Gecko, Blink, WebKit, `eval.toString()`) = moteur annoncé ; `platform`, `oscpu`, `vendor`, `productSub` conformes ; Client Hints et Sec-CH-UA présents si et seulement si Chromium, et d'accord avec le User-Agent |
| H3 | Aucun mensonge détectable | ~30 getters et fonctions sensibles natifs (texte `[native code]`, aussi vu depuis un iframe ; pas de `prototype` ; refus d'un faux objet) ; rien posé sur `navigator` ou `screen` ; iframe vierge et Worker identiques à la page |
| H4 | Écran, matériel et permissions plausibles | fenêtre ≤ écran ; rapport de pixels, couleurs et cœurs possibles ; tactile cohérent avec l'appareil ; géolocalisation, caméra et micro non pré-autorisés |
| H5 | Canvas, WebGL et audio lus sans bruit | valeurs connues dessinées puis relues (aplats, signal audio), deux fois : un écart = « brouillé » (même un bruit stable, façon Brave), deux lectures différentes = « instable » ; refus ou absence = échec |
| H6 | Polices, carte graphique et voix cohérentes | polices propres au système annoncé ; carte graphique possible sur ce système (Direct3D sous Windows), accordée au vendeur et identique dans un Worker ; voix Microsoft sous Windows |
| H7 | Aucune trace d'automatisation | `navigator.webdriver` faux dans la page, un iframe et un Worker, et propriété d'origine (ni supprimée ni redéfinie) ; aucun nom laissé par Selenium, ChromeDriver, WebDriver, Playwright, Puppeteer, PhantomJS… ; journal de la console lu par personne (sinon : protocole CDP actif, ou outils de développement ouverts) ; pièges : aucun script de Playwright ou de Puppeteer qui lit la page depuis la page (pile d'appels marquée), même après le verdict |
| H8 | Aucun indice de navigateur sans affichage | fenêtre extérieure plus grande que la page (onglets, barre d'adresse) sur ordinateur ; pas de fenêtre nulle ni d'écran 800×600 ; notifications cohérentes ; carte graphique matérielle (ni SwiftShader, llvmpipe, VMware…) ; Client Hints sans « HeadlessChrome » ; plugins PDF présents (Chrome, Firefox) ; `window.chrome` présent sur Chrome |
| H9 | BotD et fpscanner : pas un robot | deux détecteurs libres (licence MIT) hébergés ici, sans aucun envoi ailleurs : BotD 2.0.0 (18 détecteurs) et fpscanner 1.0.8 (21 règles) |
| H10 | Ressources chargées comme un navigateur | feuille de style, image du titre et sa police, propres au passage (`/r/<passage>/…`, jamais en cache), chargées par le moteur du navigateur : bons `Sec-Fetch-Dest`, même User-Agent, même IP ; la favicon est notée, sans échec si elle arrive tard |
| H11 | TLS et HTTP d'un navigateur récent | trace de Cloudflare (`/cdn-cgi/trace`) : TLS 1.3, HTTP/2 ou HTTP/3, échange de clés hybride post-quantique (X25519MLKEM768) pour Chrome ≥ 124 et Firefox ≥ 145 ; sinon la connexion TLS ne vient pas du navigateur annoncé (bibliothèque d'un robot, logiciel qui déchiffre le HTTPS) |
| C1 | Page visible et au premier plan | la page a été visible et a eu le focus ; aucun événement de souris ou de clavier pendant qu'elle était cachée ; aucune touche sans focus |
| C2 | Souris : trajets humains | aucun saut du curseur (150 px après une pause, 200 px d'un coup, avec les positions intermédiaires du navigateur) ; trajets d'au moins 8 positions et 150 px ni en ligne droite parfaite (écart < 0,75 px), ni à vitesse constante (aucune règle sur le temps entre deux positions : Firefox date de la même heure les positions d'une image, une souris à 1000 Hz les espace de 1 ms) ; aucun mouvement = non mesuré |
| C3 | Défilement à la molette ou au clavier | chaque défilement suit de moins d'1 s une molette, une touche, un toucher ou la souris (barre, sélection, clic du milieu) ; sinon c'est un script (`window.scrollTo`) ; aucun défilement = non mesuré |
| C4 | Événements authentiques | aucun événement fabriqué (`isTrusted` faux) ; aucun clic loin du curseur, ni sans position de souris connue, ni au centre exact de l'élément juste après un saut (`page.click()`) |
| C5 | Frappe au rythme humain | champ d'essai facultatif : pas de texte inséré d'un bloc sans touche (`page.fill`), appui médian ≥ 12 ms, intervalle médian ≥ 25 ms et irrégulier ; rien de tapé = non mesuré |
| E1 | Cloudflare Turnstile sans défi | widget « Managed », invisible sauf s'il exige une case à cocher : échec si défi interactif, refus (codes 300xxx, 600xxx) ou jeton refusé par Cloudflare ; jeton vérifié par notre serveur (siteverify, cData = passage) puis oublié |
| E2 | reCAPTCHA v3 : score d'humain | score vérifié par notre serveur auprès de Google : ≥ 0,7 (`BANC_SEUIL_RECAPTCHA`) ; 4 niveaux en gratuit (0,1, 0,3, 0,7, 0,9) ; quota gratuit dépassé (10 000 par mois) = non mesuré |

Les règles sont dans `banc/regles.py`, côté serveur : la page envoie des mesures brutes. Les
verdicts de l'historique se recalculent avec les règles du jour (`VERSION`).

## Fonctionnement

- `banc/app.py` : Starlette sur `127.0.0.1:8023`, publié par le tunnel Cloudflare.
  L'IP du visiteur est lue dans `CF-Connecting-IP` (seul cloudflared parle au service).
- `banc/base.py` : SQLite `var/banc.sqlite`, un passage par visite, gardé `BANC_JOURS` jours.
- `banc/static/` : modules JavaScript. `banc.js` enchaîne les groupes de `mesures/*.js` (socle,
  identite, empreinte, geo) et les envoie à `/api/passages/{id}/signaux` ; `affichage.js` montre
  les verdicts. Servis sous `/static/<version>/`, une version par déploiement : Cloudflare
  impose sinon un cache de 4 h aux `.js`, et un visiteur mélangerait anciens et nouveaux modules.
- `banc/ip.py` : fiche de l'IP. DB-IP Lite (`var/geo/`, licence CC BY 4.0, lien affiché sur la
  page) et liste Tor tout de suite ; avis de proxycheck.io en tâche de fond (sans clé :
  100 requêtes par jour, avis gardé 24 h par IP dans la base). Le service recharge la liste
  Tor toutes les heures et la base DB-IP du mois une fois par jour si besoin.
- `banc/stun.py` : notre serveur STUN, en UDP sur `BANC_STUN` (51.68.127.238:3478, ouvert à tous
  dans ufw), dans le même service. Il voit de quelle adresse part vraiment l'UDP, même quand le
  navigateur réécrit celle qu'il annonce (Camoucat). La page lui envoie l'identifiant du passage
  par une demande « turn: » ; il note l'adresse et refuse toute allocation : il ne relaie rien.
- `banc/static/mesures/automatisation.js` (H7 à H9) : webdriver, traces des outils, journal de
  la console, puis BotD et fpscanner (`banc/static/vendor/`, avec leurs licences MIT), chargés à
  la demande ; BotD avec `monitoring: false` (aucun envoi à FingerprintJS) ; fpscanner remplace
  `Error.prepareStackTrace` sans le remettre : on le remet. `banc/static/pieges.js` double les
  lectures de `document` (`querySelector`…, `innerText` de `<body>`…) d'un relevé de la pile
  d'appels, toute la visite : une trace nouvelle part au serveur (groupe `pieges`), même après
  le verdict final, qui est alors mis à jour.
- `banc/static/mesures/comportement.js` (C1 à C5) : écouteurs posés au chargement, actifs toute la
  visite ; la page ne garde que des positions, des instants et des causes (jamais le texte
  tapé). Le résumé part juste avant le verdict final, puis à chaque nouveauté (0,3 s après un
  défilement, un clic ou une touche, 1,5 s après la souris), pendant 15 minutes au plus :
  un robot qui agit après le verdict (le MCP fait défiler puis lit la page) lit un verdict à
  jour. La page ne se recale jamais d'elle-même (`overflow-anchor: none`, pas de restauration
  du défilement) : un défilement vient du visiteur ou d'un script. Zone d'essai (bouton, champ)
  et dessin de la trajectoire en haut de la page.
- `banc/static/mesures/reseau.js` (A11, A12, H11) : derrière Cloudflare, notre serveur ne voit ni
  le TLS ni le TCP du visiteur. La page lit la trace de Cloudflare sur notre domaine
  (`/cdn-cgi/trace`) et appelle le test passif de proxydetect.live
  (`engine.proxydetect.live/nojs?json=1`, sans clé, CORS ouvert, environ 1,2 s) ; elle n'en garde
  que les verdicts et les mesures. Le serveur note à qui sont les adresses vues par ces deux
  témoins (A6, A12).
- `banc/static/mesures/avis.js` (E1, E2) : Turnstile (`turnstile.render`, apparence
  « interaction-only », action `banc`, cData = identifiant du passage) et reCAPTCHA v3
  (`api.js?render=…`, action `banc`), lancés au chargement ; 9,5 s et 12 s au plus (par un modem 4G, reCAPTCHA dépasse 6 s un passage sur deux), et la page attend le cadre 14 s au plus avant son verdict final ; un jeton Turnstile plus tardif est encore vérifié et met le verdict à jour. **Ils tournent
  dans un cadre de notre domaine** (`/r/<passage>/avis`, `templates/avis.html`, `avis-cadre.js`) et
  jamais dans la page : leurs éléments (`g-recaptcha-response`, `cf-chl-widget`) font prendre une
  page pour un mur de captcha, et le MCP Camoucat change alors d'IP (vu le 18/12). Le cadre envoie
  les jetons au serveur et prévient la page (postMessage) ; la page attend son premier message
  10 s au plus. Les jetons sont vérifiés par `app.verifier_avis` (siteverify de Cloudflare et de
  Google, avec les clés secrètes de `.env`), puis remplacés par `true` avant d'être rangés. Un
  défi Turnstile résolu ou refusé après le verdict part à part. Clés : `BANC_TURNSTILE_SITE`, `BANC_TURNSTILE_SECRET`,
  `BANC_RECAPTCHA_SITE`, `BANC_RECAPTCHA_SECRET` (secrète reCAPTCHA = « clé secrète héritée » de la
  console Google Cloud) ; vides = E1 et E2 non mesurés.
- Ressources témoins (H10) : `/r/<passage>/style.css` (écrite à la volée), `image.png`,
  `police.woff` et `favicon.svg` (`banc/temoins/`, fabriquées par `deploy/fabriquer-temoins.py`,
  police dessinée pour le banc), servies sans cache ; le serveur note la première demande de
  chacune (en-têtes Sec-Fetch, Accept, User-Agent, IP, délai).
- `banc/fuseaux.py` : fuseaux par pays et alias, lus dans `/usr/share/zoneinfo`.
- `banc/navigateur.py` : décodage du User-Agent (navigateur, moteur, système, appareil, appli,
  robot) et valeurs attendues par système et par moteur.
- Les valeurs des en-têtes `Authorization` et `Cookie` sont masquées avant d'être gardées.
- Derrière cloudflared, l'ordre des en-têtes est perdu (triés par ordre alphabétique) et
  Cloudflare réécrit `accept-encoding` : ces deux indices ne servent pas ici.
- Limites : 20 passages et 240 envois par minute et par IP.

## Développer sans toucher au service

Le service lit ses fichiers dans `/home/ubuntu/banc-antibot` : une modification y serait en ligne
tout de suite. On développe donc dans une copie (`git worktree add ../banc-antibot-dev -b lotN`),
avec une instance d'essai sur un autre port, puis on fusionne et on redémarre le service.

## Passage du matin (lot 10)

Chaque jour à 6 h (heure de Paris), le minuteur `banc-antibot-matin.timer` lance
`recette/passage_matin.py` : le MCP Camoucat passe sur le banc (étiquette `auto-AAAAMMJJ-HHMM`),
puis ses critères sont comparés à ceux de la veille (`var/matin/etat.json`). Un message part sur
Discord (webhook `BANC_DISCORD_WEBHOOK` dans `.env`) au premier passage, quand un critère vert la
veille est rouge, ou quand le passage échoue ; sinon rien. Journal : `var/matin/journal.jsonl`.

**Garde du modem** (recette comme passage du matin) : avant d'envoyer le MCP, le banc lit sur quel
modem il travaille et quels modems sont loués (outil `status`, qui ne touche pas au navigateur et
relit les locations sur le Pi). Il ne l'envoie pas sur un modem loué à un client, ni hors de ses
modems utilisables (l'Orange) : pas de passage, et une alerte. Pas de liste en dur, une location
pouvant finir (le modem 4, rendu le 18/12 à 08:05). Après le passage, le modem indiqué dans la
réponse du MCP est revérifié (il peut basculer pendant l'appel).

```bash
bash /home/ubuntu/banc-antibot/deploy/installer-matin.sh                                   # minuteur
/home/ubuntu/banc-antibot/.venv/bin/python /home/ubuntu/banc-antibot/recette/passage_matin.py --essai   # message d'essai
systemctl list-timers banc-antibot-matin.timer
journalctl -u banc-antibot-matin -n 20
```

## Installation, publication, recette

```bash
bash /home/ubuntu/banc-antibot/deploy/installer.sh          # service systemd banc-antibot
bash /home/ubuntu/banc-antibot/deploy/publier-cloudflare.sh # DNS + règle du tunnel (Bastien)
/home/ubuntu/banc-antibot/.venv/bin/python /home/ubuntu/banc-antibot/recette/recette.py
```

La recette passe par le vrai service, l'URL publique et de vrais clients : un client sans
JavaScript, le Chrome du hub sans fenêtre (Playwright, qui agit ensuite comme un robot
ordinaire), un humain simulé (Chrome avec fenêtre dans Xvfb, mené par de vrais événements du
système avec xdotool, contre les fausses alertes de C1 à C5) et le MCP Camoucat derrière un
modem Free. Avant d'envoyer le MCP, la recette vérifie que la page rendue ne porte aucune marque
de mur de captcha (sinon il changerait d'IP) ; s'il y en a, elle ne l'envoie pas. Résultat dans `var/recette/derniere.json`. Tests hors ligne seuls :
`./.venv/bin/python -m unittest discover -s tests -t .`

```bash
sudo systemctl restart banc-antibot
journalctl -u banc-antibot -f
```

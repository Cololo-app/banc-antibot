#!/bin/bash
# Publie le banc anti-bot sur https://antibot.naturef.fr par le tunnel Cloudflare.
# À lancer par Bastien, sur le hub, en tant qu'ubuntu :
#
#   bash /home/ubuntu/banc-antibot/deploy/publier-cloudflare.sh
#
# Ce que fait le script (le mode auto de Claude Code bloque ces deux actions, d'où ce script) :
#   1. crée l'enregistrement DNS antibot.naturef.fr vers le tunnel (cloudflared, compte ubuntu) ;
#   2. ajoute la règle « antibot.naturef.fr -> http://127.0.0.1:8023 » dans
#      /etc/cloudflared/config.yml, juste avant la règle finale 404, après une sauvegarde ;
#   3. valide la configuration, puis redémarre cloudflared (coupure d'une ou deux secondes pour
#      les autres services du tunnel). En cas d'erreur de validation, la sauvegarde est remise
#      et rien n'est redémarré ;
#   4. vérifie que https://antibot.naturef.fr/sante répond.
# Relancer le script ne change rien si tout est déjà en place.
set -euo pipefail

TUNNEL=dc735be1-b88a-473f-8df5-f04c9dd16c38
HOST=antibot.naturef.fr
PORT=8023
CONFIG=/etc/cloudflared/config.yml

echo "0. Le service local répond-il ?"
if ! curl -fsS "http://127.0.0.1:$PORT/sante" >/dev/null; then
    echo "   ERREUR : rien sur 127.0.0.1:$PORT (sudo systemctl status banc-antibot)" >&2
    exit 1
fi
echo "   oui"

echo "1. Enregistrement DNS $HOST"
cloudflared tunnel route dns "$TUNNEL" "$HOST" 2>&1 | tail -1 || true

echo "2. Règle d'entrée du tunnel"
if sudo grep -q "hostname: $HOST" "$CONFIG"; then
    echo "   déjà présente"
else
    BACKUP="$CONFIG.bak.$(date +%s)"
    sudo cp -p "$CONFIG" "$BACKUP"
    echo "   sauvegarde : $BACKUP"
    sudo sed -i "s|^  - service: http_status:404\$|  - hostname: $HOST\n    service: http://127.0.0.1:$PORT\n  - service: http_status:404|" "$CONFIG"
    if ! sudo grep -q "hostname: $HOST" "$CONFIG" \
            || ! sudo cloudflared tunnel --config "$CONFIG" ingress validate >/dev/null 2>&1; then
        sudo cp -p "$BACKUP" "$CONFIG"
        echo "   ERREUR : règle non ajoutée ou configuration invalide ; sauvegarde remise, cloudflared non redémarré" >&2
        exit 1
    fi
    echo "3. Configuration valide : redémarrage de cloudflared"
    sudo systemctl restart cloudflared
    sleep 5
fi

echo "4. Vérification (attendu : 200 et \"ok\":true)"
code=""
for i in 1 2 3 4 5 6 7 8; do
    code=$(curl -s -o /dev/null -w '%{http_code}' "https://$HOST/sante" || true)
    [[ "$code" == 200 ]] && break
    sleep 5
done
echo "   https://$HOST/sante -> $code"
if [[ "$code" == 200 ]]; then
    echo "OK : le banc est en ligne. Page de test : https://$HOST/"
else
    echo "Pas encore de réponse : le DNS peut mettre une minute. Relancer le script pour revérifier." >&2
    exit 1
fi

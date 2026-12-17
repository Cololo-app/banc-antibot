#!/bin/bash
# Installe ou met à jour le service banc-antibot sur le hub (127.0.0.1:8023, rien d'ouvert).
# Relançable : ne recrée ni l'environnement Python ni le .env s'ils existent.
#
#   bash /home/ubuntu/banc-antibot/deploy/installer.sh
set -euo pipefail
DIR=/home/ubuntu/banc-antibot
cd "$DIR"

echo "1. Environnement Python"
if [[ ! -x .venv/bin/uvicorn ]]; then
    python3.13 -m venv .venv
fi
./.venv/bin/pip install -q -r requirements.txt

echo "2. Réglages (.env)"
if [[ ! -f .env ]]; then
    install -m 600 .env.example .env
    MDP=$(python3 -c "import secrets; print(secrets.token_urlsafe(18))")
    sed -i "s|^BANC_MOT_DE_PASSE=.*|BANC_MOT_DE_PASSE=$MDP|" .env
    echo "   .env créé ; mot de passe de l'historique : grep BANC_MOT_DE_PASSE $DIR/.env"
else
    echo "   .env déjà là"
fi
mkdir -p var

echo "3. Tests hors ligne"
./.venv/bin/python -m unittest discover -s tests -t . 2>&1 | tail -1

echo "4. Service systemd"
sudo install -m 644 deploy/banc-antibot.service /etc/systemd/system/banc-antibot.service
sudo systemctl daemon-reload
sudo systemctl enable --quiet banc-antibot
sudo systemctl restart banc-antibot
for i in 1 2 3 4 5; do
    sleep 1
    curl -fsS http://127.0.0.1:8023/sante >/dev/null 2>&1 && break
done
echo "   $(systemctl is-active banc-antibot) ; /sante : $(curl -fsS http://127.0.0.1:8023/sante)"

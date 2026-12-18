#!/bin/bash
# Installe le passage du matin (lot 10) : minuteur systemd banc-antibot-matin.timer, chaque jour à
# 6 h (heure de Paris), qui lance recette/passage_matin.py. Relançable.
#
#   bash /home/ubuntu/banc-antibot/deploy/installer-matin.sh
set -euo pipefail
DIR=/home/ubuntu/banc-antibot
sudo install -m 644 "$DIR/deploy/banc-antibot-matin.service" /etc/systemd/system/banc-antibot-matin.service
sudo install -m 644 "$DIR/deploy/banc-antibot-matin.timer" /etc/systemd/system/banc-antibot-matin.timer
sudo systemd-analyze verify /etc/systemd/system/banc-antibot-matin.service /etc/systemd/system/banc-antibot-matin.timer
sudo systemctl daemon-reload
sudo systemctl enable --now banc-antibot-matin.timer
systemctl list-timers banc-antibot-matin.timer --no-pager

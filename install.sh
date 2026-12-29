#!/usr/bin/env bash
# agdenetim kurulumu (Ubuntu 20.04 ve üzeri). Kullanım: sudo ./install.sh
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "Lütfen sudo ile çalıştırın: sudo ./install.sh" >&2
  exit 1
fi
cd "$(dirname "$(readlink -f "$0")")"

apt-get update -qq
apt-get install -y nmap python3 openssh-client distro-info-data iproute2

install -m 755 agdenetim.py /usr/local/bin/agdenetim
install -d -m 700 /etc/agdenetim /var/lib/agdenetim

if [[ ! -f /etc/agdenetim/hedefler.txt ]]; then
  cat > /etc/agdenetim/hedefler.txt <<'EOF'
# Zamanlanmış taramanın hedefleri. Her satıra bir IP, ağ veya alan adı yazın.
# 192.168.1.0/24
EOF
fi

if [[ ! -f /etc/agdenetim/ayar.env ]]; then
  cat > /etc/agdenetim/ayar.env <<'EOF'
# Raporda görünecek kurum adı
AGDENETIM_KURUM=""
# İsteğe bağlı, ücretsiz: https://nvd.nist.gov/developers/request-an-api-key
NVD_API_KEY=""
# Zamanlanmış taramaya eklenecek seçenekler.
# İnternete açık IP'leriniz varsa --yetkiliyim ekleyin.
AGDENETIM_SECENEK="--yerel --profil standart"
EOF
  chmod 600 /etc/agdenetim/ayar.env
fi

cat > /etc/systemd/system/agdenetim.service <<'EOF'
[Unit]
Description=agdenetim zafiyet taraması
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
EnvironmentFile=/etc/agdenetim/ayar.env
ExecStart=/usr/local/bin/agdenetim --hedef-dosyasi /etc/agdenetim/hedefler.txt -o /var/lib/agdenetim $AGDENETIM_SECENEK
Nice=10
EOF

cat > /etc/systemd/system/agdenetim.timer <<'EOF'
[Unit]
Description=agdenetim haftalık tarama

[Timer]
OnCalendar=Sun 02:00
Persistent=true

[Install]
WantedBy=timers.target
EOF
systemctl daemon-reload 2>/dev/null || true

cat <<'EOF'

Kurulum tamam.
  Hemen tarama:       sudo agdenetim
  Haftalık tarama:    önce /etc/agdenetim/hedefler.txt dosyasını doldurun, sonra
                      sudo systemctl enable --now agdenetim.timer
EOF

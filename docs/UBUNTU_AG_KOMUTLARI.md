# Ubuntu Ağ Komutları Rehberi

SD-BER NETWORK TEST PROGRAMI raporundaki bulguları incelerken ve giderirken işinize yarayacak komutlar. Örnek adresleri (`192.168.1.x`, `eth0`) kendi ağınıza göre değiştirin. Yalnızca size ait veya izinli olduğunuz sistemlerde kullanın.

Bazı araçlar kurulu gelmez:

```bash
sudo apt install -y dnsutils traceroute mtr-tiny tcpdump nmap whois ethtool iperf3 netcat-openbsd curl
```

## 1. Kendi ağ bilgilerim

| Komut | Ne gösterir |
|---|---|
| `ip -br addr` | Ağ kartları ve IP adresleri (kısa) |
| `ip -br link` | Kartların durumu ve MAC adresleri |
| `ip route` | Yönlendirme tablosu ve varsayılan ağ geçidi |
| `ip neigh` | Aynı ağda görülen cihazlar (ARP tablosu) |
| `hostname -I` | Yalnızca bu makinenin IP adresleri |
| `resolvectl status` | Kullanılan DNS sunucuları |
| `sudo ethtool eth0` | Kablo hızı ve bağlantı durumu |
| `ip -s link show eth0` | Gönderilen/alınan veri ve hata sayıları |

## 2. Bağlantı testi

Sorun ararken yakından uzağa gidin: ağ geçidi, internet, DNS, servis.

```bash
ping -c 4 192.168.1.1          # ağ geçidine ulaşılıyor mu
ping -c 4 1.1.1.1              # internete çıkılıyor mu
ping -c 4 ubuntu.com           # DNS de çalışıyor mu
traceroute ubuntu.com          # paketler hangi yoldan gidiyor
mtr -rw -c 20 ubuntu.com       # yol üzerindeki kayıp ve gecikme raporu
nc -zv 192.168.1.10 443        # hedefteki tek bir port açık mı
curl -I https://ubuntu.com     # web sunucusu yanıtı ve başlıkları
```

IP'ye ping gidiyor ama ada gitmiyorsa sorun büyük olasılıkla DNS'tedir. Bazı cihazlar ping'i bilerek engeller; yanıt gelmemesi tek başına kapalı olduğunu göstermez.

## 3. DNS

```bash
dig +short sirketim.com            # IP adresi
dig sirketim.com MX +short         # e-posta sunucuları
dig sirketim.com TXT +short        # SPF ve diğer TXT kayıtları
dig @1.1.1.1 sirketim.com +short   # başka bir DNS sunucusuna sor
dig -x 192.168.1.10 +short         # IP'den ada (ters kayıt)
resolvectl flush-caches            # yerel DNS önbelleğini temizle
whois sirketim.com                 # alan adı kayıt bilgileri
```

## 4. Açık portlar ve bağlantılar

```bash
sudo ss -tulpn                     # dinleyen portlar ve programları
sudo ss -tnp state established     # kurulu TCP bağlantıları
sudo ss -tulpn 'sport = :443'      # 443 portunu hangi program kullanıyor
ss -s                              # bağlantı sayılarının özeti
```

`0.0.0.0:PORT`, `*:PORT` veya `[::]:PORT` servisin tüm ağ kartlarından, `127.0.0.1:PORT` ise yalnızca bu makineden erişilebildiğini gösterir.

## 5. Ağ taraması

```bash
nmap -sn 192.168.1.0/24            # ağdaki canlı cihazlar
nmap -sV 192.168.1.10              # açık portlar ve servis sürümleri
sudo nmap -sS -p- 192.168.1.10     # tüm TCP portları
sudo agdenetim 192.168.1.0/24      # tarama + Türkçe zafiyet raporu
```

## 6. TLS ve SSH kontrolü

```bash
# Sertifikanın sahibi, vereni ve geçerlilik tarihleri
openssl s_client -connect www.sirketim.com:443 -servername www.sirketim.com </dev/null 2>/dev/null \
  | openssl x509 -noout -subject -issuer -dates

# TLS sürümleri ve şifre takımları
nmap --script ssl-enum-ciphers -p 443 www.sirketim.com

# SSH sunucusunun geçerli ayarları
sudo sshd -T | grep -Ei 'permitrootlogin|passwordauthentication|permitemptypasswords'
```

## 7. Güvenlik duvarı (ufw)

> **Dikkat:** Sunucuya SSH ile bağlıysanız `ufw enable` komutundan önce SSH'a izin verin. Yoksa bağlantınız kopar ve sunucuya uzaktan giremezsiniz. SSH farklı bir porttaysa `OpenSSH` yerine o portu yazın (örneğin `2222/tcp`).

```bash
sudo ufw allow OpenSSH
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw enable
sudo ufw status numbered
```

```bash
sudo ufw allow 443/tcp                                          # HTTPS'i aç
sudo ufw allow from 192.168.1.0/24 to any port 3306 proto tcp   # MySQL yalnızca iç ağa açık
sudo ufw delete 3                                               # 3 numaralı kuralı sil
```

Docker'ın yayımladığı portlar ufw kurallarını atlayabilir. Yalnızca yerelde gereken konteyner portlarını `127.0.0.1:8080:80` biçiminde yayımlayın.

## 8. Trafik izleme

```bash
sudo tcpdump -ni eth0 -c 50                    # ilk 50 paket
sudo tcpdump -ni eth0 host 192.168.1.10        # tek cihazın trafiği
sudo tcpdump -ni eth0 port 53                  # DNS sorguları
sudo tcpdump -ni eth0 -w kayit.pcap            # Wireshark için kaydet (Ctrl+C ile durur)
```

Kayıt dosyaları parola ve kişisel veri içerebilir. Yalnızca yetkiniz olan ağda kayıt alın ve işiniz bitince silin.

## 9. Hız testi (iki makine arasında)

```bash
iperf3 -s                   # 1. makine: sunucu (TCP 5201 portu)
iperf3 -c 192.168.1.10      # 2. makine: istemci
```

## 10. Ağ ayarı (netplan)

Ayarlar `/etc/netplan/` klasöründedir. Dosya adı kurulumdan kuruluma değişir. Sabit IP örneği:

```yaml
network:
  version: 2
  ethernets:
    eth0:
      dhcp4: false
      addresses: [192.168.1.20/24]
      routes:
        - to: default
          via: 192.168.1.1
      nameservers:
        addresses: [1.1.1.1, 9.9.9.9]
```

```bash
sudo netplan try      # dener; 120 saniyede onaylamazsanız geri alır
sudo netplan apply    # kalıcı olarak uygular
```

Uzaktan bağlıysanız her zaman önce `netplan try` kullanın.

## 11. Servisler ve kayıtlar

```bash
systemctl status ssh                            # servis çalışıyor mu
sudo systemctl disable --now SERVIS             # servisi durdur ve kapalı tut
sudo journalctl -u ssh --since "1 hour ago"     # son bir saatin SSH kayıtları
sudo journalctl -u ssh | grep "Failed password" # başarısız giriş denemeleri
last -n 20                                      # son girişler
```

## Hangi bulguda hangi komut?

| Rapordaki bulgu | Bakılacak komut |
|---|---|
| Şifresiz Telnet / FTP açık | `sudo ss -tulpn`, sonra `sudo systemctl disable --now SERVIS` |
| Redis, MongoDB, Memcached parolasız | `sudo ss -tulpn` ile dinlediği adres, sonra ufw kuralı |
| TLS sertifikası sorunları | [Bölüm 6](#6-tls-ve-ssh-kontrolü) |
| SSH parola / root girişi açık | `sudo sshd -T` |
| Etkin güvenlik duvarı bulunamadı | [Bölüm 7](#7-güvenlik-duvarı-ufw) |
| Bekleyen güvenlik güncellemeleri | `sudo apt update && sudo apt upgrade` |

Program seçenekleri için: [Kullanım Kılavuzu](KULLANIM_KILAVUZU.md)

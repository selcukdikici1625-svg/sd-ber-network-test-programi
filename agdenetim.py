#!/usr/bin/env python3
"""SD-BER NETWORK TEST PROGRAMI (komut adı: agdenetim)

Ağ, sunucu ve internete açık servis zafiyet tarayıcısı.

Yalnızca tespit yapar: sömürü (exploit), parola denemesi veya hizmet kesintisi
testi içermez. Yalnızca sahibi olduğunuz veya yazılı izniniz olan sistemlerde
kullanın.

Bağımlılık: Python 3.8+ ve nmap. Harici Python paketi gerekmez.
"""
import argparse
import csv
import datetime as dt
import hashlib
import html
import http.client
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import warnings
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor

SURUM = "1.1"
PROGRAM = "SD-BER NETWORK TEST PROGRAMI"
SEVIYELER = ["Kritik", "Yüksek", "Orta", "Düşük", "Bilgi"]
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_URL = "https://api.first.org/data/v1/epss"
ONBELLEK_SURESI = 24 * 3600

# nmap'in "en yaygın portlar" listesinde bulunmayabilen riskli yönetim/veri portları
EK_PORTLAR = [2375, 2376, 2379, 3306, 5432, 5601, 5984, 5985, 6379, 6443, 8443,
              9000, 9090, 9200, 10250, 11211, 15672, 27017, 50000]
UDP_PORTLAR = "53,69,111,123,137,161,500,623,1900,5353"

PROFILLER = {
    "hizli": {"tcp": 100, "udp": None, "sure": "10m", "aciklama": "en yaygın 100 TCP portu"},
    "standart": {"tcp": 1000, "udp": UDP_PORTLAR, "sure": "30m",
                 "aciklama": "en yaygın 1000 TCP portu + 10 UDP portu"},
    "tam": {"tcp": None, "udp": UDP_PORTLAR, "sure": "180m",
            "aciklama": "65535 TCP portunun tamamı + 10 UDP portu"},
}

NMAP_BETIKLERI = ",".join([
    "ssl-cert", "ssl-enum-ciphers", "ssh2-enum-algos", "ftp-anon", "http-title",
    "smb-protocols", "smb-security-mode", "smb2-security-mode", "rdp-enum-encryption",
    "redis-info", "mongodb-info", "memcached-info", "vnc-info", "nfs-showmount",
    "dns-recursion", "snmp-sysdescr",
])

# Kimlik: (başlık, açıklama, öneri)
KATALOG = {
    "telnet": ("Şifresiz Telnet servisi açık",
               "Telnet, kullanıcı adı ve parola dahil tüm trafiği şifresiz iletir; aynı ağdaki biri oturumu dinleyebilir.",
               "Telnet'i kapatın ve yerine SSH kullanın. Cihaz SSH desteklemiyorsa erişimi ayrı bir yönetim VLAN'ı ile sınırlayın."),
    "ftp": ("Şifresiz FTP servisi açık",
            "FTP kimlik bilgilerini ve dosyaları varsayılan olarak şifresiz taşır.",
            "SFTP'ye geçin ya da FTPS'i (TLS) zorunlu kılın."),
    "ftp-anonim": ("Anonim FTP girişine izin veriliyor",
                   "Servis, kimlik doğrulaması olmadan oturum açılmasına izin veriyor.",
                   "Anonim erişimi kapatın (vsftpd için anonymous_enable=NO) ve dizindeki dosyaları gözden geçirin."),
    "r-servis": ("Eski r-servisleri (rexec/rlogin/rsh) açık",
                 "Bu servisler şifresizdir ve kaynak adrese dayalı zayıf güven modeli kullanır.",
                 "Servisleri kaldırın ve SSH kullanın."),
    "tftp": ("TFTP servisi açık",
             "TFTP'de kimlik doğrulama yoktur; adı bilinen dosyalar okunabilir.",
             "Gerekmiyorsa kapatın; gerekiyorsa yalnızca ilgili cihazların erişimine izin verin."),
    "snmp-public": ("SNMP 'public' topluluk adı kabul ediliyor",
                    "Varsayılan topluluk adıyla sistem bilgisi, arayüz ve yönlendirme tabloları okunabilir.",
                    "Varsayılan topluluk adını kaldırın, SNMPv3 (authPriv) kullanın ve erişimi izleme sunucusuyla sınırlayın."),
    "smbv1": ("SMBv1 protokolü etkin",
              "SMBv1 kullanımdan kaldırılmıştır ve WannaCry gibi solucanların yayılmasında kullanılmıştır.",
              "SMBv1'i kapatın (Samba: server min protocol = SMB2; Windows: SMB1Protocol özelliğini kaldırın)."),
    "smb-imza": ("SMB imzalama zorunlu değil",
                 "İmzalama zorunlu olmadığında SMB relay (aktarma) saldırıları mümkün olabilir.",
                 "SMB imzalamayı zorunlu kılın (Samba: server signing = mandatory; Windows: grup ilkesi)."),
    "rdp-nla": ("RDP, NLA olmadan bağlantı kabul ediyor",
                "Ağ Düzeyinde Kimlik Doğrulama zorunlu değilse saldırgan, oturum açmadan RDP yüzeyine erişebilir.",
                "NLA'yı zorunlu kılın ve RDP'yi yalnızca VPN üzerinden erişilebilir yapın."),
    "redis-acik": ("Redis kimlik doğrulaması olmadan erişilebilir",
                   "Parolasız Redis; veri sızıntısına, veri silinmesine ve sunucunun ele geçirilmesine yol açabilir.",
                   "bind ile yalnızca gerekli arayüzü dinleyin, protected-mode ve ACL/requirepass kullanın, portu güvenlik duvarında kısıtlayın."),
    "mongodb-acik": ("MongoDB kimlik doğrulaması olmadan erişilebilir",
                     "Veritabanı listesi oturum açmadan okunabildi.",
                     "security.authorization: enabled ayarını açın ve bindIp ile erişimi kısıtlayın."),
    "memcached-acik": ("Memcached kimlik doğrulaması olmadan erişilebilir",
                       "Önbellekteki veriler (oturumlar dahil) okunabilir veya değiştirilebilir.",
                       "Yalnızca localhost'u dinleyin (-l 127.0.0.1), UDP'yi kapatın (-U 0)."),
    "elasticsearch-acik": ("Elasticsearch kimlik doğrulaması olmadan erişilebilir",
                           "Küme bilgisi oturum açmadan okunabildi; dizinler de okunabilir veya silinebilir olabilir.",
                           "xpack.security.enabled: true ayarını açın ve 9200/9300 portlarını kısıtlayın."),
    "docker-acik": ("Docker API kimlik doğrulaması olmadan erişilebilir",
                    "Bu API'ye erişen biri konteyner başlatarak sunucuda root yetkisi elde edebilir.",
                    "TCP dinleyiciyi hemen kapatın; uzaktan erişim gerekiyorsa SSH veya karşılıklı TLS kullanın."),
    "etcd-acik": ("etcd kimlik doğrulaması olmadan erişilebilir",
                  "etcd, Kubernetes kümesinin gizli bilgilerini barındırabilir.",
                  "İstemci sertifikası doğrulamasını (--client-cert-auth) açın ve portu kısıtlayın."),
    "vnc-parolasiz": ("VNC parolasız erişime izin veriyor",
                      "Ekrana kimlik doğrulaması olmadan bağlanılabilir.",
                      "VNC'ye parola ve şifreleme ekleyin; yalnızca SSH tüneli veya VPN üzerinden erişin."),
    "nfs-herkese": ("NFS paylaşımı tüm istemcilere açık",
                    "Dışa aktarılan dizin herhangi bir adresten bağlanabilir görünüyor.",
                    "/etc/exports içinde paylaşımı belirli IP/alt ağlarla sınırlayın ve root_squash kullanın."),
    "dns-recursion": ("DNS sunucusu herkese özyinelemeli sorgu yanıtlıyor",
                      "Açık çözümleyiciler DDoS yükseltme saldırılarında kullanılabilir.",
                      "Özyinelemeyi yalnızca iç ağlara açın (BIND: allow-recursion)."),
    "servis-internete-acik": ("Yönetim veya veri servisi internete açık",
                              "Bu servis türünün genel IP üzerinden erişilebilir olması, parola denemesi ve sıfırıncı gün açıklarına karşı riski belirgin biçimde artırır.",
                              "Servisi güvenlik duvarında kapatın; erişimi VPN veya izinli IP listesi ile verin."),
    "tls-eski": ("Eski SSL/TLS sürümleri destekleniyor",
                 "SSLv3, TLS 1.0 ve TLS 1.1 bilinen zayıflıklar içerir ve kullanımdan kaldırılmıştır (RFC 7568, RFC 8996).",
                 "Yalnızca TLS 1.2 ve 1.3'ü etkin bırakın."),
    "tls-zayif-sifre": ("Zayıf TLS şifre takımları destekleniyor",
                        "RC4, 3DES, NULL, EXPORT veya anonim şifre takımları trafiğin gizliliğini zayıflatır.",
                        "Bu takımları kapatın; ECDHE + AES-GCM/ChaCha20 kullanın."),
    "sertifika-gecersiz": ("TLS sertifikasının süresi dolmuş",
                           "Kullanıcılar uyarıları görmezden gelmeye alışır ve araya girme saldırıları fark edilmez.",
                           "Sertifikayı yenileyin ve otomatik yenileme kurun."),
    "sertifika-yakinda": ("TLS sertifikasının süresi 30 gün içinde doluyor",
                          "Yenilenmezse hizmet kesintisi ve güvenlik uyarıları oluşur.",
                          "Sertifikayı yenileyin ve otomatik yenilemenin çalıştığını doğrulayın."),
    "sertifika-kendinden": ("Kendinden imzalı TLS sertifikası",
                            "İstemciler sunucunun kimliğini doğrulayamaz.",
                            "Güvenilir bir CA'dan veya kurum içi CA'nızdan sertifika kullanın."),
    "sertifika-zayif": ("TLS sertifikası zayıf anahtar veya imza kullanıyor",
                        "2048 bitten kısa RSA anahtarları ile MD5/SHA-1 imzalar güvenli kabul edilmez.",
                        "En az RSA 2048 veya ECDSA P-256 ve SHA-256 ile yeni sertifika oluşturun."),
    "ssh-zayif": ("SSH zayıf algoritmaları destekliyor",
                  "Eski anahtar değişimi, şifreleme veya MAC algoritmaları teklif ediliyor.",
                  "sshd_config içindeki KexAlgorithms, Ciphers ve MACs listelerinden zayıf olanları çıkarın."),
    "http-sifresiz": ("Web servisi HTTPS'e yönlendirmeden HTTP sunuyor",
                      "Oturum çerezleri ve form verileri ağ üzerinde okunabilir.",
                      "HTTPS'i etkinleştirin ve HTTP isteklerini kalıcı olarak yönlendirin."),
    "http-parola": ("Parola formu şifresiz HTTP üzerinden sunuluyor",
                    "Girilen parolalar ağ üzerinde açık metin olarak iletilebilir.",
                    "Giriş sayfasını yalnızca HTTPS üzerinden sunun."),
    "http-basliklar": ("HTTP güvenlik başlıkları eksik",
                       "Bu başlıklar tıklama tuzağı (clickjacking), içerik türü karışıklığı ve XSS etkisini azaltır.",
                       "Eksik başlıkları web sunucusu veya uygulama düzeyinde ekleyin."),
    "http-cerez": ("Çerezlerde güvenlik nitelikleri eksik",
                   "HttpOnly olmayan çerezler betiklerle okunabilir; Secure olmayanlar HTTP üzerinden gönderilebilir.",
                   "Oturum çerezlerine Secure, HttpOnly ve SameSite ekleyin."),
    "http-surum": ("Web sunucusu sürüm bilgisini açıklıyor",
                   "Kesin sürüm bilgisi, saldırganın uygun açığı seçmesini kolaylaştırır.",
                   "Sürüm bilgisini gizleyin (nginx: server_tokens off; Apache: ServerTokens Prod)."),
    "http-dizin": ("Dizin listeleme açık",
                   "Web dizinindeki dosyalar herkes tarafından listelenebilir.",
                   "Dizin listelemeyi kapatın (Apache: Options -Indexes; nginx: autoindex off)."),
    "http-git": (".git dizini web üzerinden erişilebilir",
                 "Kaynak kodun tamamı ve geçmişteki gizli bilgiler indirilebilir.",
                 "Dizini web kökünden kaldırın, erişimi engelleyin ve depodaki gizli bilgileri yenileyin."),
    "http-env": (".env dosyası web üzerinden erişilebilir",
                 "Bu dosya genellikle veritabanı parolaları ve API anahtarları içerir. İçeriği rapora alınmamıştır.",
                 "Dosyayı web kökünden kaldırın ve içindeki tüm gizli bilgileri yenileyin."),
    "http-status": ("Apache server-status sayfası herkese açık",
                    "İstemci IP'leri ve istenen adresler görülebilir.",
                    "server-status erişimini Require local ile sınırlayın."),
    "yerel-guncelleme": ("Bekleyen güvenlik güncellemeleri var",
                         "Ubuntu güvenlik deposunda düzeltmesi yayımlanmış paketler kurulmamış.",
                         "sudo apt update && sudo apt upgrade çalıştırın."),
    "yerel-paket-listesi": ("Paket listesi güncel değil",
                            "Paket listesi 7 günden eski olduğu için bekleyen güncelleme sayısı eksik görünebilir.",
                            "sudo apt update çalıştırıp taramayı tekrarlayın."),
    "yerel-yeniden-baslat": ("Yeniden başlatma bekleniyor",
                             "Kurulan çekirdek veya kütüphane güncellemeleri henüz devrede değil.",
                             "Uygun bir bakım aralığında sunucuyu yeniden başlatın."),
    "yerel-eol": ("İşletim sisteminin standart desteği bitmiş",
                  "Standart güvenlik güncellemeleri yayımlanmıyor; yalnızca Ubuntu Pro (ESM) ile sürebilir.",
                  "Desteklenen bir LTS sürümüne yükseltin veya Ubuntu Pro etkinleştirin."),
    "yerel-otomatik": ("Otomatik güvenlik güncellemeleri kapalı",
                       "Kritik düzeltmeler elle kurulana kadar gecikir.",
                       "unattended-upgrades paketini kurup etkinleştirin."),
    "yerel-ufw": ("Etkin güvenlik duvarı bulunamadı",
                  "ufw kapalı ve nftables/iptables üzerinde gelen trafiği kısıtlayan bir kural görülmedi.",
                  "Önce SSH'a izin verin (sudo ufw allow OpenSSH), ardından sudo ufw enable çalıştırın."),
    "yerel-ssh-root": ("SSH ile root girişi parolayla mümkün",
                       "root hesabı parola denemelerinin ilk hedefidir.",
                       "PermitRootLogin no ayarlayın; normal kullanıcı + sudo kullanın."),
    "yerel-ssh-parola": ("SSH parola ile giriş açık",
                         "Parola tabanlı giriş, kaba kuvvet denemelerine açıktır.",
                         "Anahtarla girişi doğruladıktan sonra PasswordAuthentication no ayarlayın."),
    "yerel-ssh-bos": ("SSH boş parolaya izin veriyor",
                      "Parolası olmayan hesaplarla uzaktan giriş yapılabilir.",
                      "PermitEmptyPasswords no ayarlayın."),
    "yerel-bos-parola": ("Parolası boş kullanıcı hesabı var",
                         "Bu hesaplara parola olmadan giriş yapılabilir.",
                         "Hesaba parola verin veya kilitleyin (sudo passwd -l kullanici)."),
    "yerel-uid0": ("root dışında UID 0 hesabı var",
                   "Bu hesaplar tam yönetici yetkisine sahiptir ve arka kapı belirtisi olabilir.",
                   "Hesabın kaynağını araştırın; gerekmiyorsa kaldırın."),
    "yerel-shadow": ("/etc/shadow herkes tarafından okunabilir",
                     "Parola özetleri çevrimdışı kırılabilir.",
                     "sudo chmod 640 /etc/shadow && sudo chown root:shadow /etc/shadow çalıştırın."),
    "yerel-sysctl": ("Çekirdek ağ/bellek koruma ayarları zayıf",
                     "Bazı sysctl değerleri önerilen güvenli değerlerden farklı.",
                     "Listelenen değerleri /etc/sysctl.d/ altında düzeltip sudo sysctl --system çalıştırın."),
    "yerel-dinleyen": ("Tüm arayüzlerde dinleyen servisler",
                       "Envanter bilgisidir: bu servisler sunucunun tüm ağ arayüzlerinden erişilebilir durumda.",
                       "Yalnızca yerelde gereken servisleri 127.0.0.1'e bağlayın veya güvenlik duvarında kısıtlayın."),
}

RISKLI_SERVISLER = {
    3389: "RDP", 445: "SMB", 139: "NetBIOS/SMB", 5900: "VNC", 5901: "VNC", 1433: "MSSQL",
    1521: "Oracle DB", 3306: "MySQL/MariaDB", 5432: "PostgreSQL", 6379: "Redis",
    27017: "MongoDB", 9200: "Elasticsearch", 11211: "Memcached", 2375: "Docker API",
    2379: "etcd", 5985: "WinRM", 5986: "WinRM", 10250: "Kubelet", 6443: "Kubernetes API",
    2049: "NFS", 111: "RPCbind", 161: "SNMP", 623: "IPMI", 5601: "Kibana", 15672: "RabbitMQ yönetimi",
}

# nmap'in kullandığı eski CPE adları -> NVD'deki güncel karşılıkları
CPE_ESLEME = {
    "igor_sysoev:nginx": ["f5:nginx"], "nginx:nginx": ["f5:nginx"],
    "mysql:mysql": ["oracle:mysql"],
    "vsftpd:vsftpd": ["vsftpd_project:vsftpd"],
}
DAGITIM_RE = re.compile(r"ubuntu|debian|\+?deb\d+|\.el\d|red ?hat|centos|\.fc\d+|raspbian", re.I)
# 9.18.39-0ubuntu0.24.04.9 -> 9.18.39: dağıtım eki NVD sürüm aralıklarında yoktur
DAGITIM_EKI_RE = re.compile(r"[-+~][0-9A-Za-z.+~]*(ubuntu|deb\d|el\d|fc\d)[0-9A-Za-z.+~]*$", re.I)
# nmap güncel Samba sunucularının tamamını 4.6.2 olarak bildirir; bu sürümle CVE sorgulanmaz
GUVENILMEZ_CPE = {"cpe:/a:samba:samba:4.6.2"}
AD_RE = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9_]([A-Za-z0-9_-]*[A-Za-z0-9])?(\.[A-Za-z0-9_]([A-Za-z0-9_-]*[A-Za-z0-9])?)*$")


class Hata(Exception):
    """Kullanıcıya gösterilecek hata."""


def bilgi(mesaj):
    print("[*] " + mesaj, file=sys.stderr, flush=True)


def bulgu(kimlik, seviye, host, port="", kanit="", guven="Yüksek", **ek):
    b = {"kimlik": kimlik, "seviye": seviye, "host": host, "port": str(port), "kanit": kanit,
         "guven": guven, "cveler": []}
    if kimlik in KATALOG:
        b["baslik"], b["aciklama"], b["oneri"] = KATALOG[kimlik]
    b.update(ek)
    return b


# --------------------------------------------------------------------------- hedefler

def otomatik_aglar():
    """Bu makinenin doğrudan bağlı olduğu fiziksel IPv4 ağlarını döndürür."""
    try:
        veri = json.loads(subprocess.run(["ip", "-j", "-4", "addr"], capture_output=True,
                                         text=True, check=True).stdout)
    except (OSError, subprocess.CalledProcessError, ValueError) as e:
        raise Hata("Yerel ağlar algılanamadı: %s" % e)
    aglar = []
    for arayuz in veri:
        ad = arayuz.get("ifname", "")
        if ad.startswith(("lo", "docker", "br-", "veth", "virbr", "tun", "tap", "wg", "cni", "flannel")):
            continue
        for a in arayuz.get("addr_info", []):
            ag = ipaddress.ip_network("%s/%s" % (a["local"], a["prefixlen"]), strict=False)
            if ag.is_private and ag.prefixlen < 32 and str(ag) not in aglar:
                aglar.append(str(ag))
    return aglar


def hedef_cozumle(ham, yetkili):
    """Hedefleri doğrular. (aglar, tekiller, genel_var) döndürür."""
    aglar, tekiller, genel = [], [], []
    for h in dict.fromkeys(ham):
        try:
            ag = ipaddress.ip_network(h, strict=False)
        except ValueError:
            if re.fullmatch(r"[\d./]+", h) or not AD_RE.match(h):
                raise Hata("Geçersiz hedef: %r (IP, CIDR veya alan adı girin)" % h)
            try:
                ip = ipaddress.ip_address(socket.gethostbyname(h))
            except OSError:
                raise Hata("Alan adı çözümlenemedi: %s" % h)
            tekiller.append(h)
            if ip.is_global:
                genel.append("%s (%s)" % (h, ip))
            continue
        if ag.version != 4:
            raise Hata("IPv6 hedefleri desteklenmiyor: %s" % h)
        if ag.num_addresses > 65536:
            raise Hata("%s çok büyük. En fazla /16 taranabilir; ağı bölün." % h)
        if ag.num_addresses == 1:
            tekiller.append(str(ag.network_address))
        else:
            aglar.append(str(ag))
        # Aralığın bir kısmı bile genel ise izin iste
        if ag.is_global or not ag.is_private:
            genel.append(h)
    if genel and not yetkili:
        raise Hata("Şu hedefler internete açık (genel) IP: %s\n    Bu sistemler size aitse veya "
                   "yazılı izniniz varsa komuta --yetkiliyim ekleyin." % ", ".join(genel))
    return aglar, tekiller


def genel_mi(ip):
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


# --------------------------------------------------------------------------- nmap

def tcp_portlari(adet):
    """nmap-services içinden en yaygın N TCP portu + riskli ek portlar."""
    yollar = [os.path.join(d, "nmap-services") for d in
              (os.environ.get("NMAPDIR", ""), "/usr/share/nmap", "/usr/local/share/nmap") if d]
    for yol in yollar:
        if os.path.exists(yol):
            satirlar = []
            with open(yol, encoding="utf-8", errors="replace") as f:
                for s in f:
                    p = s.split()
                    if len(p) >= 3 and p[1].endswith("/tcp") and not s.startswith("#"):
                        try:
                            satirlar.append((float(p[2]), int(p[1][:-4])))
                        except ValueError:
                            continue
            satirlar.sort(reverse=True)
            secilen = {p for _, p in satirlar[:adet]} | set(EK_PORTLAR)
            return ",".join(map(str, sorted(secilen)))
    raise Hata("nmap-services dosyası bulunamadı; nmap kurulumunu kontrol edin.")


def nmap_calistir(hedefler, secenekler, haric):
    fd, yol = tempfile.mkstemp(suffix=".xml")
    os.close(fd)
    komut = ["nmap", "-oX", yol, "-iL", "-", "--stats-every", "60s"] + secenekler
    if haric:
        komut += ["--exclude", ",".join(haric)]
    try:
        p = subprocess.Popen(komut, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, text=True, errors="replace")
        p.stdin.write("\n".join(hedefler) + "\n")
        p.stdin.close()
        kuyruk = []
        for satir in p.stdout:
            satir = satir.strip()
            if satir:
                kuyruk = (kuyruk + [satir])[-8:]
            if "% done" in satir:
                bilgi("  " + satir)
        if p.wait() != 0:
            raise Hata("nmap hata verdi:\n    " + "\n    ".join(kuyruk))
        return ET.parse(yol).getroot()
    except ET.ParseError:
        raise Hata("nmap çıktısı okunamadı (tarama yarıda kesilmiş olabilir).")
    finally:
        if os.path.exists(yol):
            os.unlink(yol)


def tablo(el):
    """nmap script XML'ini sözlük/listeye çevirir."""
    sonuc, sirali = {}, []
    for c in el:
        if c.tag not in ("table", "elem"):
            continue
        deger = tablo(c) if c.tag == "table" else (c.text or "")
        if c.get("key") is not None:
            sonuc[c.get("key")] = deger
        else:
            sirali.append(deger)
    return sonuc if sonuc else sirali


def xml_isle(kok, hostlar, uyarilar):
    for h in kok.findall("host"):
        adresler = {a.get("addrtype"): a for a in h.findall("address")}
        if "ipv4" not in adresler:
            continue
        ip = adresler["ipv4"].get("addr")
        if h.get("timedout") == "true":
            uyarilar.append("%s: tarama zaman aşımına uğradı, sonuçları eksik. Bu adresi ayrıca tarayın." % ip)
        durum = h.find("status")
        if durum is None or durum.get("state") != "up":
            continue
        k = hostlar.setdefault(ip, {"ip": ip, "ad": "", "mac": "", "os": "", "portlar": [], "betikler": {}})
        adlar = [x.get("name") for x in h.findall("hostnames/hostname")
                 if x.get("name")]
        kullanici = [x.get("name") for x in h.findall("hostnames/hostname") if x.get("type") == "user"]
        k["ad"] = k["ad"] or (kullanici or adlar or [""])[0]
        if "mac" in adresler:
            k["mac"] = (adresler["mac"].get("addr") + " " + (adresler["mac"].get("vendor") or "")).strip()
        os_el = h.find("os/osmatch")
        if os_el is not None:
            k["os"] = "%s (%%%s)" % (os_el.get("name"), os_el.get("accuracy"))
        for s in h.findall("hostscript/script"):
            k["betikler"][s.get("id")] = {"cikti": s.get("output") or "", "veri": tablo(s)}
        for p in h.findall("ports/port"):
            if p.find("state").get("state") != "open":
                continue
            s = p.find("service")
            al = (lambda a: (s.get(a) or "") if s is not None else "")
            k["portlar"].append({
                "port": int(p.get("portid")), "proto": p.get("protocol"), "servis": al("name"),
                "urun": al("product"), "surum": al("version"), "ek": al("extrainfo"),
                "tls": al("tunnel") == "ssl",
                "cpe": [c.text for c in p.findall("service/cpe") if c.text],
                "betikler": {x.get("id"): {"cikti": x.get("output") or "", "veri": tablo(x)}
                             for x in p.findall("script")},
            })


def ag_tara(aglar, tekiller, args, uyarilar):
    profil = PROFILLER[args.profil]
    root = os.geteuid() == 0
    hostlar = {}
    ortak = ["-sV", "--script", NMAP_BETIKLERI, "-T%d" % args.zamanlama,
             "--max-retries", "2", "--host-timeout", profil["sure"]]
    portlar = ["-p-"] if profil["tcp"] is None else ["-p", tcp_portlari(profil["tcp"])]
    if root:
        tcp = ["-sS", "-O", "--osscan-limit"]
    else:
        tcp = ["-sT"]
        uyarilar.append("Tarama root yetkisi olmadan çalıştı: UDP portları ve işletim sistemi tespiti atlandı.")
    # Tek tek yazılan hedefler ping'e yanıt vermese de taranır; ağlarda önce canlı host aranır.
    gruplar = [(aglar, ["-Pn"] if args.pingsiz else []), (tekiller, ["-Pn"])]
    for hedefler, kesif in gruplar:
        if not hedefler:
            continue
        bilgi("TCP taraması: %s" % ", ".join(hedefler))
        xml_isle(nmap_calistir(hedefler, kesif + tcp + portlar + ortak, args.haric), hostlar, uyarilar)
        if root and profil["udp"]:
            bilgi("UDP taraması: %s" % ", ".join(hedefler))
            udp = ["-sU", "-p", profil["udp"], "--version-intensity", "2"]
            xml_isle(nmap_calistir(hedefler, kesif + udp + ortak, args.haric), hostlar, uyarilar)
    return dict(sorted(hostlar.items(), key=lambda x: ipaddress.ip_address(x[0])))


# --------------------------------------------------------------------------- ağ kuralları

def duz_metin(veri):
    return json.dumps(veri, ensure_ascii=False)


def tls_kontrol(host, p, dis, simdi):
    ip, port, cikti = host["ip"], "%d/tcp" % p["port"], []
    sifre = p["betikler"].get("ssl-enum-ciphers", {}).get("veri")
    if isinstance(sifre, dict):
        eski = [v for v in ("SSLv3", "TLSv1.0", "TLSv1.1") if v in sifre]
        if eski:
            sev = "Yüksek" if "SSLv3" in eski else ("Orta" if dis else "Düşük")
            cikti.append(bulgu("tls-eski", sev, ip, port, "Desteklenen: " + ", ".join(eski)))
        zayif = set()
        for v, t in sifre.items():
            for c in (t.get("ciphers", []) if isinstance(t, dict) else []):
                ad = c.get("name", "") if isinstance(c, dict) else ""
                if re.search(r"RC4|3DES|_DES_|NULL|EXPORT|_anon_", ad):
                    zayif.add(ad)
        if zayif:
            cikti.append(bulgu("tls-zayif-sifre", "Orta", ip, port, ", ".join(sorted(zayif)[:8])))
    s = p["betikler"].get("ssl-cert", {}).get("veri")
    if isinstance(s, dict):
        konu = s.get("subject") if isinstance(s.get("subject"), dict) else {}
        cn = konu.get("commonName", "?")
        bitis = (s.get("validity") or {}).get("notAfter", "") if isinstance(s.get("validity"), dict) else ""
        try:
            gun = (dt.datetime.strptime(bitis[:19], "%Y-%m-%dT%H:%M:%S") - simdi).days
        except ValueError:
            gun = None
        if gun is not None and gun < 0:
            cikti.append(bulgu("sertifika-gecersiz", "Yüksek" if dis else "Orta", ip, port,
                               "CN=%s, bitiş: %s" % (cn, bitis[:10])))
        elif gun is not None and gun < 30:
            cikti.append(bulgu("sertifika-yakinda", "Orta" if dis else "Düşük", ip, port,
                               "CN=%s, bitiş: %s (%d gün)" % (cn, bitis[:10], gun)))
        if konu and konu == s.get("issuer"):
            cikti.append(bulgu("sertifika-kendinden", "Orta" if dis else "Düşük", ip, port, "CN=%s" % cn))
        anahtar = s.get("pubkey") if isinstance(s.get("pubkey"), dict) else {}
        imza = s.get("sig_algo", "")
        bit = anahtar.get("bits", "")
        if (anahtar.get("type") == "rsa" and bit.isdigit() and int(bit) < 2048) or re.search("md5|sha1", imza, re.I):
            cikti.append(bulgu("sertifika-zayif", "Orta", ip, port,
                               "Anahtar: %s %s bit, imza: %s" % (anahtar.get("type", "?"), bit, imza)))
    return cikti


def servis_kontrol(host, p, dis):
    ip, no, cikti = host["ip"], p["port"], []
    port = "%d/%s" % (no, p["proto"])
    b = p["betikler"]
    metin = (lambda ad: b.get(ad, {}).get("cikti", ""))
    ekle = (lambda *a, **k: cikti.append(bulgu(*a, **k)))
    ad = p["servis"]

    if ad == "telnet":
        ekle("telnet", "Kritik" if dis else "Yüksek", ip, port, p["urun"])
    if ad == "ftp":
        if "login allowed" in metin("ftp-anon"):
            ekle("ftp-anonim", "Yüksek" if dis else "Orta", ip, port, "Anonim oturum kabul edildi")
        ekle("ftp", "Orta" if dis else "Düşük", ip, port, (p["urun"] + " " + p["surum"]).strip())
    if no in (512, 513, 514) and p["proto"] == "tcp" and ad in ("exec", "login", "shell"):
        ekle("r-servis", "Yüksek", ip, port, ad)
    if no == 69 and p["proto"] == "udp":
        ekle("tftp", "Yüksek" if dis else "Orta", ip, port)
    if metin("snmp-sysdescr"):
        ekle("snmp-public", "Yüksek", ip, port, metin("snmp-sysdescr").strip()[:200])
    if "Native RDP: SUCCESS" in metin("rdp-enum-encryption"):
        ekle("rdp-nla", "Yüksek" if dis else "Orta", ip, port, "Native RDP güvenlik katmanı kabul edildi")
    if "Version" in metin("redis-info"):
        ekle("redis-acik", "Kritik", ip, port, "INFO komutu parolasız yanıtlandı")
    if "totalSize" in metin("mongodb-info"):
        ekle("mongodb-acik", "Kritik", ip, port, "Veritabanı listesi parolasız okundu")
    if re.search(r"Process ID|Uptime", metin("memcached-info")):
        ekle("memcached-acik", "Kritik" if dis else "Yüksek", ip, port, "İstatistikler parolasız okundu")
    if re.search(r"None \(1\)", metin("vnc-info")):
        ekle("vnc-parolasiz", "Kritik", ip, port, "Güvenlik türü: None")
    nfs = metin("nfs-showmount")
    if re.search(r"\s(\*|\(everyone\)|0\.0\.0\.0/0)", nfs):
        ekle("nfs-herkese", "Yüksek", ip, port, nfs.strip()[:300])
    if dis and "enabled" in metin("dns-recursion"):
        ekle("dns-recursion", "Orta", ip, port, metin("dns-recursion").strip())
    algo = b.get("ssh2-enum-algos", {}).get("veri")
    if isinstance(algo, dict):
        zayif = []
        for liste in algo.values():
            for a in liste if isinstance(liste, list) else []:
                if re.search(r"group1-sha1|group14-sha1|group-exchange-sha1|^ssh-dss|arcfour|3des|-cbc|hmac-md5|sha1-96", a) \
                        and a not in zayif:
                    zayif.append(a)
        if zayif:
            ekle("ssh-zayif", "Orta" if dis else "Düşük", ip, port, ", ".join(zayif))
    if dis and no in RISKLI_SERVISLER:
        ekle("servis-internete-acik", "Yüksek", ip, port, RISKLI_SERVISLER[no])
    return cikti


def host_kontrol(host):
    cikti, b = [], host["betikler"]
    if "SMBv1" in b.get("smb-protocols", {}).get("cikti", ""):
        cikti.append(bulgu("smbv1", "Yüksek", host["ip"], "445/tcp", "NT LM 0.12 (SMBv1) kabul edildi"))
    if "not required" in b.get("smb2-security-mode", {}).get("cikti", "") or \
            re.search(r"message_signing: (disabled|supported)", b.get("smb-security-mode", {}).get("cikti", "")):
        cikti.append(bulgu("smb-imza", "Orta", host["ip"], "445/tcp", "İmzalama etkin fakat zorunlu değil veya kapalı"))
    return cikti


# --------------------------------------------------------------------------- HTTP

def http_al(ip, ad, port, tls, yol):
    """Yönlendirme izlemeden tek GET. (durum, başlık listesi, gövde) ya da None."""
    try:
        if tls:
            # Kendinden imzalı/eski yapılandırmalar da incelenebilsin diye doğrulama kapalı;
            # hiçbir kimlik bilgisi gönderilmez.
            ctx = ssl._create_unverified_context()
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", DeprecationWarning)
                ctx.minimum_version = ssl.TLSVersion.TLSv1
            ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
            ham = socket.create_connection((ip, port), timeout=7)
            try:
                soket = ctx.wrap_socket(ham, server_hostname=ad or None)
            except Exception:
                ham.close()
                raise
            c = http.client.HTTPConnection(ip, port, timeout=7)
            c.sock = soket
        else:
            c = http.client.HTTPConnection(ip, port, timeout=7)
        try:
            c.request("GET", yol, headers={"Host": ad or ip, "User-Agent": "agdenetim/" + SURUM,
                                           "Connection": "close"})
            y = c.getresponse()
            return y.status, y.getheaders(), y.read(200000).decode("utf-8", "replace")
        finally:
            c.close()
    except (OSError, http.client.HTTPException, ValueError):
        return None


def http_kontrol(host, p, dis):
    ip, no, tls, cikti = host["ip"], p["port"], p["tls"] or p["servis"] == "https", []
    port = "%d/tcp" % no
    ekle = (lambda *a, **k: cikti.append(bulgu(*a, **k)))

    def al(yol):
        yanit = http_al(ip, host["ad"], no, tls, yol)
        if yanit is None or yanit[0] >= 500:
            p["http_hata"] = True  # sunucu hatasında önceki web bulguları 'kapandı' sayılmaz
        return yanit

    # Oturumsuz açık veri/yönetim API'leri
    for ozel, yol, imza, kimlik in ((9200, "/", '"cluster_name"', "elasticsearch-acik"),
                                    (2375, "/version", '"ApiVersion"', "docker-acik"),
                                    (2379, "/v2/keys/", '"action"', "etcd-acik")):
        if no == ozel:
            y = al(yol)
            if y and y[0] == 200 and imza in y[2]:
                ekle(kimlik, "Kritik", ip, port, "GET %s isteği kimlik doğrulaması olmadan yanıtlandı" % yol)
                return cikti
    y = al("/")
    if not y:
        return cikti
    durum, basliklar, govde = y
    bas = {}
    for k, v in basliklar:
        bas.setdefault(k.lower(), []).append(v)
    konum = bas.get("location", [""])[0]
    https_yon = konum.lower().startswith("https://")
    if not tls and not https_yon:
        if re.search(r"<input[^>]+type=[\"']?password", govde, re.I):
            ekle("http-parola", "Yüksek" if dis else "Orta", ip, port, "GET / yanıtında parola alanı var")
        else:
            ekle("http-sifresiz", "Orta" if dis else "Düşük", ip, port, "GET / → HTTP %d, HTTPS yönlendirmesi yok" % durum)
    if durum == 200 and "text/html" in bas.get("content-type", [""])[0]:
        eksik = [ad for ad in ("Content-Security-Policy", "X-Content-Type-Options") if ad.lower() not in bas]
        if "x-frame-options" not in bas and "frame-ancestors" not in " ".join(bas.get("content-security-policy", [])):
            eksik.append("X-Frame-Options")
        if tls and "strict-transport-security" not in bas:
            eksik.append("Strict-Transport-Security")
        if eksik:
            ekle("http-basliklar", "Düşük", ip, port, "Eksik: " + ", ".join(eksik))
    kotu = []
    for c in bas.get("set-cookie", []):
        nit = [x.strip().lower() for x in c.split(";")[1:]]
        eks = [n for n, k in (("HttpOnly", "httponly"), ("Secure", "secure")) if k not in nit]
        if eks:
            kotu.append("%s (%s yok)" % (c.split("=")[0].strip()[:60], ", ".join(eks)))
    if kotu:
        ekle("http-cerez", "Düşük", ip, port, "; ".join(kotu[:5]))
    sunucu = ", ".join(bas.get("server", []) + bas.get("x-powered-by", []))
    if re.search(r"/\d+\.\d+", sunucu):
        ekle("http-surum", "Bilgi", ip, port, sunucu[:200])
    if re.search(r"<title>(Index of|Directory listing for) /", govde, re.I):
        ekle("http-dizin", "Orta", ip, port, "GET / dizin içeriğini listeliyor")
    y = al("/.git/HEAD")
    if y and y[0] == 200 and re.match(r"ref: refs/|[0-9a-f]{40}\s*$", y[2]):
        ekle("http-git", "Yüksek", ip, port, "GET /.git/HEAD → 200")
    y = al("/.env")
    if y and y[0] == 200 and re.search(r"^[A-Z][A-Z0-9_]+=", y[2], re.M) and "<html" not in y[2].lower():
        ekle("http-env", "Kritik", ip, port, "GET /.env → 200")
    y = al("/server-status")
    if y and y[0] == 200 and "Apache Server Status" in y[2]:
        ekle("http-status", "Orta", ip, port, "GET /server-status → 200")
    return cikti


# --------------------------------------------------------------------------- CVE

def cpe23(cpe22):
    """cpe:/a:openbsd:openssh:8.9p1 -> [cpe:2.3:a:openbsd:openssh:8.9:p1]; sürüm yoksa []."""
    p = [urllib.parse.unquote(x) for x in cpe22.replace("cpe:/", "", 1).split(":")]
    if len(p) < 4 or not re.match(r"\d", p[3]):
        return []
    if cpe22 in GUVENILMEZ_CPE:
        return []
    tur, uretici, urun, surum = p[:4]
    surum = DAGITIM_EKI_RE.sub("", surum)
    guncelleme = p[4] if len(p) > 4 and p[4] else "*"
    m = re.match(r"^(\d+(?:\.\d+)*)(p\d+)$", surum)
    if m and urun == "openssh":
        surum, guncelleme = m.groups()
    kac = (lambda s: s if s == "*" else re.sub(r"([^A-Za-z0-9_.\-\\])", r"\\\1", s.lower()))
    adlar = CPE_ESLEME.get("%s:%s" % (uretici, urun), ["%s:%s" % (uretici, urun)])
    return ["cpe:2.3:%s:%s:%s:%s" % (tur, ad, kac(surum), kac(guncelleme)) for ad in adlar]


def json_al(url, basliklar=None):
    istek = urllib.request.Request(url, headers=dict({"User-Agent": "agdenetim/" + SURUM}, **(basliklar or {})))
    with urllib.request.urlopen(istek, timeout=45) as y:
        return json.loads(y.read().decode("utf-8"))


def cvss(cve):
    """En yeni CVSS sürümündeki en yüksek puan."""
    m = cve.get("metrics", {})
    for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        puanlar = [x["cvssData"]["baseScore"] for x in m.get(k, []) if "baseScore" in x.get("cvssData", {})]
        if puanlar:
            return float(max(puanlar))
    return None


def urun_etkileniyor(cve, cpe):
    """Ürün, CVE'nin yalnızca 'birlikte çalıştığı ortam' olarak geçiyorsa ele."""
    onek = ":".join(cpe.split(":")[:5]) + ":"
    for yap in cve.get("configurations", []):
        for dugum in yap.get("nodes", []):
            for m in dugum.get("cpeMatch", []):
                if m.get("vulnerable") and m.get("criteria", "").startswith(onek):
                    return True
    return False


class CveKaynagi:
    def __init__(self, dizin):
        self.dizin, self.anahtar, self.son = dizin, os.environ.get("NVD_API_KEY", "").strip(), 0.0
        self.hatalar = []

    def sorgula(self, cpe):
        yol = os.path.join(self.dizin, hashlib.sha256(cpe.encode()).hexdigest()[:24] + ".json")
        try:
            if time.time() - os.path.getmtime(yol) < ONBELLEK_SURESI:
                with open(yol, encoding="utf-8") as f:
                    return json.load(f)
        except (OSError, ValueError):
            pass
        url = NVD_URL + "?" + urllib.parse.urlencode({"virtualMatchString": cpe})
        # NVD sınırı: 30 sn'de anahtarsız 5, anahtarla 50 istek
        ara = 0.7 if self.anahtar else 6.5
        for deneme in range(3):
            time.sleep(max(0, self.son + ara - time.time()))
            self.son = time.time()
            try:
                veri = json_al(url, {"apiKey": self.anahtar} if self.anahtar else None)
                break
            except (OSError, ValueError) as e:
                kod = getattr(e, "code", None)
                if deneme == 2 or kod == 404 or (kod is None and deneme == 1):
                    self.hatalar.append("%s: %s" % (cpe, e))
                    return None
                time.sleep(10 * (deneme + 1))
        cikti = []
        for z in veri.get("vulnerabilities", []):
            c = z["cve"]
            if c.get("vulnStatus") == "Rejected" or not urun_etkileniyor(c, cpe):
                continue
            ozet = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
            cikti.append({"id": c["id"], "puan": cvss(c), "kev": bool(c.get("cisaExploitAdd")),
                          "ozet": ozet[:300], "epss": None})
        try:
            os.makedirs(self.dizin, mode=0o700, exist_ok=True)
            with open(yol + ".tmp", "w", encoding="utf-8") as f:
                json.dump(cikti, f)
            os.replace(yol + ".tmp", yol)
        except OSError:
            pass  # önbellek yazılamazsa yalnızca bir sonraki tarama yavaşlar
        return cikti

    def epss_ekle(self, cveler):
        kimlikler = sorted({c["id"] for c in cveler})
        puan = {}
        for i in range(0, len(kimlikler), 80):
            try:
                v = json_al(EPSS_URL + "?" + urllib.parse.urlencode({"cve": ",".join(kimlikler[i:i + 80])}))
                puan.update({x["cve"]: float(x["epss"]) for x in v.get("data", [])})
            except (OSError, ValueError, KeyError) as e:
                self.hatalar.append("EPSS puanları alınamadı: %s" % e)
                break
        for c in cveler:
            c["epss"] = puan.get(c["id"])


def puan_seviye(p):
    return "Kritik" if p >= 9 else "Yüksek" if p >= 7 else "Orta" if p >= 4 else "Düşük"


def cve_tara(hostlar, kaynak):
    # Aynı ürün birden çok üretici adıyla geçebilir (redis:redis, redislabs:redis); tek bulguda birleştir.
    istekler = {}
    # Bir servis dağıtım paketi olduğunu gösteriyorsa aynı konaktaki diğer servisler de büyük olasılıkla öyledir.
    dagitimli = {h["ip"] for h in hostlar.values() for p in h["portlar"]
                 if DAGITIM_RE.search(" ".join((p["surum"], p["ek"])))}
    for h in hostlar.values():
        for p in h["portlar"]:
            urunler = {}
            for ham in p["cpe"]:
                if ham.startswith("cpe:/a:"):
                    for c in cpe23(ham):
                        urunler.setdefault(tuple(c.split(":")[4:7]), []).append(c)
            for cpeler in urunler.values():
                istekler.setdefault(tuple(sorted(set(cpeler))), []).append((h, p))
    if istekler:
        bilgi("CVE sorgusu: %d ürün/sürüm%s" % (len(istekler), "" if kaynak.anahtar else
              " (NVD API anahtarı yok, sorgu başına ~6 sn)"))
    cikti, tumu = [], []
    for cpeler, yerler in istekler.items():
        cveler = list({c["id"]: c for cpe in cpeler for c in kaynak.sorgula(cpe) or []}.values())
        if not cveler:
            continue
        cveler.sort(key=lambda c: (c["kev"], c["puan"] or 0), reverse=True)
        tumu += cveler
        parca = cpeler[0].split(":")
        for h, p in yerler:
            en = max((c["puan"] or 0) for c in cveler)
            kev = any(c["kev"] for c in cveler)
            sev = "Kritik" if kev else puan_seviye(en)
            dagitim = h["ip"] in dagitimli
            guven, not_ = "Orta", "Eşleşme servis başlığındaki sürüme dayanır; paketi sunucuda doğrulayın."
            if dagitim:
                guven = "Düşük"
                not_ = ("Paket bir Linux dağıtımından geliyor. Dağıtımlar düzeltmeleri sürüm numarasını değiştirmeden "
                        "eklediği için bu CVE'lerin bir kısmı zaten kapatılmış olabilir. Bu nedenle seviye, CVSS puanı "
                        "%.1f olmasına rağmen düşürüldü. Sunucuda --yerel veya --ssh denetimi çalıştırarak kesinleştirin." % en)
                sev = "Yüksek" if kev else (sev if en < 7 else "Orta")
            surum = parca[5] + ("" if parca[6] == "*" else parca[6])
            surum = surum.replace("\\", "")
            urun = p["urun"] or parca[4]
            cikti.append(bulgu(
                "cve-%s-%s" % (parca[4], surum), sev, h["ip"], "%d/%s" % (p["port"], p["proto"]),
                (p["urun"] + " " + p["surum"] + " " + p["ek"]).strip(), guven,
                baslik="%s %s için bilinen açıklar (%d CVE)" % (urun, surum, len(cveler)),
                aciklama=not_, cveler=cveler,
                oneri="%s yazılımını üreticinin veya dağıtımın desteklediği en güncel sürüme yükseltin." % urun))
    if tumu:
        kaynak.epss_ekle(tumu)
    return cikti


# --------------------------------------------------------------------------- yerel denetim

def calistir(*komut):
    try:
        return subprocess.run(komut, capture_output=True, text=True, errors="replace", timeout=120,
                              env=dict(os.environ, LC_ALL="C", PATH="/usr/sbin:/usr/bin:/sbin:/bin"))
    except (OSError, subprocess.TimeoutExpired):
        return None


def oku(yol):
    try:
        with open(yol, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return None


def yerel_denetim():
    """Bu makineyi salt okunur olarak denetler. Hiçbir ayarı değiştirmez."""
    ad, b, atlanan = socket.gethostname(), [], []
    root = os.geteuid() == 0
    ekle = (lambda k, s, kanit="", **e: b.append(bulgu(k, s, ad, "yerel", kanit, **e)))
    osr = dict(re.findall(r'^(\w+)="?([^"\n]*)"?$', oku("/etc/os-release") or "", re.M))

    r = calistir("apt-get", "-s", "-o", "Debug::NoLocking=1", "dist-upgrade")
    if r and r.returncode == 0:
        paket = [s.split()[1] for s in r.stdout.splitlines() if s.startswith("Inst ") and re.search(r"-security|Debian-Security", s)]
        if paket:
            ekle("yerel-guncelleme", "Yüksek", "%d paket: %s%s" % (
                len(paket), ", ".join(paket[:25]), " ..." if len(paket) > 25 else ""))
        zamanlar = [os.path.getmtime(y) for y in ("/var/lib/apt/periodic/update-success-stamp", "/var/lib/apt/lists")
                    if os.path.exists(y)]
        if not zamanlar or time.time() - max(zamanlar) > 7 * 86400:
            ekle("yerel-paket-listesi", "Orta", "Son güncelleme: %s" % (
                dt.date.fromtimestamp(max(zamanlar)) if zamanlar else "bilinmiyor"))
    else:
        atlanan.append("bekleyen güncellemeler (apt çalıştırılamadı)")
    if os.path.exists("/var/run/reboot-required"):
        ekle("yerel-yeniden-baslat", "Orta", (oku("/var/run/reboot-required.pkgs") or "").replace("\n", " ")[:200])

    tablo_csv = oku("/usr/share/distro-info/%s.csv" % osr.get("ID", "ubuntu"))
    if tablo_csv:
        for s in csv.DictReader(tablo_csv.splitlines()):
            bitis = s.get("eol-server") or s.get("eol") or ""
            if s.get("series") == osr.get("VERSION_CODENAME") and bitis and bitis < dt.date.today().isoformat():
                ekle("yerel-eol", "Yüksek", "%s, standart destek bitişi: %s" % (osr.get("PRETTY_NAME", ""), bitis))
    else:
        atlanan.append("işletim sistemi destek süresi (distro-info-data paketi yok)")

    r = calistir("apt-config", "dump", "APT::Periodic::Unattended-Upgrade")
    if r is not None and not re.search(r'"[1-9]\d*"', r.stdout):
        ekle("yerel-otomatik", "Orta", r.stdout.strip() or "Ayar tanımlı değil")

    if root:
        ufw, nft, ipt = calistir("ufw", "status"), calistir("nft", "list", "ruleset"), calistir("iptables", "-S", "INPUT")
        etkin = ((ufw and "Status: active" in ufw.stdout)
                 or (nft and re.search(r"hook input[^\n]*policy drop|chain \w*[Ii][Nn][Pp][Uu][Tt]\w*[^}]*\b(drop|reject)\b", nft.stdout))
                 or (ipt and re.search(r"-P INPUT DROP|-j (DROP|REJECT)", ipt.stdout)))
        if not etkin:
            ekle("yerel-ufw", "Orta", guven="Orta")
        for s in (oku("/etc/shadow") or "").splitlines():
            p = s.split(":")
            if len(p) > 1 and p[1] == "":
                ekle("yerel-bos-parola", "Kritik", "Hesap: " + p[0])
        r = calistir("sshd", "-T")
        if r and r.returncode == 0:
            ayar = dict(x.split(None, 1) for x in r.stdout.splitlines() if " " in x)
            parola = ayar.get("passwordauthentication") == "yes"
            if ayar.get("permitrootlogin") == "yes" and parola:
                ekle("yerel-ssh-root", "Yüksek", "PermitRootLogin yes, PasswordAuthentication yes")
            if parola:
                ekle("yerel-ssh-parola", "Orta", "PasswordAuthentication yes")
            if ayar.get("permitemptypasswords") == "yes":
                ekle("yerel-ssh-bos", "Kritik", "PermitEmptyPasswords yes")
        elif shutil.which("sshd") or os.path.exists("/usr/sbin/sshd"):
            atlanan.append("SSH yapılandırması (sshd -T çalışmadı)")
    else:
        atlanan.append("güvenlik duvarı, SSH yapılandırması ve boş parola kontrolü (root yetkisi gerekir)")

    uid0 = [s.split(":")[0] for s in (oku("/etc/passwd") or "").splitlines()
            if s.count(":") >= 6 and s.split(":")[2] == "0" and s.split(":")[0] != "root"]
    if uid0:
        ekle("yerel-uid0", "Kritik", "Hesaplar: " + ", ".join(uid0))
    if os.path.exists("/etc/shadow") and os.stat("/etc/shadow").st_mode & 0o004:
        ekle("yerel-shadow", "Kritik", "İzinler: %o" % (os.stat("/etc/shadow").st_mode & 0o777))

    kotu = []
    for anahtar, kabul in (("net.ipv4.tcp_syncookies", "12"), ("net.ipv4.conf.all.accept_redirects", "0"),
                           ("net.ipv4.conf.all.accept_source_route", "0"), ("kernel.randomize_va_space", "2"),
                           ("fs.protected_symlinks", "1"), ("fs.protected_hardlinks", "1")):
        v = oku("/proc/sys/" + anahtar.replace(".", "/"))
        if v is not None and v.strip() not in kabul:
            kotu.append("%s = %s (önerilen %s)" % (anahtar, v.strip(), kabul[0]))
    if kotu:
        ekle("yerel-sysctl", "Düşük", "; ".join(kotu))

    r = calistir("ss", "-H", "-tuln" + ("p" if root else ""))
    if r and r.returncode == 0:
        dinleyen = []
        for s in r.stdout.splitlines():
            p = s.split()
            if len(p) >= 5 and re.match(r"(0\.0\.0\.0|\*|\[::\])(%\S+)?:", p[4]):
                sur = re.search(r'\(\("([^"]+)"', s)
                oge = "%s/%s%s" % (p[4].rsplit(":", 1)[1], p[0], " (%s)" % sur.group(1) if sur else "")
                if oge not in dinleyen:
                    dinleyen.append(oge)
        if dinleyen:
            ekle("yerel-dinleyen", "Bilgi", ", ".join(dinleyen))
    else:
        atlanan.append("dinleyen servisler (ss komutu yok)")
    return {"ad": ad, "os": osr.get("PRETTY_NAME", ""), "bulgular": b, "atlanan": atlanan}


def ssh_denetim(hedef):
    """Bu betiği SSH üzerinden uzak sunucuda bellekten çalıştırır; oraya dosya yazmaz."""
    if not re.match(r"^[A-Za-z0-9_][A-Za-z0-9_.@-]*(:\d+)?$", hedef):
        raise Hata("Geçersiz SSH hedefi: %r (biçim: kullanici@sunucu[:port])" % hedef)
    adres, _, port = hedef.partition(":")
    uzak = ("if sudo -n true </dev/null 2>/dev/null; then sudo -n python3 - --yerel-json; "
            "else python3 - --yerel-json; fi")
    with open(os.path.abspath(__file__), "rb") as f:
        kaynak = f.read()
    komut = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10"] + (["-p", port] if port else []) + [adres, uzak]
    try:
        r = subprocess.run(komut, input=kaynak, capture_output=True, timeout=300)
    except subprocess.TimeoutExpired:
        raise Hata("%s: SSH denetimi zaman aşımına uğradı" % hedef)
    except OSError as e:
        raise Hata("ssh çalıştırılamadı: %s" % e)
    if r.returncode != 0:
        satirlar = r.stderr.decode("utf-8", "replace").strip().splitlines()
        raise Hata("%s: SSH denetimi başarısız: %s" % (hedef, satirlar[-1] if satirlar else "bilinmeyen hata"))
    try:
        veri = json.loads(r.stdout.decode("utf-8").strip().splitlines()[-1])
    except (ValueError, IndexError):
        raise Hata("%s: SSH denetiminin çıktısı okunamadı" % hedef)
    # Aynı makine adına sahip sunucular karışmasın
    veri["ad"] = "%s (%s)" % (veri["ad"], adres.split("@")[-1])
    for b in veri["bulgular"]:
        b["host"] = veri["ad"]
    return veri


# --------------------------------------------------------------------------- karşılaştırma

VARLIK_BULGULARI = {"telnet", "ftp", "r-servis", "tftp", "servis-internete-acik"}


def anahtar(b):
    return "%s|%s|%s" % (b["kimlik"], b["host"], b["port"])


def karsilastir(rapor, onceki):
    """Yeni ve kapanan bulguları hesaplar. Bu kez ölçülemeyen bulgu 'kapandı' sayılmaz."""
    if not onceki:
        return None
    eski = {anahtar(b): b for b in onceki["bulgular"]}
    yeni = {anahtar(b): b for b in rapor["bulgular"]}
    acilan = [b for k, b in yeni.items() if k not in eski]
    yeni_cve = []
    for k, b in yeni.items():
        if k in eski:
            fark = sorted({c["id"] for c in b["cveler"]} - {c["id"] for c in eski[k]["cveler"]})
            if fark:
                yeni_cve.append({"baslik": b["baslik"], "host": b["host"], "port": b["port"], "cveler": fark})
    gorulen = set(rapor["hostlar"]) | {y["ad"] for y in rapor["yerel"]}
    kapanan, belirsiz = [], []
    for k, b in eski.items():
        if k in yeni:
            continue
        olculdu = b["host"] in gorulen and not (b["kimlik"].startswith("cve-") and not rapor["cve_tamam"])
        # Port bu kez açık görülmediyse ayar ölçülememiştir. Servisin varlığı bulgunun kendisiyse
        # (ör. Telnet) portun kapanması çözümdür; ancak konaktan en az bir açık port görülmelidir.
        if olculdu and b["port"] and b["host"] in rapor["hostlar"]:
            acik = {"%d/%s" % (p["port"], p["proto"]) for p in rapor["hostlar"][b["host"]]["portlar"]}
            if b["port"] not in acik:
                olculdu = bool(acik) and b["kimlik"] in VARLIK_BULGULARI
            elif b["kimlik"].startswith("http-"):
                olculdu = not any(p.get("http_hata") for p in rapor["hostlar"][b["host"]]["portlar"]
                                  if "%d/%s" % (p["port"], p["proto"]) == b["port"])
        (kapanan if olculdu else belirsiz).append(b)
    return {"tarih": onceki["baslangic"], "acilan": acilan, "kapanan": kapanan,
            "belirsiz": belirsiz, "yeni_cve": yeni_cve}


def onceki_rapor(dizin, imza):
    if not os.path.isdir(dizin):
        return None
    for ad in sorted((a for a in os.listdir(dizin) if re.match(r"rapor-\d{8}-\d{6}\.json$", a)), reverse=True):
        try:
            with open(os.path.join(dizin, ad), encoding="utf-8") as f:
                r = json.load(f)
            if r.get("imza") == imza:
                return r
        except (OSError, ValueError):
            continue
    return None


# --------------------------------------------------------------------------- rapor

STIL = """
:root{--m:#1c2430;--s:#5b6675;--c:#d9dee5;--z:#f5f7f9;--v:#1f4e79}
*{box-sizing:border-box}body{margin:0;background:#fff;color:var(--m);font:15px/1.55 "Segoe UI",Ubuntu,"Noto Sans",Arial,sans-serif}
main{max-width:1040px;margin:0 auto;padding:36px 24px 60px}
h1{font-size:27px;margin:0 0 4px}h2{font-size:20px;margin:40px 0 12px;padding-bottom:6px;border-bottom:2px solid var(--m)}
h3{font-size:16.5px;margin:0}p{margin:6px 0}.s{color:var(--s)}a{color:var(--v)}
.say{display:grid;grid-template-columns:repeat(5,1fr);border:1px solid var(--c);margin:22px 0 8px}
.say div{padding:12px 14px;border-left:1px solid var(--c);border-top:5px solid var(--r)}.say div:first-child{border-left:0}
.say b{display:block;font-size:28px;line-height:1.2}
.kay{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:13.5px}
th,td{text-align:left;vertical-align:top;padding:7px 9px;border-bottom:1px solid var(--c);overflow-wrap:break-word}
th{background:var(--z);font-weight:600}td.k,th.k{white-space:nowrap;overflow-wrap:normal}
.e{display:inline-block;padding:1px 9px;border-radius:3px;color:#fff;background:var(--r);font-size:12.5px;font-weight:600;white-space:nowrap}
.Kritik{--r:#8b1220}.Yuksek{--r:#c2410c}.Orta{--r:#946200}.Dusuk{--r:#2f6f8f}.Bilgi{--r:#64707e}
.b{border:1px solid var(--c);padding:16px 18px;margin:14px 0}.b header{display:flex;gap:10px;align-items:baseline;margin-bottom:6px}
.uy{border:1px solid #b98a2b;background:#fff9ea;padding:12px 16px;margin:16px 0}.uy ul{margin:6px 0;padding-left:20px}
code{font:12.5px "Ubuntu Mono",Consolas,monospace;overflow-wrap:anywhere}
@media(max-width:640px){.say{grid-template-columns:repeat(2,1fr)}main{padding:20px 14px}}
@media print{main{max-width:none;padding:0}body{font-size:11.5px}.b header,tr{break-inside:avoid}h2,h3{break-after:avoid}
*{-webkit-print-color-adjust:exact;print-color-adjust:exact}@page{size:A4;margin:16mm}}
"""
SINIF = {"Kritik": "Kritik", "Yüksek": "Yuksek", "Orta": "Orta", "Düşük": "Dusuk", "Bilgi": "Bilgi"}


def e(x):
    return html.escape(str(x), quote=True)


def etiket(s):
    return '<span class="e %s">%s</span>' % (SINIF[s], s)


def yer(b):
    return b["host"] + (":" + b["port"] if b["port"] and b["port"] != "yerel" else "")


def grupla(bulgular):
    """Aynı bulguyu tek başlıkta toplar; grubun seviyesi en yüksek olanıdır."""
    g = {}
    for b in bulgular:
        g.setdefault(b["kimlik"], []).append(b)
    for liste in g.values():
        liste.sort(key=lambda b: SEVIYELER.index(b["seviye"]))
    return sorted(g.values(), key=lambda l: (SEVIYELER.index(l[0]["seviye"]), -len(l)))


def html_rapor(r):
    o, b = [], r["bulgular"]
    y = o.append
    say = {s: sum(1 for x in b if x["seviye"] == s) for s in SEVIYELER}
    tarih = r["baslangic"].replace("T", " ")[:16]
    y('<!DOCTYPE html><html lang="tr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
      '<title>Zafiyet Tarama Raporu %s</title><style>%s</style></head><body><main>' % (e(tarih), STIL))
    y("<h1>Zafiyet Tarama Raporu</h1>")
    y('<p class="s">%s%s · Süre: %s · Profil: %s · Gizli: yalnızca yetkili kişilerle paylaşın</p>' % (
        e(r["kurum"] + " · ") if r["kurum"] else "", e(tarih), e(r["sure"]), e(r["profil"])))
    y('<div class="say">%s</div>' % "".join(
        '<div class="%s"><b>%d</b>%s</div>' % (SINIF[s], say[s], s) for s in SEVIYELER))
    port_say = sum(len(h["portlar"]) for h in r["hostlar"].values())
    y("<p>Ağda <strong>%d</strong> cihaz ve <strong>%d</strong> açık port bulundu; <strong>%d</strong> sunucu içeriden denetlendi. "
      "Toplam <strong>%d</strong> bulgu var.</p>" % (len(r["hostlar"]), port_say, len(r["yerel"]), len(b)))
    if r["uyarilar"]:
        y('<div class="uy"><strong>Bu taramada eksik kalanlar</strong><ul>%s</ul></div>' %
          "".join("<li>%s</li>" % e(u) for u in r["uyarilar"]))

    gruplar = grupla(b)
    oncelik = [g for g in gruplar if g[0]["seviye"] in ("Kritik", "Yüksek")][:10]
    y("<h2>Öncelikli işler</h2>")
    if oncelik:
        y('<div class="kay"><table><tr><th>Seviye</th><th>Bulgu</th><th style="min-width:150px">Etkilenen</th><th>Yapılacak</th></tr>')
        for g in oncelik:
            yerler = [yer(x) for x in g]
            y('<tr><td class="k">%s</td><td>%s</td><td>%s</td><td>%s</td></tr>' % (
                etiket(g[0]["seviye"]), e(g[0]["baslik"]),
                e(", ".join(yerler[:4]) + (" ve %d yer daha" % (len(yerler) - 4) if len(yerler) > 4 else "")), e(g[0]["oneri"])))
        y("</table></div>")
    else:
        y("<p>Kritik veya yüksek seviyeli bulgu yok.</p>")

    d = r.get("degisim")
    y("<h2>Önceki taramaya göre değişim</h2>")
    if not d:
        y("<p>Aynı kapsamda daha eski bir tarama yok. Bir sonraki taramada yeni ve kapanan bulgular burada listelenir.</p>")
    else:
        y("<p>Karşılaştırılan tarama: %s</p>" % e(d["tarih"].replace("T", " ")[:16]))
        for ad, liste in (("Yeni bulgular", d["acilan"]), ("Artık görülmeyen bulgular", d["kapanan"]),
                          ("Bu kez doğrulanamayanlar (cihaza ulaşılamadı veya kontrol yapılamadı)", d["belirsiz"])):
            y("<p><strong>%s: %d</strong></p>" % (ad, len(liste)))
            if liste:
                y("<ul>%s</ul>" % "".join("<li>%s %s <span class=s>%s</span></li>" % (
                    etiket(x["seviye"]), e(x["baslik"]), e(yer(x))) for x in liste[:50]))
                if len(liste) > 50:
                    y("<p class=s>İlk 50 kayıt gösterildi; tamamı JSON dosyasındadır.</p>")
        for x in d["yeni_cve"]:
            y("<p><strong>Yeni CVE:</strong> %s, %s: %s</p>" % (e(yer(x)), e(x["baslik"]), e(", ".join(x["cveler"][:20]))))

    y("<h2>Varlık envanteri</h2>")
    if r["hostlar"]:
        y('<div class="kay"><table><tr><th>Cihaz</th><th>Port</th><th>Servis</th><th>Yazılım</th></tr>')
        for h in r["hostlar"].values():
            tanim = "<strong>%s</strong>%s" % (e(h["ip"]), "".join(
                "<br><span class=s>%s</span>" % e(x) for x in (h["ad"], h["os"], h["mac"]) if x))
            satir = max(1, len(h["portlar"]))
            for i, p in enumerate(h["portlar"] or [None]):
                y("<tr>%s%s</tr>" % ('<td rowspan="%d">%s</td>' % (satir, tanim) if i == 0 else "",
                  '<td class="k">%d/%s</td><td>%s%s</td><td>%s</td>' % (
                      p["port"], e(p["proto"]), e(p["servis"] or "?"), " + TLS" if p["tls"] else "",
                      e(" ".join(x for x in (p["urun"], p["surum"], p["ek"]) if x)) or "-")
                  if p else "<td colspan=3 class=s>Açık port bulunamadı</td>"))
        y("</table></div>")
    else:
        y("<p>Ağ taraması yapılmadı veya yanıt veren cihaz bulunamadı.</p>")
    for s in r["yerel"]:
        y("<p>İçeriden denetlenen: <strong>%s</strong> <span class=s>%s</span></p>" % (e(s["ad"]), e(s["os"])))

    y("<h2>Bulguların ayrıntıları</h2>")
    if not b:
        y("<p>Yapılan kontrollerde bulgu çıkmadı.</p>")
    for no, g in enumerate(gruplar, 1):
        ilk = g[0]
        y('<section class="b"><header>%s<h3>%d. %s</h3></header>' % (etiket(ilk["seviye"]), no, e(ilk["baslik"])))
        y("<p>%s</p><p><strong>Çözüm:</strong> %s</p>" % (e(ilk["aciklama"]), e(ilk["oneri"])))
        y('<div class="kay"><table><tr><th style="min-width:150px">Etkilenen</th><th>Seviye</th><th>Kanıt</th><th>Güven</th></tr>')
        for x in g:
            y('<tr><td>%s</td><td class="k">%s</td><td><code>%s</code></td><td class="k">%s</td></tr>' % (
                e(yer(x)), e(x["seviye"]), e(x["kanit"] or "-"), e(x["guven"])))
        y("</table></div>")
        if ilk["cveler"]:
            y('<div class="kay"><table><tr><th>CVE</th><th>CVSS</th><th>EPSS</th><th class="k">Aktif sömürü</th><th>Özet (NVD, İngilizce)</th></tr>')
            for c in ilk["cveler"][:15]:
                y('<tr><td class="k"><a href="https://nvd.nist.gov/vuln/detail/%s">%s</a></td><td>%s</td><td class="k">%s</td><td>%s</td><td>%s</td></tr>' % (
                    e(c["id"]), e(c["id"]), "-" if c["puan"] is None else "%.1f" % c["puan"],
                    "-" if c["epss"] is None else "%%%.1f" % (c["epss"] * 100),
                    "<strong>Evet (CISA KEV)</strong>" if c["kev"] else "Kayıt yok", e(c["ozet"])))
            y("</table></div>")
            if len(ilk["cveler"]) > 15:
                y("<p class=s>En önemli 15 CVE gösterildi; %d kaydın tamamı JSON dosyasındadır.</p>" % len(ilk["cveler"]))
        y("</section>")

    y("<h2>Kapsam ve yöntem</h2><ul>")
    y("<li>Ağ hedefleri: %s</li>" % e(", ".join(r["hedefler"]) or "yok"))
    if r["haric"]:
        y("<li>Hariç tutulan: %s</li>" % e(", ".join(r["haric"])))
    y("<li>Port kapsamı: %s</li>" % e(PROFILLER[r["profil"]]["aciklama"]))
    y("<li>Araçlar: %s %s%s; CVE eşleştirmesi: %s</li>" % (
        PROGRAM, SURUM, ", " + e(r["nmap"]) if r["nmap"] else "",
        "yapıldı (NVD, CISA KEV, EPSS)" if r["cve_tamam"] else "yapılmadı veya eksik"))
    y("</ul><h2>Seviyeler ve sınırlamalar</h2>"
      "<p>CVE bulgularının seviyesi CVSS puanından gelir: 9,0+ Kritik, 7,0+ Yüksek, 4,0+ Orta. CISA'nın aktif sömürülen açıklar "
      "listesinde (KEV) olanlar Kritik sayılır. Dağıtım paketlerinde bu seviye düşürülür ve bulguda belirtilir. Yapılandırma "
      "bulgularında servis internete açıksa seviye genellikle bir kademe yükselir. EPSS, açığın önümüzdeki 30 gün içinde sömürülme olasılığıdır.</p>"
      "<p>Tarama sömürü veya parola denemesi yapmaz. Zayıf parolaları, web uygulamalarına özgü açıkları (SQL enjeksiyonu, yetki "
      "hataları gibi), sıfırıncı gün açıklarını ve sürümünü gizleyen servisleri tespit edemez. Bulgu çıkmaması sistemin güvenli "
      "olduğunu kanıtlamaz; bu rapor sızma testinin yerini tutmaz.</p></main></body></html>")
    return "".join(o)


def csv_guvenli(x):
    """Hücrenin Excel'de formül olarak çalışmasını engeller (kanıtlar ağdan gelir)."""
    x = str(x)
    return "'" + x if x[:1] in "=+-@\t\r" and x else x


def sahiplendir(yol):
    """sudo ile çalıştırıldıysa raporu asıl kullanıcı açabilsin."""
    if os.geteuid() == 0 and os.environ.get("SUDO_UID", "").isdigit():
        os.chown(yol, int(os.environ["SUDO_UID"]), int(os.environ.get("SUDO_GID", "-1")), follow_symlinks=False)


def cikti_hazirla(dizin):
    """Uzun taramadan önce klasörü oluşturur ve yazılabildiğini doğrular."""
    try:
        if not os.path.isdir(dizin):
            os.makedirs(dizin, mode=0o700)
            sahiplendir(dizin)
    except OSError as h:
        raise Hata("Rapor klasörü oluşturulamadı: %s" % h)
    if not os.access(dizin, os.W_OK):
        raise Hata("Rapor klasörüne yazılamıyor: %s" % dizin)


def yaz(rapor, dizin):
    rakam = re.sub(r"\D", "", rapor["baslangic"])
    taban = os.path.join(dizin, "rapor-%s-%s" % (rakam[:8], rakam[8:14]))
    ac = (lambda yol, **k: os.fdopen(os.open(yol, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", **k))
    with ac(taban + ".html", encoding="utf-8") as f:
        f.write(html_rapor(rapor))
    with ac(taban + ".json", encoding="utf-8") as f:
        json.dump(rapor, f, ensure_ascii=False, indent=1)
    with ac(taban + ".csv", encoding="utf-8-sig", newline="") as f:
        w = csv.writer(f, delimiter=";")
        w.writerow(["Seviye", "Bulgu", "Host", "Port", "Kanıt", "Güven", "CVE", "Çözüm"])
        for b in sorted(rapor["bulgular"], key=lambda b: SEVIYELER.index(b["seviye"])):
            w.writerow([csv_guvenli(x) for x in (b["seviye"], b["baslik"], b["host"], b["port"], b["kanit"], b["guven"],
                                                 " ".join(c["id"] for c in b["cveler"]), b["oneri"])])
    for uzanti in (".html", ".json", ".csv"):
        sahiplendir(taban + uzanti)
    return taban


# --------------------------------------------------------------------------- akış

def sihirbaz(args):
    print("%s %s\nYalnızca kendinize ait veya izinli sistemleri tarayın.\n" % (PROGRAM, SURUM))
    try:
        aglar = otomatik_aglar()
    except Hata:
        aglar = []
    print("Algılanan ağ: %s" % (", ".join(aglar) or "yok"))
    girdi = input("Taranacak IP/ağ/alan adları (boş = algılanan ağ): ").replace(",", " ").split()
    args.hedefler = girdi or aglar
    p = input("Profil - hizli / standart / tam (boş = standart): ").strip().lower()
    args.profil = p if p in PROFILLER else "standart"
    args.yerel = input("Bu makine de içeriden denetlensin mi? [E/h]: ").strip().lower() != "h"
    try:
        hedef_cozumle(args.hedefler, False)
    except Hata as h:
        if "--yetkiliyim" not in str(h):
            raise
        print("\n" + str(h).split("\n")[0])
        args.yetkiliyim = input("Bu sistemleri tarama yetkim var (evet yazın): ").strip().lower() == "evet"


def secenekler():
    a = argparse.ArgumentParser(
        prog="agdenetim", formatter_class=argparse.RawDescriptionHelpFormatter,
        description=PROGRAM + "\n\nAğ, sunucu ve internete açık servisleri tarar; HTML, JSON ve CSV rapor üretir.",
        epilog="Örnekler:\n  sudo agdenetim 192.168.1.0/24\n  sudo agdenetim --otomatik --yerel\n"
               "  sudo agdenetim www.sirketim.com --yetkiliyim\n  agdenetim --ssh yonetici@10.0.0.5 --ssh yonetici@10.0.0.6\n\n"
               "Seçeneksiz çalıştırılırsa soruları tek tek sorar.")
    a.add_argument("hedefler", nargs="*", help="IP, CIDR ağ veya alan adı")
    a.add_argument("--hedef-dosyasi", metavar="DOSYA", help="her satırda bir hedef (# ile yorum)")
    a.add_argument("--otomatik", action="store_true", help="bu makinenin bağlı olduğu ağları tara")
    a.add_argument("--haric", action="append", default=[], metavar="IP", help="taranmayacak IP/ağ (tekrarlanabilir)")
    a.add_argument("--profil", choices=list(PROFILLER), default="standart")
    a.add_argument("--zamanlama", type=int, choices=[2, 3, 4], default=3, help="2: yavaş ve nazik, 4: hızlı (varsayılan 3)")
    a.add_argument("--pingsiz", action="store_true", help="ağlarda ping'e yanıt vermeyen adresleri de tara (yavaş)")
    a.add_argument("--yerel", action="store_true", help="bu Ubuntu makinesini içeriden denetle")
    a.add_argument("--ssh", action="append", default=[], metavar="KULLANICI@SUNUCU", help="uzak sunucuyu SSH ile içeriden denetle")
    a.add_argument("--cve-yok", action="store_true", help="internetten CVE sorgulama")
    a.add_argument("--yetkiliyim", action="store_true", help="genel IP'leri tarama yetkiniz olduğunu onaylar")
    a.add_argument("--kurum", default=os.environ.get("AGDENETIM_KURUM", ""), help="raporda görünecek kurum adı")
    a.add_argument("-o", "--cikti", default="agdenetim-raporlar", metavar="DIZIN")
    a.add_argument("--yerel-json", action="store_true", help=argparse.SUPPRESS)
    a.add_argument("--version", action="version", version="%s %s" % (PROGRAM, SURUM))
    return a


def tara(args):
    baslangic = dt.datetime.now()
    ham = list(args.hedefler)
    if args.hedef_dosyasi:
        icerik = oku(args.hedef_dosyasi)
        if icerik is None:
            raise Hata("Hedef dosyası okunamadı: %s" % args.hedef_dosyasi)
        ham += [s.split("#")[0].strip() for s in icerik.splitlines() if s.split("#")[0].strip()]
    if args.otomatik:
        ham += otomatik_aglar()
    if not ham and not args.yerel and not args.ssh:
        raise Hata("Taranacak hedef yok. Örnek: sudo agdenetim 192.168.1.0/24 (tüm seçenekler: agdenetim --help)")
    aglar, tekiller = hedef_cozumle(ham, args.yetkiliyim)
    for h in args.haric:
        try:
            ipaddress.ip_network(h, strict=False)
        except ValueError:
            raise Hata("Geçersiz --haric değeri: %r" % h)

    cikti_hazirla(args.cikti)
    uyarilar, hostlar, bulgular, yerel, nmap_surum, cve_tamam = [], {}, [], [], "", False
    if aglar or tekiller:
        if not shutil.which("nmap"):
            raise Hata("nmap kurulu değil: sudo apt install nmap")
        nmap_surum = subprocess.run(["nmap", "--version"], capture_output=True, text=True).stdout.split(" (")[0].strip()
        hostlar = ag_tara(aglar, tekiller, args, uyarilar)
        bilgi("%d cihaz bulundu, servisler inceleniyor" % len(hostlar))
        if not hostlar:
            uyarilar.append("Hiçbir cihaz yanıt vermedi. Hedef adresleri kontrol edin; ping engelliyse --pingsiz ekleyin.")
        web = []
        for h in hostlar.values():
            dis = genel_mi(h["ip"])
            bulgular += host_kontrol(h)
            for p in h["portlar"]:
                bulgular += servis_kontrol(h, p, dis) + tls_kontrol(h, p, dis, dt.datetime.now(dt.timezone.utc).replace(tzinfo=None))
                if p["proto"] == "tcp" and (p["servis"].startswith("http") or p["port"] in (2375, 2379, 9200)):
                    web.append((h, p, dis))
        with ThreadPoolExecutor(8) as havuz:
            for sonuc in havuz.map(lambda x: http_kontrol(*x), web):
                bulgular += sonuc
        if args.cve_yok:
            uyarilar.append("CVE sorgusu --cve-yok ile kapatıldı; bilinen yazılım açıkları bu raporda yok.")
        else:
            kaynak = CveKaynagi(os.path.join(args.cikti, ".cve-onbellek"))
            bulgular += cve_tara(hostlar, kaynak)
            cve_tamam = not [x for x in kaynak.hatalar if x.startswith("cpe:")]
            if not cve_tamam:
                uyarilar.append("CVE veritabanı (NVD) sorgularının bir kısmı başarısız oldu; bilinen yazılım açıkları eksik "
                                "olabilir. İnternet erişimini kontrol edip tekrar deneyin.")
            uyarilar += kaynak.hatalar[:10]
    if args.yerel:
        bilgi("Bu makine içeriden denetleniyor")
        yerel.append(yerel_denetim())
    for s in args.ssh:
        bilgi("SSH denetimi: " + s)
        try:
            yerel.append(ssh_denetim(s))
        except Hata as h:
            uyarilar.append(str(h))
            bilgi("UYARI: %s" % h)
    for y in yerel:
        bulgular += y.pop("bulgular")
        if y["atlanan"]:
            uyarilar.append("%s: atlanan kontroller: %s." % (y["ad"], "; ".join(y["atlanan"])))

    kapsam = [sorted(ham), sorted(args.haric), args.profil, args.yerel, sorted(args.ssh)]
    sn = int((dt.datetime.now() - baslangic).total_seconds())
    rapor = {
        "surum": SURUM, "kurum": args.kurum, "baslangic": baslangic.isoformat(timespec="seconds"),
        "sure": "%d dk %d sn" % divmod(sn, 60), "profil": args.profil, "hedefler": aglar + tekiller,
        "haric": args.haric, "nmap": nmap_surum, "cve_tamam": cve_tamam, "uyarilar": uyarilar,
        "imza": hashlib.sha256(duz_metin(kapsam).encode()).hexdigest()[:16],
        "hostlar": hostlar, "yerel": yerel, "bulgular": bulgular,
    }
    rapor["degisim"] = karsilastir(rapor, onceki_rapor(args.cikti, rapor["imza"]))
    taban = yaz(rapor, args.cikti)
    print("\nTarama bitti: " + ", ".join("%s %d" % (s, sum(1 for b in bulgular if b["seviye"] == s)) for s in SEVIYELER))
    for u in uyarilar:
        print("  Uyarı: " + u)
    print("Rapor: %s.html\n       (aynı adla .json ve .csv)" % os.path.abspath(taban))


def main():
    args = secenekler().parse_args()
    if args.yerel_json:
        print(json.dumps(yerel_denetim(), ensure_ascii=True))
        return 0
    try:
        if len(sys.argv) == 1 and sys.stdin.isatty():
            sihirbaz(args)
        tara(args)
        return 0
    except Hata as h:
        print("HATA: %s" % h, file=sys.stderr)
        return 1
    except (KeyboardInterrupt, EOFError):
        print("\nİptal edildi; rapor yazılmadı.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())

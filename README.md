# SD-BER NETWORK TEST PROGRAMI

Ubuntu için ağ, sunucu ve internete açık servis zafiyet tarayıcısı. Bulduğu sorunları kanıtı ve çözümüyle birlikte Türkçe teknik rapora (HTML, CSV, JSON) döker.

> **Yasal uyarı:** Yalnızca size ait olan veya yazılı tarama izniniz bulunan sistemlerde kullanın. İzinsiz tarama suç oluşturabilir. Program yalnızca tespit yapar; sömürü (exploit) veya parola denemesi içermez.

![Örnek rapor](docs/ornek-rapor.png)

## Kurulum

```bash
git clone https://github.com/selcukdikici1625-svg/sd-ber-network-test-programi.git
cd sd-ber-network-test-programi
sudo ./install.sh
```

Ubuntu 20.04 ve üzeri hedeflenmiştir; 24.04 üzerinde test edilmiştir. `nmap` ve diğer bağımlılıkları kurulum betiği yükler.

## Hızlı başlangıç

```bash
sudo agdenetim                          # soru-cevap ile başlat
sudo agdenetim 192.168.1.0/24           # iç ağı tara
sudo agdenetim --otomatik --yerel       # bağlı ağları ve bu makineyi tara
```

Raporlar `agdenetim-raporlar/` klasörüne yazılır.

## Kontrol ettikleri

- **Ağ:** açık portlar, servis sürümleri, Telnet/FTP, SMBv1, RDP, SNMP, NFS, VNC, parolasız veritabanları
- **Web ve TLS:** eski TLS sürümleri, sertifika sorunları, güvenlik başlıkları, açıkta kalmış `.git` ve `.env`
- **Sunucu içi:** bekleyen güvenlik güncellemeleri, güvenlik duvarı, SSH ayarları, riskli hesaplar
- **CVE:** NVD eşleştirmesi; CISA KEV ve EPSS ile önceliklendirme

## Belgeler

Tüm seçenekler, raporun okunması, haftalık tarama ve sorun giderme: **[Kullanım Kılavuzu](docs/KULLANIM_KILAVUZU.md)**

## Test durumu

Linux servisleri (SSH, web, TLS, Redis) üzerinde denendi. CVE sorgusu taklit bir NVD sunucusuyla test edildi. Windows (SMB/RDP), SNMP, MongoDB ve Docker kontrolleri henüz gerçek cihazlarda doğrulanmadı.

Bu program sızma testinin yerini tutmaz.

## Lisans

[MIT](LICENSE)

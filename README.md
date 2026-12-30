# SD-BER NETWORK TEST PROGRAMI

Ubuntu için ağ, sunucu ve internete açık servis zafiyet tarayıcısı. Bulduğu sorunları kanıtı ve çözümüyle birlikte Türkçe teknik rapora (HTML, CSV, JSON) döker.

> **Yasal uyarı:** Yalnızca size ait olan veya yazılı tarama izniniz bulunan sistemlerde kullanın. İzinsiz tarama suç oluşturabilir. Program yalnızca tespit yapar; sömürü (exploit) veya parola denemesi içermez.

![Örnek rapor](docs/ornek-rapor.png)

## Neden bu program?

Küçük ve orta ölçekli kurumlarda unutulmuş bir Telnet servisi, parolasız bir veritabanı veya süresi dolmuş bir sertifika çoğu zaman fark edilmez. Bu program bunları tek komutla bulur, önem sırasına koyar ve nasıl düzeltileceğini Türkçe anlatır.

**Kimler için:** sistem ve ağ yöneticileri, bilgi işlem birimleri, kendi laboratuvarında ağ güvenliği öğrenenler.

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

Ağ sorunlarını inceleme ve bulguları giderme komutları (`ip`, `ss`, `dig`, `ufw`, `tcpdump`, `netplan`): **[Ubuntu Ağ Komutları Rehberi](docs/UBUNTU_AG_KOMUTLARI.md)**

## Test durumu

Linux servisleri (SSH, web, TLS, Redis) üzerinde denendi. CVE eşleştirmesi, gerçek NVD kayıtlarını sunan yerel bir sunucuyla test edildi; canlı NVD servisiyle denenmedi. Samba ve SNMP kontrolleri laboratuvarda denendi. Windows (SMB/RDP), MongoDB ve Docker kontrolleri henüz gerçek cihazlarda doğrulanmadı.

Bu program sızma testinin yerini tutmaz.

Sürüm değişiklikleri: [DEGISIKLIKLER.md](DEGISIKLIKLER.md)

## Lisans

[MIT](LICENSE)

## Makale (ön baskı)

Selçuk Dikici, *An Open Vulnerability Assessment Tool with Distribution-Aware CVE Reporting for Small IT Teams*, sürüm 2, 30 Aralık 2026: [PDF, İngilizce](docs/preprint-vulnerability-tool.pdf) · DOI: [10.5281/zenodo.25808200](https://doi.org/10.5281/zenodo.25808200)

Hakem değerlendirmesinden geçmemiştir.

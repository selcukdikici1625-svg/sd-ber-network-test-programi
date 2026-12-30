# SD-BER NETWORK TEST PROGRAMI: Kullanım Kılavuzu

Programın komut adı `agdenetim`'dir.

1. [Başlamadan önce](#1-başlamadan-önce)
2. [Kurulum](#2-kurulum)
3. [İlk tarama](#3-ilk-tarama)
4. [Tarama türleri](#4-tarama-türleri)
5. [Tüm seçenekler](#5-tüm-seçenekler)
6. [Raporu okuma](#6-raporu-okuma)
7. [Haftalık otomatik tarama](#7-haftalık-otomatik-tarama)
8. [CVE sorgusu ve gizlilik](#8-cve-sorgusu-ve-gizlilik)
9. [Sorun giderme](#9-sorun-giderme)
10. [Güncelleme ve kaldırma](#10-güncelleme-ve-kaldırma)
11. [Sınırlamalar](#11-sınırlamalar)

## 1. Başlamadan önce

- **İzin:** Yalnızca size ait veya yazılı izniniz olan sistemleri tarayın. Bulut ve barındırma sağlayıcınızın tarama kurallarını da kontrol edin.
- **Zaman:** İlk taramayı mesai dışında yapın.
- **Hassas cihazlar:** Eski yazıcı, IP kamera ve PLC/SCADA cihazları taramadan etkilenebilir. Bunları `--haric` ile dışarıda bırakın.
- **Haber verin:** Güvenlik duvarı, IDS/IPS ve EDR ürünleri taramayı saldırı olarak bildirebilir.

## 2. Kurulum

```bash
sudo apt install -y git
git clone https://github.com/selcukdikici1625-svg/sd-ber-network-test-programi.git
cd sd-ber-network-test-programi
sudo ./install.sh
agdenetim --version
```

Kurulum şunları oluşturur:

| Konum | İçerik |
|---|---|
| `/usr/local/bin/agdenetim` | Program |
| `/etc/agdenetim/hedefler.txt` | Haftalık taramanın hedefleri |
| `/etc/agdenetim/ayar.env` | Kurum adı, NVD anahtarı, haftalık tarama seçenekleri |
| `/var/lib/agdenetim/` | Haftalık taramanın raporları |

Haftalık tarama kurulumla birlikte **başlamaz**; [7. bölümdeki](#7-haftalık-otomatik-tarama) gibi sizin açmanız gerekir.

## 3. İlk tarama

```bash
sudo agdenetim
```

Program sırayla şunları sorar:

1. **Taranacak adresler:** boş bırakırsanız algılanan ağ taranır.
2. **Profil:** boş bırakırsanız `standart` kullanılır.
3. **Bu makine de denetlensin mi:** Enter "evet" demektir.

Tarama bitince raporun yeri ekrana yazılır. `.html` dosyasını tarayıcıda açın.

`sudo` olmadan da çalışır, ancak UDP portları, işletim sistemi tespiti ve bazı sunucu kontrolleri atlanır. Atlananlar raporda belirtilir.

## 4. Tarama türleri

### İç ağ

```bash
sudo agdenetim 192.168.1.0/24
sudo agdenetim 192.168.1.0/24 10.0.5.20 --haric 192.168.1.50
```

Tek seferde en büyük ağ `/16`'dır. Ağlarda önce yanıt veren cihazlar aranır. Ping'i engelleyen cihazlar için `--pingsiz` ekleyin; tarama belirgin biçimde uzar.

### İnternete açık sunucular

```bash
sudo agdenetim www.sirketim.com --yetkiliyim
```

Genel IP'lerde `--yetkiliyim` zorunludur ve tarama izniniz olduğunu beyan eder. Bu taramayı şirket ağının **dışından** yapın; içeriden yapılan tarama güvenlik duvarının gerçek davranışını göstermeyebilir.

### Bu sunucunun içi

```bash
sudo agdenetim --yerel
```

Salt okunurdur, hiçbir ayarı değiştirmez.

### Uzak Ubuntu sunucuların içi

```bash
agdenetim --ssh yonetici@10.0.0.5 --ssh yonetici@10.0.0.6:2222
```

Gerekenler:

- SSH anahtarıyla giriş (`ssh-copy-id yonetici@10.0.0.5`) ve sunucuya önceden en az bir kez bağlanmış olmak
- Uzak sunucuda `python3`
- Tam sonuç için uzak kullanıcıda parolasız `sudo`. Bu, hesaba tam yönetici yetkisi verir; istemiyorsanız sunucuda `sudo agdenetim --yerel` çalıştırın.

Uzak sunucuya dosya kopyalanmaz. Komutu `sudo` ile başlatırsanız root kullanıcısının SSH anahtarları kullanılır.

### Profiller

| Profil | Kapsam | Ne zaman |
|---|---|---|
| `hizli` | En yaygın 100 TCP portu | Hızlı bakış |
| `standart` | En yaygın 1000 TCP portu ve 10 UDP portu | Düzenli tarama |
| `tam` | Tüm TCP portları ve 10 UDP portu | Az sayıda önemli sunucu; saatler sürebilir |

Tüm profillere Redis, Docker ve Elasticsearch gibi riskli servislerin portları eklenir.

```bash
sudo agdenetim 10.0.0.5 --profil tam
```

## 5. Tüm seçenekler

| Seçenek | Açıklama |
|---|---|
| `hedefler` | IP, CIDR ağ veya alan adı; birden çok yazılabilir |
| `--hedef-dosyasi DOSYA` | Her satırda bir hedef; `#` ile yorum |
| `--otomatik` | Bu makinenin bağlı olduğu ağları tarar |
| `--haric IP` | Taranmayacak IP veya ağ; tekrarlanabilir |
| `--profil` | `hizli`, `standart` veya `tam` |
| `--zamanlama` | `2` yavaş ve nazik, `3` varsayılan, `4` hızlı |
| `--pingsiz` | Ping'e yanıt vermeyen adresleri de tarar |
| `--yerel` | Bu makineyi içeriden denetler |
| `--ssh KULLANICI@SUNUCU[:PORT]` | Uzak sunucuyu içeriden denetler; tekrarlanabilir |
| `--cve-yok` | İnternetten CVE sorgulamaz |
| `--yetkiliyim` | Genel IP'leri tarama yetkinizi beyan eder |
| `--kurum "AD"` | Raporda görünecek kurum adı |
| `-o DIZIN` | Rapor klasörü (varsayılan `agdenetim-raporlar`) |
| `--version`, `--help` | Sürüm ve yardım |

## 6. Raporu okuma

Her tarama aynı adla üç dosya üretir: `.html` (okumak için), `.csv` (Excel) ve `.json` (tüm ayrıntılar). PDF için HTML raporu tarayıcıda açıp **Yazdır > PDF olarak kaydet** seçin.

Önerilen okuma sırası:

1. **Bu taramada eksik kalanlar:** sarı kutu varsa önce onu okuyun. Yapılamayan kontroller burada yazar.
2. **Öncelikli işler:** en önemli Kritik ve Yüksek bulgular ile yapılacaklar.
3. **Önceki taramaya göre değişim:** yeni, artık görülmeyen ve doğrulanamayan bulgular. Karşılaştırma için hedefler, profil ve rapor klasörü aynı olmalıdır. Bir servis bu taramada yanıt vermediyse bulgusu "kapandı" değil "doğrulanamadı" sayılır. Telnet gibi, servisin varlığının kendisi sorun olan bulgularda portun kapanması çözüm kabul edilir.
4. **Varlık envanteri:** tanımadığınız cihaz veya servis var mı bakın.
5. **Bulguların ayrıntıları:** kanıt, etkilenen yerler ve çözüm.

| Seviye | Önerilen yaklaşım |
|---|---|
| Kritik | Hemen müdahale edin |
| Yüksek | Birkaç gün içinde giderin |
| Orta | Planlı bakıma alın |
| Düşük | Uygun olduğunda iyileştirin |
| Bilgi | Envanter bilgisi; tek başına açık değildir |

**Güven** sütunu bulgunun ne kadar kesin olduğunu gösterir. "Düşük" güvenli CVE bulguları Ubuntu/Debian paketlerinde sık görülür: dağıtım, düzeltmeyi sürüm numarasını değiştirmeden ekler. Bunları sunucuda `--yerel` veya `--ssh` ile doğrulayın. "Düşük" güven, açığın olmadığı anlamına gelmez: güncellenmemiş bir sunucu da aynı sürümü gösterir. Kesin sonuç için sunucuda `--yerel` veya `--ssh` denetimi çalıştırıp bekleyen güvenlik güncellemelerine bakın.

**CVSS** açığın ciddiyetini (0-10), **EPSS** önümüzdeki 30 günde sömürülme olasılığını, **CISA KEV** ise açığın gerçek saldırılarda kullanıldığını gösterir.

> Raporlar zayıf noktalarınızın listesidir. E-posta ile şifresiz göndermeyin ve GitHub'a yüklemeyin.

## 7. Haftalık otomatik tarama

1. Hedefleri yazın:
   ```bash
   sudo nano /etc/agdenetim/hedefler.txt
   ```
2. Ayarları düzenleyin. İnternete açık hedef varsa `AGDENETIM_SECENEK` içine `--yetkiliyim` ekleyin:
   ```bash
   sudo nano /etc/agdenetim/ayar.env
   ```
3. Bir kez deneyin, sonra zamanlayıcıyı açın:
   ```bash
   sudo systemctl start agdenetim.service
   sudo systemctl enable --now agdenetim.timer
   ```

Tarama her pazar 02:00'de çalışır.

```bash
systemctl list-timers agdenetim.timer        # sonraki çalışma zamanı
journalctl -u agdenetim                      # kayıtlar
sudo ls /var/lib/agdenetim                   # raporlar
sudo systemctl disable --now agdenetim.timer # kapatma
```

Eski raporlar kendiliğinden silinmez.

## 8. CVE sorgusu ve gizlilik

- NVD'ye yalnızca ürün ve sürüm adı, FIRST'e (EPSS) yalnızca CVE numaraları gönderilir. IP adresi, kurum adı veya rapor gönderilmez.
- Sonuçlar 24 saat önbellekte tutulur.
- Anahtarsız kullanımda her sorgu arasında yaklaşık 6 saniye beklenir. Ücretsiz bir [NVD API anahtarı](https://nvd.nist.gov/developers/request-an-api-key) bunu hızlandırır. Haftalık tarama için anahtarı `/etc/agdenetim/ayar.env` içine yazın. Elle taramada:
  ```bash
  read -rs NVD_API_KEY && export NVD_API_KEY
  sudo --preserve-env=NVD_API_KEY agdenetim 192.168.1.0/24
  ```

## 9. Sorun giderme

| Belirti | Çözüm |
|---|---|
| `nmap kurulu değil` | `sudo apt install nmap` |
| `Hiçbir cihaz yanıt vermedi` | Ağ adresini kontrol edin; ping engelliyse `--pingsiz` ekleyin |
| `Şu hedefler internete açık (genel) IP` | Yetkiniz varsa `--yetkiliyim` ekleyin |
| `CVE veritabanı (NVD) sorgularının bir kısmı başarısız oldu` | `services.nvd.nist.gov` ve `api.first.org` adreslerine HTTPS çıkışını açın, sonra tekrar deneyin |
| `tarama zaman aşımına uğradı` | O cihazı ayrıca ve daha küçük profille tarayın |
| `SSH denetimi başarısız: Permission denied` | Anahtarla girişi `ssh kullanici@sunucu` ile deneyin |
| `Host key verification failed` | Sunucuya bir kez elle bağlanıp anahtar parmak izini doğrulayın |
| `Rapor klasörüne yazılamıyor` | `-o` ile yazabildiğiniz bir klasör seçin |
| Tarama çok yavaş | `--profil hizli` kullanın veya ağı küçük parçalara bölün |

## 10. Güncelleme ve kaldırma

Güncelleme (ayarlarınız korunur):

```bash
cd sd-ber-network-test-programi
git pull
sudo ./install.sh
```

Kaldırma:

```bash
sudo systemctl disable --now agdenetim.timer
sudo rm /usr/local/bin/agdenetim /etc/systemd/system/agdenetim.service /etc/systemd/system/agdenetim.timer
sudo systemctl daemon-reload
```

Ayarlar `/etc/agdenetim`, haftalık raporlar `/var/lib/agdenetim` altında kalır. İhtiyacınız yoksa bunları da silebilirsiniz.

## 11. Sınırlamalar

Program şunları tespit etmez: zayıf parolalar, SQL enjeksiyonu ve yetki hataları gibi uygulama açıkları, sıfırıncı gün açıkları, sürümünü gizleyen servislerin CVE'leri ve IPv6 adresleri. Bulgu çıkmaması sistemin güvenli olduğunu kanıtlamaz; önemli sistemler için ayrıca sızma testi yaptırın.

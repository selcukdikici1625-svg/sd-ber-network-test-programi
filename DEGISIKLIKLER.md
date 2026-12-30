# Değişiklikler

## 1.1 (30 Aralık 2026)

**Güncellemeniz önerilir.** 1.0 sürümü, geçici olarak yanıt vermeyen bir servisin veya sunucunun bulgularını yanlışlıkla "kapandı" gösterebiliyordu.

- **Tarama karşılaştırması:** Port bu taramada açık görülmediyse veya web sunucusu hata döndürdüyse bulgu "doğrulanamadı" sayılır. Telnet ve FTP gibi, servisin varlığının kendisi sorun olan bulgular, sunucunun başka bir portu açıkken port kapanırsa çözülmüş kabul edilir.
- **Dağıtım paketleri:** Bir servis Ubuntu, Debian veya Red Hat paketi olduğunu gösteriyorsa aynı sunucudaki diğer sürüm eşleşmeleri de düşük güvenle raporlanır. Bu, açığın olmadığı anlamına gelmez; sonucu `--yerel` veya `--ssh` denetimiyle doğrulayın.
- **CVE sorgusu:** Sürüm numarasındaki dağıtım eki (ör. `9.18.39-0ubuntu0.24.04.9`) sorgudan önce ayıklanır.
- **Samba:** Nmap'in güncel sunucular için yanlış bildirdiği 4.6.2 sürümüyle CVE sorgulanmaz.

1.0 ile alınmış raporlardaki "kapandı" listesini yeni bir taramayla doğrulayın.

## 1.0

- İlk sürüm.

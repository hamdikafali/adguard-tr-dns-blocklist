# Türkiye Kapsamlı DNS Engel Listesi

AdGuard Home için tek abonelik dosyası. Türkiye’deki bahis sitelerini, İddaa ve Milli Piyango Online bayilerini, at yarışı platformlarını, yetişkin içerik alan adlarını, sosyal ağları ve zararlı alan adlarını engeller. WhatsApp ve `wa.me` adresleri için izin kuralları içerir.

**Abonelik URL’si**

```text
https://raw.githubusercontent.com/hamdikafali/adguard-tr-dns-blocklist/main/adguard-tr.txt
```

AdGuard Home’da **Filtreler → DNS engel listeleri → Engel listesi ekle → Özel liste ekle** bölümüne bu URL’yi yapıştır.

Başlıca bahis ve sosyal medya alan adları için `www`, `m`, `mobil`, `mobile`, `app`, `api`, `cdn` ve diğer yaygın alt alanlar ayrı kurallarla tanımlanır. Ana alan adı kuralı, diğer alt alan adlarını da kapsar.

Liste, kaynaklarından günlük olarak yeniden üretilir. Kaynaklardan biri alınamadığında üretim durur ve son başarılı dosya yayınlanmaya devam eder. Yerelde üretmek için `python3 build_blocklist.py` çalıştırılabilir.

## Kaynaklar

- Bahis, yetişkin içerik, sosyal ağlar ve tehdit istihbaratı için [HaGeZi DNS Blocklists](https://github.com/hagezi/dns-blocklists).
- Türkiye’ye yönelik bahis siteleri için [Turk-AdFilter Bahis/Kumar Kalkanı](https://github.com/omerdduran/turk-adfilter).
- Instagram, Facebook, TikTok, X, YouTube ve diğer platformların uygulama ve medya alan adları için [AdGuard Host Lists Registry](https://github.com/AdguardTeam/HostlistsRegistry).
- Türkiye’deki bayi alan adları için [İddaa](https://www.iddaa.com/yardim/detay/iddaa-nereden-oynanir-217), [Milli Piyango İdaresi](https://www.mpi.gov.tr/bayilerimiz) ve [United Racing](https://www.unitedracing.com.tr/bayilerimiz).

[Lisans](LICENSE)

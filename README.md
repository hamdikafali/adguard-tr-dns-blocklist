# Türkiye Kapsamlı DNS Engel Listesi

AdGuard Home ve Pi-hole için DNS engelleme abonelikleri. Türkiye’deki bahis sitelerini, İddaa ve Milli Piyango Online bayilerini, at yarışı platformlarını, yetişkin içerik alan adlarını, sosyal ağları ve zararlı alan adlarını engeller. WhatsApp ve `wa.me` adresleri için alan adı istisnaları uygulanır.

## Abonelik adresleri

### AdGuard Home

```text
https://raw.githubusercontent.com/hamdikafali/adguard-tr-dns-blocklist/main/adguard-tr.txt
```

AdGuard Home’da **Filtreler → DNS engel listeleri → Engel listesi ekle → Özel liste ekle** bölümüne bu URL’yi yapıştır.

Başlıca bahis ve sosyal medya alan adları için `www`, `m`, `mobil`, `mobile`, `app`, `api`, `cdn` ve diğer yaygın alt alanlar ayrı kurallarla tanımlanır. Ana alan adı kuralı, diğer alt alan adlarını da kapsar.

### Pi-hole

```text
https://raw.githubusercontent.com/hamdikafali/adguard-tr-dns-blocklist/main/pihole-tr.txt
```

Pi-hole web panelinde **Lists** bölümüne bağlantıyı engelleme listesi olarak ekle. Ardından **Tools → Update Gravity** seçeneğini kullan veya sunucuda `pihole -g` çalıştır.

Pi-hole dosyasındaki `||alanadi^` kuralları alan adını ve tüm alt alan adlarını kapsar. Tam eşleşen kurallar alan adı olarak yazılır. WhatsApp ve `wa.me` alan adları için istisna uygulanır. Özel joker desenler AdGuard Home biçimine özgüdür. Kaynaklarda yer alan somut alan adları Pi-hole listesinde de bulunur.

Listeler, kaynaklarından günlük olarak yeniden üretilir. Kaynaklardan biri alınamadığında üretim durur ve son başarılı dosyalar yayınlanmaya devam eder. Yerelde önce `python3 build_blocklist.py`, ardından `python3 build_pihole_list.py` çalıştırılabilir.

## Kaynaklar

- Bahis, yetişkin içerik, sosyal ağlar ve tehdit istihbaratı için [HaGeZi DNS Blocklists](https://github.com/hagezi/dns-blocklists).
- Türkiye’ye yönelik bahis siteleri için [Turk-AdFilter Bahis/Kumar Kalkanı](https://github.com/omerdduran/turk-adfilter).
- Instagram, Facebook, TikTok, X, YouTube ve diğer platformların uygulama ve medya alan adları için [AdGuard Host Lists Registry](https://github.com/AdguardTeam/HostlistsRegistry).
- Türkiye’deki bayi alan adları için [İddaa](https://www.iddaa.com/yardim/detay/iddaa-nereden-oynanir-217), [Milli Piyango İdaresi](https://www.mpi.gov.tr/bayilerimiz) ve [United Racing](https://www.unitedracing.com.tr/bayilerimiz).

[Lisans](LICENSE)

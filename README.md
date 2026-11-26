# Türkiye Kapsamlı DNS Engel Listesi

AdGuard Home için tek abonelik dosyası. Türkiye’deki bahis sitelerini ve İddaa bayilerini, yetişkin içerik alan adlarını, sosyal ağları ve zararlı alan adlarını engeller. WhatsApp ve `wa.me` adresleri için izin kuralları içerir.

**Abonelik URL’si**

```text
https://raw.githubusercontent.com/hamdikafali/adguard-tr-dns-blocklist/main/adguard-tr.txt
```

AdGuard Home’da **Filtreler → DNS engel listeleri → Engel listesi ekle → Özel liste ekle** bölümüne bu URL’yi yapıştır.

Liste, kaynaklarından günlük olarak yeniden üretilir. Kaynaklardan biri alınamadığında üretim durur ve son başarılı dosya yayınlanmaya devam eder. Yerelde üretmek için `python3 build_blocklist.py` çalıştırılabilir.

## Kaynaklar

- Bahis, yetişkin içerik, sosyal ağlar ve tehdit istihbaratı için [HaGeZi DNS Blocklists](https://github.com/hagezi/dns-blocklists).
- Türkiye’ye yönelik bahis siteleri için [Turk-AdFilter Bahis/Kumar Kalkanı](https://github.com/omerdduran/turk-adfilter).
- YouTube, Twitch, Discord ve Telegram Web alan adları için [AdGuard Host Lists Registry](https://github.com/AdguardTeam/HostlistsRegistry).

[Lisans](LICENSE)

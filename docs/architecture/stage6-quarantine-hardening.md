# Aşama 6 — Karantina, Risk Uyarıları ve Sertleştirme

## Kapsam

Bu aşama, daha önce yalnızca "bulgu/puan" üreten sisteme kullanıcı onaylı bir
**karantina** akışı ekler. Karantina bir dosyayı silmez; dosyayı özgün
konumundan kaldırıp motorun veri dizini altındaki `quarantine/` klasörüne
**taşır** ve geri alınabilir bir kayıt oluşturur.

## Bileşenler

- `ss_db::quarantine`
  - `quarantine_file(path, reason)`: yerel mutlak yolu doğrular, SHA-256 hesaplar,
    hedefi benzersizleştirir, dosyayı taşır, `quarantine_items` satırı ekler.
    DB kaydı başarısız olursa taşıma geri alınır (best-effort).
  - `restore_quarantine(q_id)`: kayıt/geri-alınma/dosya varlığı kontrolü yapar,
    dosyayı özgün yola taşır, `restored_at` günceller.
  - `list_quarantine_items` / `get_quarantine_item`.
- `ss_ipc` / `ss_service`
  - `quarantine_file`, `restore_quarantine`, `list_quarantine` komutları.
  - Payload doğrulaması: mutlak yerel yol, bilinmeyen alan reddi (`deny_unknown_fields`).
  - Hata eşlemesi: geçersiz istek/ yol/ durum → `invalid_request`, bulunamama → `not_found`.
- `.NET` (`SecretShadow.Contracts` / `SecretShadow.Client`)
  - `QuarantineFileRequest`, `RestoreQuarantineRequest`, `ListQuarantineRequest`,
    `QuarantineItem`, `QuarantinePage`.
  - `EngineClient.QuarantineFileAsync/RestoreQuarantineAsync/ListQuarantineAsync`.
- WPF
  - Risk kartında yüksek/kritik uyarı metni ve satır bazlı "Karantina" eylemi
    (kullanıcı MessageBox onayı).
  - Karantina listesi kartı ve "Geri al" eylemi (kullanıcı onayı).
  - Karantina sayısı/özeti durum görünümüne eklenir.

## Güvenlik Notları

- Karantina/geri alma yalnızca kullanıcı onayıyla tetiklenir; otomatik silme yoktur.
- Yol doğrulaması: boş/UNC/`\\?\`/cihaz yolları reddedilir; yalnızca yerel mutlak dosya.
- Dosya taşıma + DB kaydı tutarlılığı için kayıt hatasında geri alma denenir.
- Hedef çakışmalarında zaman damgalı benzersiz ad kullanılır.
- IPC erişimi mevcut Named Pipe DACL modeli ile sınırlıdır; komutlar yine de yerel yol
  ve durum doğrulaması yapar.

## Sınırlar

- Karantina dizini motor veri dizini altındadır; disk dolu/izin/cross-volume taşıma
  durumları işletim sistemi hatası olarak döner.
- "Tüm tehditleri otomatik karantinaya al" yoktur; seçim kullanıcıdadır.
- quarantine_* komutları ADMIN_COMMANDS yükseltme kapısında değil; karar: Named Pipe DACL + sıkı yol/doğrulama + açık UI onayı. Daha sıkı politika (yalnızca elevated) istenirse ADMIN_COMMANDS listesine eklenebilir.
- Servis/SCM yönetimi ve yönetici yükseltme akışı bu aşamada yoktur.

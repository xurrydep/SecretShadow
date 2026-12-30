# Asama 8 - Gercek Zamanli Olay ve Karantina Politikasi

## Kapsam
- IPC push olay zarfi: `EngineEventEnvelope` (`v,event,topic,emittedAt,payload`).
- Motor tarafinda broadcast kanal; bagli istemcilere yanit disi olay satiri gonderilir.
- Quarantine komutlari basarili oldugunda `quarantine.item_quarantined` / `quarantine.item_restored` yayinlanir.
- WPF istemcisi `EventReceived` ile olayi alir ve gorunumu yeniler (polling yerine push tetik).
- Zaman cizelgesi: secili risk icin risk/karantina/surec/son olaylar tek listede gosterilir.
- Karantina politikasi ayarlari (varsayilan): `quarantine.auto=false`, `quarantine.require_confirmation=true`.
- Yeni IPC komutu: `get_quarantine_policy` (salt okunur).

## Guvenlik/Politika
- Otomatik karantina/silme yok.
- Karantina eylemi kullanici onayi ile (WPF MessageBox).
- `quarantine_*` komutlari ADMIN_COMMANDS yukseltilmis kapisinda degil; sinir: Named Pipe DACL + yol/dogrulama + UI onayi.
- Push zarfinda gizli veri yok; yalnizca olay adi/topic/kucuk payload.

## Sinirlar
- Push su an karantina eylemleri icin yayinliyor; diger olay turleri icin genisletilebilir.
- Zaman cizelgesi mevcut veriden olusturulur (tam olay deposu gecmisi degil).
- Servis SCM dogrulamasi bu shell'de yapilmadi.

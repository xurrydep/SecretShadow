# Asama 9 - Push Genisletme ve Politika Gorunumu

## Kapsam
- Push yayinlari genisletildi: `file.analyzed` (analysis_service) ve `process.created`/`process.exited` (process monitor) olaylari IPC event zarfiyla yayinlanir.
- WPF istemcisi mevcut `EventReceived` aboneligiyle bu olaylarda gorunumu yeniler.
- Zaman cizelgesi secili risk icin mevcut veriden (risk + karantina + ilgili surec + son olaylar) gosterilir.
- `get_quarantine_policy` icin .NET DTO/client metodu eklendi; WPF politika degerini motordan salt-okunur gosterir.

## Guvenlik/Politika
- Otomatik karantina/silme yok; kullanici onayi zorunlu.
- Karantina komutlari mevcut politika ile (DACL + dogrulama + UI onayi).

## Sinirlar
- Push olaylari hafif ozet tasir; tam gecmis DB sorgularindan gelir.
- Zaman cizelgesi tam olay deposu sorgusu degil, mevcut verinin birlesimidir.
- Servis SCM/installer dogrulamasi bu asamada yapilmadi (Asama 10).

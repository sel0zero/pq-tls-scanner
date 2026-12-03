# pq-tls-scanner

[![tests](https://github.com/sel0zero/pq-tls-scanner/actions/workflows/tests.yml/badge.svg)](https://github.com/sel0zero/pq-tls-scanner/actions/workflows/tests.yml)

[English](README.md) · **Türkçe**

`pqscan`, TLS sunucularının post-kuantum kriptografiye ne kadar hazır olduğunu raporlar:
hangi anahtar değişimini kullandıklarını (hibrit X25519MLKEM768 mi, klasik mi), sertifikalarının
neyle imzalandığını ve gelecekteki bir kuantum bilgisayara karşı hâlâ neyin açıkta olduğunu.

[pq-hybrid-tls-lab](https://github.com/sel0zero/pq-hybrid-tls-lab) projesinin devamı olarak
yazıldı: laboratuvar post-kuantum TLS'in nasıl çalıştığını gösteriyor; bu araç henüz
kullanmayan sunucuları buluyor.

> **Sadece sahibi olduğun veya yazılı izin aldığın sistemleri tara.**

## Örnek

```
$ pqscan localhost:8443 localhost:8444 cloudflare.com github.com --cafile lab-cas.pem
TARGET          TLS  KEY EXCHANGE    CERTIFICATE          STATUS
localhost:8443  1.3  X25519MLKEM768  ML-DSA-65 15616 bit  READY
localhost:8444  1.3  X25519          EC prime256v1        VULNERABLE
cloudflare.com  1.3  X25519MLKEM768  EC prime256v1        PARTIAL
github.com      1.3  X25519          EC prime256v1        VULNERABLE
```

3 Aralık 2026'da tarandı. `localhost:8443` ve `:8444` laboratuvardaki iki sunucu.
Tam rapor: [`examples/sample-report.md`](examples/sample-report.md) ·
JSON: [`examples/sample-report.json`](examples/sample-report.json) ·
CBOM: [`examples/sample-cbom.json`](examples/sample-cbom.json).

## Durumların anlamı

| Durum | Anahtar değişimi | Sertifika | Anlamı |
| --- | --- | --- | --- |
| **READY** | Hibrit veya post-kuantum | ML-DSA / SLH-DSA | Tamamen post-kuantum |
| **PARTIAL** | Hibrit veya post-kuantum | Klasik | Kaydedilen trafik korumalı; sertifikanın da geçmesi gerekiyor |
| **VULNERABLE** | Klasik | Herhangi biri | Bugün kaydedilen trafik ileride çözülebilir |
| **ERROR** | — | — | TLS oturumu kurulamadı (port kapalı, TLS değil, alan adı bulunamadı) |

Durumu anahtar değişimi belirliyor, çünkü acil olan yarı o: saldırgan trafiği bugün kaydedip
kuantum bilgisayar çıktığında çözebilir ("şimdi kaydet, sonra çöz"). Sahte bir sertifika imzası
ise sadece bağlantı anında kuantum bilgisayarı olan birinin işine yarar. Bu yüzden klasik
sertifika daha düşük önem dereceli bir bulgu olarak raporlanıyor.

## Kurulum ve kullanım

Python 3.10+ ve OpenSSL **3.5 veya üstü** gerekir (`openssl version`).

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

pqscan example.com internal.example:8443          # tablo + bulgular
pqscan -f targets.txt --markdown report.md        # hedefler dosyadan, Markdown rapor
pqscan example.com --json report.json             # makinenin okuyacağı rapor
pqscan -f targets.txt --cbom cbom.json            # CycloneDX 1.6 CBOM
pqscan -f targets.txt --fail-on-vulnerable        # açık hedef varsa çıkış kodu 2 (CI için)
```

Diğer seçenekler: `--cafile` (laboratuvar CA'sı gibi ek bir CA'ya güven), `--groups` (teklif
edilecek anahtar değişimi grupları), `--timeout`.

## Nasıl çalışıyor

1. **probe** — hedefe `openssl s_client` ile bağlanır ve
   `X25519MLKEM768:X25519:secp256r1:secp384r1` gruplarını teklif eder (güncel tarayıcılar gibi
   önce hibrit).
2. **parse** — el sıkışma özetini okur: protokol, şifre takımı, seçilen grup, el sıkışma
   imzası ve sertifika zinciri.
3. **classify** — anahtar değişiminin ve sertifikanın türünü, genel durumu belirler; bulguları
   ekler (klasik anahtar değişimi, klasik sertifika, eski TLS sürümü, doğrulanamayan sertifika,
   30 gün içinde dolacak sertifika).
4. **report** — tabloyu basar; istenirse JSON, Markdown ve
   [CycloneDX 1.6 CBOM](https://cyclonedx.org/capabilities/cbom/) (kriptografik bileşen
   listesi) yazar: her TLS oturumu, sertifika ve algoritma, NIST kuantum güvenlik seviyesiyle
   (RSA/ECC için 0, ML-KEM-768 ve ML-DSA-65 için 3) birer `cryptographic-asset` olarak.

OpenSSL'in komut satırı aracını kullanmak, aracı ek kütüphanesiz ve sonuçlarını elle kontrol
edilebilir tutuyor.

## Testler

```bash
python3 -m pytest -q
```

Parser ve sınıflandırıcı, [`tests/fixtures/`](tests/fixtures/) klasöründe saklanan **gerçek
el sıkışmalara** karşı test ediliyor: laboratuvarın post-kuantum ve klasik sunucuları,
Cloudflare ve GitHub. Yeni kayıtlar `scripts/capture-fixture.sh` ile alınıyor; script oturum
biletlerini kestiği için repoya oturuma özel sırlar girmiyor.

## Sınırlamalar

- Sunucunun desteklediği bütün grupları değil, teklif edilenler arasından **seçtiği** grubu raporlar.
- Sadece TCP üzerinde TLS (HTTPS ve benzerleri); QUIC ve STARTTLS yok.
- `openssl s_client` çıktısının metin biçimine bağlı; bu biçim sürümler arasında değişebilir.

## Yol haritası

- [x] Tek el sıkışmayı okumak: protokol, şifre takımı, anahtar değişimi grubu, sertifika zinciri
- [x] Sınıflandırma: hazır / kısmen hazır / kuantuma açık
- [x] Birden çok hedef, tablo çıktısı
- [x] JSON ve Markdown rapor, `--fail-on-vulnerable`
- [x] CBOM (CycloneDX 1.6) çıktısı
- [x] GitHub Actions ile CI (Python 3.10, 3.12, 3.13)

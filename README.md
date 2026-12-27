# web_scanner

Web guvenlik tarama araci. Bir hedef URL uzerinde pasif ve yari-aktif
kontroller yaparak yapilandirma, dosya ve yuzey bulgularini raporlar.
Bulunan her bulgu icin duzeltme (kapatma) onerisi sunar.

## Ozellikler

- DNS cozumleme ve alt alan adi kesfi (34 onek)
- Port taramasi (24 yaygin port)
- Sunucu parmak izi ve bilinen zafiyetli surum eslesmesi
- Guvenlik basliklari denetimi (10 baslik)
- Hassas dosya/dizin taramasi (33 yol)
- Dizin kesfi / brute-force (90+ kelime)
- Kaynak kod analizi (yorum, gizli input, API anahtari, PEM, sifre deseni)
- SSL sertifika gecerlilik ve kalan gun kontrolu
- Yonlendirme zinciri ve dis yonlendirme tespiti
- 3D terminal arayuzu (rich), seviyelendirilmis bulgu raporu

## Kurulum

```bash
git clone https://github.com/<kullanici>/web_scanner.git
cd web_scanner
pip install -r requirements.txt

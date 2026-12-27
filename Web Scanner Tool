# web_acik_tarayici.py
# Sürüm: 3.0 - uluslararasi siber guvenlik projesi kapsami
# Terminal 3D arayuz + tam tarama modulleri
# Dil: Python 3
# Bagimliliklar: requests, rich, pyfiglet, colorama, dnspython

import requests
import socket
import ssl
import re
import time
import math
import sys
import os
from urllib.parse import urlparse, urljoin
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, BarColumn, TextColumn
from rich.layout import Layout
from rich.live import Live
from rich.text import Text
from rich.align import Align
from rich import box

# ============================================================
# YAPILANDIRMA
# ============================================================
ZAMAN_ASIMI = 8
MAKS_THREAD = 20
KULLANICI_ARACISI = "Mozilla/5.0 (X11; Linux x86_64) AcikTarayici/3.0"
MAKS_ISTEK_SAYISI = 500
ISTEK_ARASI_GECIKME = 0.03
MAKS_YANIT_BOYUTU = 2 * 1024 * 1024

SINIRLAMA_AKTIF = True
IZINLI_ALAN_ADLARI = []
KARA_LISTE_ALAN_ADLARI = []

ALT_ALAN_ONEKLERI = [
    "www",
    "mail",
    "ftp",
    "admin",
    "api",
    "dev",
    "test",
    "staging",
    "blog",
    "shop",
    "store",
    "app",
    "portal",
    "vpn",
    "remote",
    "cpanel",
    "webmail",
    "ns1",
    "ns2",
    "dns",
    "mx",
    "smtp",
    "git",
    "ci",
    "cd",
    "jenkins",
    "docker",
    "registry",
    "monitor",
    "grafana",
    "prometheus",
    "kibana",
    "elastic",
    "db",
    "sql",
]

YAYGIN_PORTLAR = [
    21,
    22,
    23,
    25,
    53,
    80,
    110,
    143,
    443,
    445,
    993,
    995,
    1433,
    1521,
    2049,
    3306,
    3389,
    5432,
    5900,
    6379,
    8080,
    8443,
    9200,
    27017,
]

DIZIN_KELIMELERI = [
    "admin",
    "login",
    "dashboard",
    "panel",
    "manage",
    "management",
    "api",
    "v1",
    "v2",
    "v3",
    "graphql",
    "rest",
    "soap",
    "swagger",
    "docs",
    "documentation",
    "help",
    "support",
    "status",
    "health",
    "backup",
    "backups",
    "old",
    "new",
    "test",
    "testing",
    "dev",
    "staging",
    "prod",
    "production",
    "private",
    "internal",
    "secret",
    "config",
    "configuration",
    "settings",
    "setup",
    "install",
    "upload",
    "uploads",
    "files",
    "file",
    "download",
    "downloads",
    "images",
    "img",
    "css",
    "js",
    "assets",
    "static",
    "media",
    "user",
    "users",
    "account",
    "accounts",
    "profile",
    "profiles",
    "search",
    "find",
    "query",
    "data",
    "database",
    "db",
    "sql",
    "log",
    "logs",
    "error",
    "errors",
    "debug",
    "trace",
    "info",
    "robots.txt",
    "sitemap.xml",
    "crossdomain.xml",
    ".well-known",
    "security.txt",
    "humans.txt",
    "ads.txt",
    "phpinfo.php",
    "info.php",
    "test.php",
    "index.php",
    "wp-login.php",
    "wp-admin",
    "administrator",
    "admin.php",
    "login.php",
    "console",
    "shell",
    "terminal",
    "cmd",
    "exec",
    "system",
    "actuator",
    "actuator/health",
    "actuator/env",
    "actuator/mappings",
    ".git",
    ".svn",
    ".hg",
    ".env",
    ".env.local",
    ".env.prod",
    "server-status",
    "server-info",
    ".htaccess",
    ".htpasswd",
]

HASSAS_YOLLAR = [
    "/.env",
    "/.git/config",
    "/.git/HEAD",
    "/.svn/entries",
    "/wp-config.php",
    "/config.php",
    "/backup.sql",
    "/db.sql",
    "/phpinfo.php",
    "/info.php",
    "/admin",
    "/admin/login",
    "/administrator",
    "/wp-admin",
    "/wp-login.php",
    "/robots.txt",
    "/sitemap.xml",
    "/.htaccess",
    "/server-status",
    "/.DS_Store",
    "/crossdomain.xml",
    "/api/v1",
    "/api/v2",
    "/graphql",
    "/swagger.json",
    "/.well-known/security.txt",
    "/backup.zip",
    "/site.zip",
    "/composer.json",
    "/package.json",
    "/Dockerfile",
    "/docker-compose.yml",
    "/.idea/workspace.xml",
]

GUVENLIK_BASLIKLARI = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "X-XSS-Protection",
    "Referrer-Policy",
    "Permissions-Policy",
    "Cross-Origin-Embedder-Policy",
    "Cross-Origin-Opener-Policy",
    "Cross-Origin-Resource-Policy",
]

ZAFIYETLI_SUNUCU_DESENLERI = {
    "Apache/2.4.49": "CVE-2021-41773 - yol gecisi",
    "Apache/2.4.50": "CVE-2021-42013 - yol gecisi",
    "nginx/1.18.0": "bilinen orta seviye zafiyetler",
    "Microsoft-IIS/7.5": "eski IIS, coklu zafiyet",
    "Microsoft-IIS/8.0": "eski IIS, coklu zafiyet",
    "PHP/5.": "eski PHP, desteklenmiyor",
    "PHP/7.0": "eski PHP, desteklenmiyor",
    "PHP/7.1": "eski PHP, desteklenmiyor",
    "OpenSSL/1.0": "eski OpenSSL, Heartbleed riski",
    "OpenSSL/1.1.0": "eski OpenSSL",
}

# ============================================================
# GLOBAL DURUM
# ============================================================
console = Console()
ISTEK_SAYACI = {"toplam": 0, "basarili": 0, "hata": 0, "engellenen": 0}
BULGULAR = {"kritik": [], "yuksek": [], "orta": [], "dusuk": [], "bilgi": []}


# ============================================================
# 3D TERMINAL ARAYUZ
# ============================================================
def uc_boyutlu_baslik():
    # 3D gorunumlu ASCII baslik uretir
    baslik = r"""
    ╔══════════════════════════════════════════════════════════════╗
    ║                                                              ║
    ║   ██████╗ ██████╗ ██╗   ██╗██████╗ ███████╗██████╗ ██╗  ██╗  ║
    ║  ██╔════╝██╔═══██╗██║   ██║██╔══██╗██╔════╝██╔══██╗╚██╗██╔╝  ║
    ║  ██║     ██║   ██║██║   ██║██████╔╝█████╗  ██████╔╝ ╚███╔╝   ║
    ║  ██║     ██║   ██║██║   ██║██╔══██╗██╔══╝  ██╔══██╗ ██╔██╗   ║
    ║  ╚██████╗╚██████╔╝╚██████╔╝██████╔╝███████╗██║  ██║██╔╝ ██╗  ║
    ║   ╚═════╝ ╚═════╝  ╚═════╝ ╚═════╝ ╚══════╝╚═╝  ╚═╝╚═╝  ╚═╝  ║
    ║                                                              ║
    ║        >>> 3D SIBER GUVENLIK TARAMA TERMINALI <<<            ║
    ║              surum 3.0 - uluslararasi kapsam                 ║
    ╚══════════════════════════════════════════════════════════════╝
    """
    return baslik


def perspektif_cubuk(genislik, doluluk, karakter="█"):
    # 3D perspektifli ilerleme cubugu uretir
    dolu = int(genislik * doluluk)
    bos = genislik - dolu
    # Egimli gorunum icin karakter dizisi
    sol = "▕"
    sag = "▏"
    return sol + (karakter * dolu) + ("░" * bos) + sag


def uc_boyutlu_panel(icerik, baslik="", renk="cyan"):
    # 3D golgeli panel olusturur
    return Panel(
        icerik,
        title=baslik,
        border_style=renk,
        box=box.DOUBLE_EDGE,
        padding=(1, 2),
    )


def durum_satiri(mesaj, tur="bilgi"):
    # Renkli durum satiri yazdirir
    renkler = {
        "bilgi": "cyan",
        "basari": "green",
        "uyari": "yellow",
        "hata": "red",
        "kritik": "bright_red",
        "yuksek": "red",
        "orta": "yellow",
        "dusuk": "green",
    }
    renk = renkler.get(tur, "white")
    console.print(f"[{renk}]▸ {mesaj}[/{renk}]")


def bulgu_ekle(seviye, baslik, detay, kapatma=""):
    # Bulguyu ilgili seviyeye kaydeder
    if seviye not in BULGULAR:
        seviye = "bilgi"
    BULGULAR[seviye].append(
        {
            "baslik": baslik,
            "detay": detay,
            "kapatma": kapatma,
            "zaman": datetime.now().isoformat(),
        }
    )


# ============================================================
# SINIRLAMA KONTROLLERI
# ============================================================
def sinirlama_kontrol(hedef_url):
    if not SINIRLAMA_AKTIF:
        return True, "sinirlama kapali"
    hostname = urlparse(hedef_url).hostname
    if not hostname:
        return False, "gecersiz hedef"
    for kara in KARA_LISTE_ALAN_ADLARI:
        if hostname == kara or hostname.endswith("." + kara):
            ISTEK_SAYACI["engellenen"] += 1
            return False, "hedef kara listede: " + kara
    if IZINLI_ALAN_ADLARI:
        izinli = any(
            hostname == i or hostname.endswith("." + i) for i in IZINLI_ALAN_ADLARI
        )
        if not izinli:
            ISTEK_SAYACI["engellenen"] += 1
            return False, "hedef izinli listede degil"
    if hostname in ("localhost", "127.0.0.1", "::1"):
        ISTEK_SAYACI["engellenen"] += 1
        return False, "yerel hedef engellendi"
    return True, "izinli"


def istek_limiti_asildi():
    return ISTEK_SAYACI["toplam"] >= MAKS_ISTEK_SAYISI


def hedef_normalle(hedef):
    if not hedef.startswith(("http://", "https://")):
        hedef = "http://" + hedef
    return hedef.rstrip("/")


def http_istek(url, yontem="GET"):
    if istek_limiti_asildi():
        return None
    ISTEK_SAYACI["toplam"] += 1
    time.sleep(ISTEK_ARASI_GECIKME)
    try:
        yanit = requests.request(
            yontem,
            url,
            timeout=ZAMAN_ASIMI,
            headers={"User-Agent": KULLANICI_ARACISI},
            allow_redirects=False,
            verify=False,
            stream=True,
        )
        icerik = b""
        for parca in yanit.iter_content(8192):
            icerik += parca
            if len(icerik) > MAKS_YANIT_BOYUTU:
                break
        yanit._content = icerik
        ISTEK_SAYACI["basarili"] += 1
        return yanit
    except requests.RequestException:
        ISTEK_SAYACI["hata"] += 1
        return None


# ============================================================
# TARAMA MODULLERI
# ============================================================
def dns_kayitlari(hostname):
    sonuc = {"ip": None, "hata": None}
    try:
        sonuc["ip"] = socket.gethostbyname(hostname)
    except socket.gaierror as hata:
        sonuc["hata"] = str(hata)
    return sonuc


def alt_alan_kontrol(hostname):
    bulunan = []

    def tek_onek(onek):
        tam_ad = onek + "." + hostname
        try:
            ip = socket.gethostbyname(tam_ad)
            return {"alt_alan": tam_ad, "ip": ip}
        except socket.gaierror:
            return None

    with ThreadPoolExecutor(max_workers=MAKS_THREAD) as havuz:
        for sonuc in havuz.map(tek_onek, ALT_ALAN_ONEKLERI):
            if sonuc is not None:
                bulunan.append(sonuc)
    return bulunan


def port_taramasi_yap(hostname):
    acik = []

    def tek_port(port):
        try:
            with socket.create_connection((hostname, port), timeout=3):
                return port
        except (socket.timeout, ConnectionRefusedError, OSError):
            return None

    with ThreadPoolExecutor(max_workers=MAKS_THREAD) as havuz:
        for sonuc in havuz.map(tek_port, YAYGIN_PORTLAR):
            if sonuc is not None:
                acik.append(sonuc)
    return acik


def sunucu_bilgisi_topla(url):
    sonuc = {"basliklar": {}, "sunucu": None, "x_powered": None}
    yanit = http_istek(url)
    if yanit is None:
        return sonuc
    sonuc["basliklar"] = dict(yanit.headers)
    sonuc["sunucu"] = yanit.headers.get("Server")
    sonuc["x_powered"] = yanit.headers.get("X-Powered-By")
    return sonuc


def zafiyetli_surum_kontrol(sunucu, x_powered):
    bulgular = []
    for deger in (sunucu, x_powered):
        if not deger:
            continue
        for desen, aciklama in ZAFIYETLI_SUNUCU_DESENLERI.items():
            if desen.lower() in deger.lower():
                bulgular.append({"baslik": desen, "deger": deger, "aciklama": aciklama})
    return bulgular


def guvenlik_baslik_kontrol(basliklar):
    return [b for b in GUVENLIK_BASLIKLARI if b not in basliklar]


def hassas_yol_tara(taban_url):
    bulgular = []

    def tek_yol_kontrol(yol):
        if istek_limiti_asildi():
            return None
        yanit = http_istek(taban_url + yol)
        if yanit is None:
            return None
        if yanit.status_code in (200, 301, 302, 401, 403):
            return {"yol": yol, "durum": yanit.status_code, "boyut": len(yanit.content)}
        return None

    with ThreadPoolExecutor(max_workers=MAKS_THREAD) as havuz:
        for sonuc in havuz.map(tek_yol_kontrol, HASSAS_YOLLAR):
            if sonuc is not None:
                bulgular.append(sonuc)
    return bulgular


def dizin_kesfi_yap(taban_url):
    bulgular = []

    def tek_kelime(kelime):
        if istek_limiti_asildi():
            return None
        yanit = http_istek(taban_url + "/" + kelime)
        if yanit is None:
            return None
        if yanit.status_code in (200, 301, 302, 401, 403):
            return {
                "yol": "/" + kelime,
                "durum": yanit.status_code,
                "boyut": len(yanit.content),
            }
        return None

    with ThreadPoolExecutor(max_workers=MAKS_THREAD) as havuz:
        for sonuc in havuz.map(tek_kelime, DIZIN_KELIMELERI):
            if sonuc is not None:
                bulgular.append(sonuc)
    return bulgular


def kaynak_kod_analizi(url):
    bulgular = []
    yanit = http_istek(url)
    if yanit is None:
        return bulgular
    try:
        html = yanit.text
    except Exception:
        return bulgular
    for yorum in re.findall(r"<!--(.*?)-->", html, re.DOTALL):
        temiz = yorum.strip()
        if temiz:
            bulgular.append({"tur": "HTML yorumu", "icerik": temiz[:200]})
    for g in re.findall(r'<input[^>]*type=["\']hidden["\'][^>]*>', html, re.IGNORECASE):
        bulgular.append({"tur": "Gizli input", "icerik": g[:200]})
    for desen, ad in [
        (r"api[_-]?key\s*[:=]\s*['\"]([A-Za-z0-9_\-]{16,})['\"]", "API anahtari"),
        (r"secret\s*[:=]\s*['\"]([A-Za-z0-9_\-]{16,})['\"]", "Secret"),
        (r"token\s*[:=]\s*['\"]([A-Za-z0-9_\-]{16,})['\"]", "Token"),
        (r"AKIA[0-9A-Z]{16}", "AWS access key"),
        (r"-----BEGIN (RSA |EC )?PRIVATE KEY-----", "Ozel anahtar"),
        (r"password\s*[:=]\s*['\"]([^'\"]{6,})['\"]", "Sifre deseni"),
    ]:
        for eslesme in re.findall(desen, html, re.IGNORECASE):
            bulgular.append({"tur": ad, "icerik": str(eslesme)[:100]})
    for js in re.findall(r'src=["\']([^"\']+\.js[^"\']*)["\']', html):
        bulgular.append({"tur": "JS dosyasi", "icerik": js[:200]})
    for link in re.findall(r'href=["\']([^"\']+)["\']', html):
        if (
            link.startswith(("http://", "https://"))
            and urlparse(link).hostname != urlparse(url).hostname
        ):
            bulgular.append({"tur": "Dis baglanti", "icerik": link[:200]})
    return bulgular


def ssl_kontrol(hostname):
    sonuc = {"gecerli": False, "bitis": None, "kalan_gun": None, "hata": None}
    try:
        baglam = ssl.create_default_context()
        with socket.create_connection((hostname, 443), timeout=ZAMAN_ASIMI) as sock:
            with baglam.wrap_socket(sock, server_hostname=hostname) as ssock:
                sertifika = ssock.getpeercert()
                sonuc["gecerli"] = True
                bitis_str = sertifika.get("notAfter")
                if bitis_str:
                    bitis = datetime.strptime(bitis_str, "%b %d %H:%M:%S %Y %Z")
                    sonuc["bitis"] = bitis.isoformat()
                    sonuc["kalan_gun"] = (bitis - datetime.utcnow()).days
    except Exception as hata:
        sonuc["hata"] = str(hata)
    return sonuc


def yonlendirme_zinciri(url):
    zincir = []
    mevcut = url
    for _ in range(5):
        yanit = http_istek(mevcut)
        if yanit is None:
            break
        konum = yanit.headers.get("Location")
        if not konum:
            break
        zincir.append({"kaynak": mevcut, "hedef": konum, "durum": yanit.status_code})
        mevcut = urljoin(mevcut, konum)
        if not mevcut.startswith(urlparse(url).scheme + "://" + urlparse(url).netloc):
            zincir.append({"dis_yonlendirme": mevcut})
            break
    return zincir


# ============================================================
# RAPORLAMA
# ============================================================
def bulgu_tablosu(seviye, baslik):
    # Seviyeye gore bulgu tablosu olusturur
    tablo = Table(title=baslik, box=box.DOUBLE_EDGE, border_style="cyan")
    tablo.add_column("Bulgu", style="bold")
    tablo.add_column("Detay", style="white")
    tablo.add_column("Kapatma", style="green")
    for b in BULGULAR[seviye]:
        tablo.add_row(
            b["baslik"], b["detay"][:80], b["kapatma"][:80] if b["kapatma"] else "-"
        )
    return tablo


def sinirlama_raporu():
    tablo = Table(title="SINIRLAMA DURUMU", box=box.DOUBLE_EDGE, border_style="yellow")
    tablo.add_column("Parametre", style="bold cyan")
    tablo.add_column("Deger", style="white")
    tablo.add_row("Aktif", str(SINIRLAMA_AKTIF))
    tablo.add_row("Toplam istek", f"{ISTEK_SAYACI['toplam']} / {MAKS_ISTEK_SAYISI}")
    tablo.add_row("Basarili", str(ISTEK_SAYACI["basarili"]))
    tablo.add_row("Hata", str(ISTEK_SAYACI["hata"]))
    tablo.add_row("Engellenen", str(ISTEK_SAYACI["engellenen"]))
    tablo.add_row("Istekler arasi gecikme", f"{ISTEK_ARASI_GECIKME} s")
    tablo.add_row("Maks yanit boyutu", f"{MAKS_YANIT_BOYUTU} bayt")
    tablo.add_row("Maks thread", str(MAKS_THREAD))
    if IZINLI_ALAN_ADLARI:
        tablo.add_row("Izinli alan adlari", ", ".join(IZINLI_ALAN_ADLARI))
    if KARA_LISTE_ALAN_ADLARI:
        tablo.add_row("Kara liste alan adlari", ", ".join(KARA_LISTE_ALAN_ADLARI))
    if istek_limiti_asildi():
        tablo.add_row("UYARI", "istek limiti asildi")
    console.print(tablo)


# ============================================================
# ANA TARAMA
# ============================================================
def tarama_raporu(hedef):
    console.clear()
    console.print(uc_boyutlu_baslik(), style="bold cyan")

    url = hedef_normalle(hedef)
    izin, neden = sinirlama_kontrol(url)
    if not izin:
        console.print(
            uc_boyutlu_panel(
                f"[red]TARAMA ENGELLENDI[/red]\nNeden: {neden}", "ENGELLENDI", "red"
            )
        )
        sinirlama_raporu()
        return

    hostname = urlparse(url).hostname
    console.print(
        uc_boyutlu_panel(
            f"[cyan]Hedef:[/cyan] {url}\n[cyan]Hostname:[/cyan] {hostname}",
            "HEDEF",
            "cyan",
        )
    )

    # Ilerleme cubugu ile modulleri calistir
    moduller = [
        ("DNS cozumleme", lambda: dns_kayitlari(hostname)),
        ("Alt alan adi kesfi", lambda: alt_alan_kontrol(hostname)),
        ("Port taramasi", lambda: port_taramasi_yap(hostname)),
        ("Sunucu bilgisi", lambda: sunucu_bilgisi_topla(url)),
        (
            "Guvenlik basliklari",
            lambda: guvenlik_baslik_kontrol(sunucu_bilgisi_topla(url)["basliklar"]),
        ),
        ("Hassas yol taramasi", lambda: hassas_yol_tara(url)),
        ("Dizin kesfi", lambda: dizin_kesfi_yap(url)),
        ("Kaynak kod analizi", lambda: kaynak_kod_analizi(url)),
        ("SSL kontrolu", lambda: ssl_kontrol(hostname)),
        ("Yonlendirme analizi", lambda: yonlendirme_zinciri(url)),
    ]

    sonuclar = {}
    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(bar_width=40, complete_style="cyan", finished_style="green"),
        TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
        console=console,
    ) as ilerleme:
        gorev = ilerleme.add_task("[cyan]Tarama basliyor...", total=len(moduller))
        for ad, fonk in moduller:
            ilerleme.update(gorev, description=f"[cyan]{ad}...")
            try:
                sonuclar[ad] = fonk()
            except Exception as hata:
                sonuclar[ad] = None
                durum_satiri(f"{ad} hatasi: {hata}", "hata")
            ilerleme.advance(gorev)
        ilerleme.update(gorev, description="[green]Tarama tamamlandi")

    # DNS
    dns = sonuclar.get("DNS cozumleme") or {}
    console.print(
        uc_boyutlu_panel(
            f"[cyan]IP adresi:[/cyan] {dns.get('ip') or 'cozulemedi'}\n"
            f"[cyan]Hata:[/cyan] {dns.get('hata') or '-'}",
            "DNS",
            "cyan",
        )
    )

    # Alt alan adlari
    alt_alanlar = sonuclar.get("Alt alan adi kesfi") or []
    if alt_alanlar:
        tablo = Table(title="ALT ALAN ADLARI", box=box.DOUBLE_EDGE, border_style="cyan")
        tablo.add_column("Alt alan", style="bold")
        tablo.add_column("IP", style="white")
        for a in alt_alanlar:
            tablo.add_row(a["alt_alan"], a["ip"])
        console.print(tablo)
        bulgu_ekle(
            "bilgi",
            "Alt alan adi kesfi",
            f"{len(alt_alanlar)} alt alan bulundu",
            "Gereksiz alt alanlari kaldir",
        )
    else:
        durum_satiri("Alt alan adi bulunamadi.", "bilgi")

    # Portlar
    portlar = sonuclar.get("Port taramasi") or []
    if portlar:
        tablo = Table(title="ACIK PORTLAR", box=box.DOUBLE_EDGE, border_style="red")
        tablo.add_column("Port", style="bold red")
        tablo.add_column("Kapatma onerisi", style="green")
        for p in portlar:
            tablo.add_row(
                str(p), "Gereksiz portu guvenlik duvari ile kapat, servisi kaldir"
            )
            bulgu_ekle(
                "yuksek",
                f"Acik port {p}",
                f"Port {p} acik",
                "Guvenlik duvari ile kapat",
            )
        console.print(tablo)
    else:
        durum_satiri("Yaygin portlarda acik port bulunamadi.", "bilgi")

    # Sunucu bilgisi
    bilgi = sonuclar.get("Sunucu bilgisi") or {}
    console.print(
        uc_boyutlu_panel(
            f"[cyan]Server:[/cyan] {bilgi.get('sunucu') or '-'}\n"
            f"[cyan]X-Powered-By:[/cyan] {bilgi.get('x_powered') or '-'}",
            "SUNUCU",
            "cyan",
        )
    )
    zafiyetler = zafiyetli_surum_kontrol(bilgi.get("sunucu"), bilgi.get("x_powered"))
    if zafiyetler:
        for z in zafiyetler:
            durum_satiri(f"ZAFIYETLI SURUM: {z['baslik']} | {z['aciklama']}", "kritik")
            bulgu_ekle(
                "kritik", z["baslik"], z["aciklama"], "Yazilimi guncel surume yukselt"
            )
    else:
        durum_satiri("Bilinen zafiyetli surum eslesmesi yok.", "bilgi")

    # Guvenlik basliklari
    eksik = sonuclar.get("Guvenlik basliklari") or []
    if eksik:
        tablo = Table(
            title="EKSIK GUVENLIK BASLIKLARI",
            box=box.DOUBLE_EDGE,
            border_style="yellow",
        )
        tablo.add_column("Baslik", style="bold yellow")
        tablo.add_column("Kapatma", style="green")
        for b in eksik:
            tablo.add_row(b, "nginx.conf / httpd.conf / .htaccess dosyasina ekle")
            bulgu_ekle("orta", f"Eksik baslik: {b}", b, "Sunucu yapilandirmasina ekle")
        console.print(tablo)
    else:
        durum_satiri("Tum temel guvenlik basliklari mevcut.", "basari")

    # Hassas yollar
    yollar = sonuclar.get("Hassas yol taramasi") or []
    if yollar:
        tablo = Table(
            title="HASSAS DOSYA VE DIZINLER", box=box.DOUBLE_EDGE, border_style="red"
        )
        tablo.add_column("Yol", style="bold red")
        tablo.add_column("Durum", style="white")
        tablo.add_column("Boyut", style="white")
        tablo.add_column("Kapatma", style="green")
        for y in yollar:
            tablo.add_row(
                y["yol"],
                str(y["durum"]),
                str(y["boyut"]),
                "Erisimi kapat veya dosyayi kaldir",
            )
            seviye = "kritik" if y["durum"] == 200 else "yuksek"
            bulgu_ekle(
                seviye,
                f"Hassas yol: {y['yol']}",
                f"Durum {y['durum']}",
                "Erisimi kapat",
            )
        console.print(tablo)
    else:
        durum_satiri("Hassas yol bulunamadi.", "bilgi")

    # Dizin kesfi
    dizinler = sonuclar.get("Dizin kesfi") or []
    if dizinler:
        tablo = Table(title="DIZIN KESFI", box=box.DOUBLE_EDGE, border_style="yellow")
        tablo.add_column("Yol", style="bold")
        tablo.add_column("Durum", style="white")
        tablo.add_column("Kapatma", style="green")
        for d in dizinler:
            tablo.add_row(
                d["yol"],
                str(d["durum"]),
                "Dizin erisimini kisitla, kimlik dogrulamasi ekle",
            )
            bulgu_ekle(
                "orta", f"Dizin: {d['yol']}", f"Durum {d['durum']}", "Erisimi kisitla"
            )
        console.print(tablo)
    else:
        durum_satiri("Dizin bulunamadi.", "bilgi")

    # Kaynak kod analizi
    kod_bulgular = sonuclar.get("Kaynak kod analizi") or []
    if kod_bulgular:
        tablo = Table(
            title="KAYNAK KOD ANALIZI", box=box.DOUBLE_EDGE, border_style="yellow"
        )
        tablo.add_column("Tur", style="bold")
        tablo.add_column("Icerik", style="white")
        for k in kod_bulgular:
            tablo.add_row(k["tur"], k["icerik"][:80])
            bulgu_ekle(
                "orta",
                k["tur"],
                k["icerik"][:80],
                "Yorumlari ve gizli alanlari uretim kodundan cikar",
            )
        console.print(tablo)
    else:
        durum_satiri("Kaynak kodda bulgu yok.", "bilgi")

    # SSL
    ssl_bilgi = sonuclar.get("SSL kontrolu") or {}
    if url.startswith("https"):
        if ssl_bilgi.get("gecerli"):
            console.print(
                uc_boyutlu_panel(
                    f"[green]Sertifika gecerli[/green]\nBitis: {ssl_bilgi.get('bitis')}\nKalan gun: {ssl_bilgi.get('kalan_gun')}",
                    "SSL",
                    "green",
                )
            )
            if ssl_bilgi.get("kalan_gun") is not None and ssl_bilgi["kalan_gun"] < 30:
                durum_satiri("Sertifika 30 gunden az surede dolacak.", "uyari")
                bulgu_ekle(
                    "yuksek",
                    "SSL sertifika yakinda dolacak",
                    f"{ssl_bilgi['kalan_gun']} gun",
                    "Sertifikayi yenile",
                )
        else:
            durum_satiri(f"Sertifika hatasi: {ssl_bilgi.get('hata')}", "kritik")
            bulgu_ekle(
                "kritik",
                "SSL sertifika hatasi",
                str(ssl_bilgi.get("hata")),
                "Gecerli sertifika kur",
            )
    else:
        durum_satiri("Hedef HTTPS degil.", "uyari")
        bulgu_ekle(
            "yuksek", "HTTPS yok", "Hedef HTTP uzerinden", "HTTPS'e gec ve HSTS ekle"
        )

    # Yonlendirme
    zincir = sonuclar.get("Yonlendirme analizi") or []
    if zincir:
        tablo = Table(
            title="YONLENDIRME ZINCIRI", box=box.DOUBLE_EDGE, border_style="cyan"
        )
        tablo.add_column("Kaynak", style="white")
        tablo.add_column("Hedef", style="white")
        tablo.add_column("Durum", style="white")
        for adim in zincir:
            if "dis_yonlendirme" in adim:
                tablo.add_row("DIS YONLENDIRME", adim["dis_yonlendirme"], "-")
                bulgu_ekle(
                    "orta",
                    "Dis yonlendirme",
                    adim["dis_yonlendirme"],
                    "Yonlendirme hedeflerini beyaz listeye al",
                )
            else:
                tablo.add_row(adim["kaynak"], adim["hedef"], str(adim["durum"]))
        console.print(tablo)
    else:
        durum_satiri("Yonlendirme yok.", "bilgi")

    # Ozet
    console.print("\n")
    ozet_tablo = Table(title="BULGU OZETI", box=box.DOUBLE_EDGE, border_style="cyan")
    ozet_tablo.add_column("Seviye", style="bold")
    ozet_tablo.add_column("Adet", style="white")
    for seviye, renk in [
        ("kritik", "red"),
        ("yuksek", "yellow"),
        ("orta", "cyan"),
        ("dusuk", "green"),
        ("bilgi", "white"),
    ]:
        ozet_tablo.add_row(f"[{renk}]{seviye}[/{renk}]", str(len(BULGULAR[seviye])))
    console.print(ozet_tablo)

    sinirlama_raporu()
    console.print(
        uc_boyutlu_panel("[green]TARAMA TAMAMLANDI[/green]", "BITIS", "green")
    )


# ============================================================
# GIRIS
# ============================================================
def ana_menu():
    console.clear()
    console.print(uc_boyutlu_baslik(), style="bold cyan")
    console.print(
        uc_boyutlu_panel(
            "[cyan]1[/cyan] - Tek hedef tara\n"
            "[cyan]2[/cyan] - Sinirlama ayarlarini goster\n"
            "[cyan]3[/cyan] - Cikis",
            "ANA MENU",
            "cyan",
        )
    )
    secim = console.input("[bold cyan]Secim:[/bold cyan] ").strip()
    if secim == "1":
        hedef = console.input(
            "[bold cyan]Hedef URL (ornek: https://site.com):[/bold cyan] "
        ).strip()
        if hedef:
            tarama_raporu(hedef)
        else:
            durum_satiri("Gecersiz hedef.", "hata")
    elif secim == "2":
        sinirlama_raporu()
    elif secim == "3":
        console.print("[cyan]Cikiliyor...[/cyan]")
        sys.exit(0)
    else:
        durum_satiri("Gecersiz secim.", "hata")


if __name__ == "__main__":
    try:
        if len(sys.argv) >= 2:
            tarama_raporu(sys.argv[1])
        else:
            ana_menu()
    except KeyboardInterrupt:
        console.print("\n[yellow]Kullanici tarafindan durduruldu.[/yellow]")
        sys.exit(0)

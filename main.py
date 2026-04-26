"""
vpn_checker.py — утилита для проверки VPN
Использование:
  python main.py --all          # всё сразу
  python main.py --ip           # только IP и геолокация
  python main.py --dns          # только DNS leak
  python main.py --ping         # только пинг
  python main.py --speed        # только тест скорости
  python main.py --ip --ping    # несколько проверок
"""

import argparse
import requests
import socket
import time
import dns.resolver


# ─────────────────────────────────────────────
#  1. ПРОВЕРКА IP И СТРАНЫ
# ─────────────────────────────────────────────

def check_ip():
    """
    Запрашивает текущий публичный IP через ip-api.com.
    Возвращает словарь с IP, страной, городом и провайдером.
    """
    print("\n" + "═" * 50)
    print("  🌍  IP И ГЕОЛОКАЦИЯ")
    print("═" * 50)

    try:
        url = "http://ip-api.com/json/?fields=status,query,country,regionName,city,isp,org"
        response = requests.get(url, timeout=5)
        data = response.json()

        if data["status"] == "success":
            print(f"  IP-адрес   : {data['query']}")
            print(f"  Страна     : {data['country']}")
            print(f"  Регион     : {data['regionName']}")
            print(f"  Город      : {data['city']}")
            print(f"  Провайдер  : {data['isp']}")
            print(f"  Организация: {data['org']}")

            # Эвристика — если провайдер звучит как VPN/хостинг, скорее всего VPN работает
            vpn_keywords = ["vpn", "proxy", "hosting", "cloud", "datacenter",
                            "server", "virtual", "mullvad", "nord", "express",
                            "surfshark", "proton", "tunnel"]
            isp_lower = (data["isp"] + data["org"]).lower()
            looks_like_vpn = any(kw in isp_lower for kw in vpn_keywords)

            print()
            if looks_like_vpn:
                print("  ✅  Похоже на VPN / прокси")
            else:
                print("  ⚠️   Похоже на реальный IP провайдера")

            return data

        else:
            print("  ❌  Не удалось получить данные")
            return None

    except requests.exceptions.Timeout:
        print("  ❌  Таймаут — нет соединения?")
        return None
    except Exception as e:
        print(f"  ❌  Ошибка: {e}")
        return None


# ─────────────────────────────────────────────
#  2. ПРОВЕРКА DNS LEAK
# ─────────────────────────────────────────────

def check_dns_leak():
    """
    DNS leak — это когда DNS-запросы идут мимо VPN, через реального провайдера.
    Провайдер тогда видит все сайты которые ты запрашиваешь, даже если трафик зашифрован.

    Проверяем: какие DNS-серверы настроены в системе и кому они принадлежат.
    """
    print("\n" + "═" * 50)
    print("  🔍  ПРОВЕРКА DNS LEAK")
    print("═" * 50)

    # Известные безопасные публичные DNS — если используешь их, утечки нет
    known_safe_dns = {
        "1.1.1.1":       "Cloudflare",
        "1.0.0.1":       "Cloudflare",
        "8.8.8.8":       "Google",
        "8.8.4.4":       "Google",
        "9.9.9.9":       "Quad9",
        "208.67.222.222":"OpenDNS",
        "208.67.220.220":"OpenDNS",
        "94.140.14.14":  "AdGuard",
        "94.140.15.15":  "AdGuard",
    }

    resolver = dns.resolver.Resolver()
    system_dns = resolver.nameservers

    print(f"\n  DNS-серверы в системе: {', '.join(system_dns)}")
    print()

    leak_detected = False

    for dns_ip in system_dns:
        name = known_safe_dns.get(dns_ip)
        if name:
            print(f"  ✅  {dns_ip} — {name} (безопасный публичный DNS)")
        else:
            # Смотрим кому принадлежит этот IP через геолокацию
            try:
                geo_url = f"http://ip-api.com/json/{dns_ip}?fields=country,isp,org"
                geo = requests.get(geo_url, timeout=4).json()
                print(f"  ⚠️   {dns_ip} — {geo.get('isp', '?')} / {geo.get('country', '?')}")
                leak_detected = True
            except Exception:
                print(f"  ⚠️   {dns_ip} — неизвестный сервер")
                leak_detected = True

    print()
    if leak_detected:
        print("  ⚠️   Возможный DNS leak — DNS не от VPN/публичного провайдера")
        print("       Провайдер может видеть какие сайты ты посещаешь")
    else:
        print("  ✅  DNS выглядит чисто — утечек не обнаружено")


# ─────────────────────────────────────────────
#  3. ПРОВЕРКА ПИНГА
# ─────────────────────────────────────────────

def check_ping():
    """
    Измеряем задержку (latency) до популярных серверов через TCP-соединение.

    Почему TCP, а не ICMP (обычный ping)?
    ICMP требует прав администратора в Python на многих системах.
    TCP-соединение работает без привилегий и даёт похожий результат.
    """
    print("\n" + "═" * 50)
    print("  ⚡  ЗАДЕРЖКА (ПИНГ)")
    print("═" * 50)

    # (хост, порт, название)
    targets = [
        ("8.8.8.8",     53, "Google DNS"),
        ("1.1.1.1",     53, "Cloudflare DNS"),
        ("google.com",  80, "Google"),
        ("github.com",  80, "GitHub"),
        ("youtube.com", 80, "YouTube"),
    ]

    print()
    results = []

    for host, port, name in targets:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(4)

            start = time.perf_counter()       # высокоточный таймер
            sock.connect((host, port))
            elapsed = (time.perf_counter() - start) * 1000   # → миллисекунды
            sock.close()

            if elapsed < 50:
                icon = "🟢"
            elif elapsed < 150:
                icon = "🟡"
            else:
                icon = "🔴"

            print(f"  {icon}  {name:<18} {elapsed:6.1f} ms")
            results.append(elapsed)

        except socket.timeout:
            print(f"  ❌  {name:<18} таймаут")
        except Exception as e:
            print(f"  ❌  {name:<18} ошибка: {e}")

    if results:
        avg = sum(results) / len(results)
        print(f"\n  Средняя задержка: {avg:.1f} ms", end="  ")
        if avg < 50:
            print("— отличное соединение 🚀")
        elif avg < 150:
            print("— нормально, VPN немного тормозит")
        else:
            print("— высокая задержка, VPN сильно грузит")


# ─────────────────────────────────────────────
#  4. ТЕСТ СКОРОСТИ
# ─────────────────────────────────────────────

def check_speed():
    """
    Качаем тестовый файл с Cloudflare (10 МБ) и считаем скорость.

    Как считается скорость:
      скачано байт → переводим в биты (*8)
      делим на секунды и на 1_000_000 → получаем Мбит/с

    stream=True — скачиваем кусками (chunk), не грузим всё в RAM сразу.
    Это важно: без stream=True requests сначала скачает всё, потом вернёт —
    и мы потеряем время "до первого байта".
    """
    print("\n" + "═" * 50)
    print("  📶  ТЕСТ СКОРОСТИ ЗАГРУЗКИ")
    print("═" * 50)
    print()

    # Cloudflare даёт файл нужного размера по запросу — удобно для теста
    # bytes=10000000 = 10 МБ
    url = "https://speed.cloudflare.com/__down?bytes=10000000"
    chunk_size = 8192   # читаем по 8 КБ за раз

    try:
        print("  Скачиваем 10 МБ с Cloudflare...", end=" ", flush=True)

        start = time.perf_counter()

        response = requests.get(url, stream=True, timeout=30)
        response.raise_for_status()

        downloaded = 0
        for chunk in response.iter_content(chunk_size=chunk_size):
            downloaded += len(chunk)

        elapsed = time.perf_counter() - start

        # Формула: (байты * 8 бит) / (секунды * 1_000_000) = Мбит/с
        speed_mbps = (downloaded * 8) / (elapsed * 1_000_000)
        speed_mbps_str = f"{speed_mbps:.1f}"

        print("готово!")
        print(f"\n  Скачано  : {downloaded / 1_000_000:.1f} МБ")
        print(f"  Время    : {elapsed:.1f} с")
        print(f"  Скорость : {speed_mbps_str} Мбит/с", end="  ")

        if speed_mbps >= 50:
            print("— огонь 🔥")
        elif speed_mbps >= 10:
            print("— нормально")
        elif speed_mbps >= 1:
            print("— медленно, VPN тормозит")
        else:
            print("— очень медленно 🐢")

    except requests.exceptions.Timeout:
        print("\n  ❌  Таймаут — слишком медленно или нет соединения")
    except Exception as e:
        print(f"\n  ❌  Ошибка: {e}")


# ─────────────────────────────────────────────
#  CLI АРГУМЕНТЫ
# ─────────────────────────────────────────────

def parse_args():
    """
    argparse — стандартная библиотека Python для разбора аргументов командной строки.
    action="store_true" означает: если флаг указан — True, иначе — False.
    """
    parser = argparse.ArgumentParser(
        description="VPN Checker — проверка IP, DNS leak, пинга и скорости",
        formatter_class=argparse.RawTextHelpFormatter,
        epilog=(
            "Примеры:\n"
            "  python main.py --all\n"
            "  python main.py --ip --ping\n"
            "  python main.py --speed\n"
        )
    )

    parser.add_argument("--ip",    action="store_true", help="Проверить IP и геолокацию")
    parser.add_argument("--dns",   action="store_true", help="Проверить DNS leak")
    parser.add_argument("--ping",  action="store_true", help="Проверить задержку")
    parser.add_argument("--speed", action="store_true", help="Тест скорости загрузки")
    parser.add_argument("--all",   action="store_true", help="Запустить все проверки")

    return parser.parse_args()


# ─────────────────────────────────────────────
#  ТОЧКА ВХОДА
# ─────────────────────────────────────────────

if __name__ == "__main__":
    args = parse_args()

    # Если не передан ни один флаг — запускаем всё (удобно при двойном клике)
    run_all = args.all or not any([args.ip, args.dns, args.ping, args.speed])

    print("\n" + "█" * 50)
    print("  VPN CHECKER — проверка подключения")
    print("█" * 50)

    if run_all or args.ip:
        check_ip()

    if run_all or args.dns:
        check_dns_leak()

    if run_all or args.ping:
        check_ping()

    if run_all or args.speed:
        check_speed()

    print("\n" + "═" * 50 + "\n")

#!/usr/bin/env python3
"""Установка 3X-UI, Xray и профиля Happ на новый VPS с Ubuntu."""

import argparse
import base64
import hashlib
import http.client
import ipaddress
import json
import os
import platform
import re
import secrets
import shlex
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import urllib.request
import uuid
import zipfile
import sqlite3
from pathlib import Path
from urllib.parse import parse_qs, urlsplit


WORK = Path("/root/3x-ui-bootstrap")
STATE = WORK / "state.json"
LOG = WORK / "install.log"
ACCESS = WORK / "ACCESS.txt"
RESULT = Path("/etc/x-ui/install-result.env")
XUI = Path("/usr/local/x-ui")
XRAY = XUI / "bin/xray-linux-amd64"
CERT_DIR = Path("/root/cert")
ACME = Path("/root/.acme.sh/acme.sh")
PROFILE = Path(__file__).with_name("HAPP_ROUTING.json")


class InstallError(Exception):
    pass


class ResponseError(InstallError):
    def __init__(self, label, status):
        super().__init__(f"{label}: HTTP {status}.")
        self.status = status


def command(*args, log=False, check=True, **options):
    args = [str(arg) for arg in args]
    if log:
        with LOG.open("a", encoding="utf-8") as output:
            result = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=output,
                                    stderr=subprocess.STDOUT, **options)
    else:
        result = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True,
                                text=True, **options)
    if check and result.returncode:
        detail = f" Подробности в {LOG}." if log else ""
        raise InstallError(f"Ошибка команды {Path(args[0]).name} ({result.returncode}).{detail}")
    return result


def write_private(path, content):
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent,
                                     delete=False) as handle:
        temporary = Path(handle.name)
        try:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
            handle.close()
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


def save_state(state):
    write_private(STATE, json.dumps(state) + "\n")


def dns_name(value):
    host = value.lower().removesuffix(".")
    label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    if len(host) > 253 or not re.fullmatch(rf"(?:{label}\.)+(?=[a-z]){label}", host):
        raise argparse.ArgumentTypeError("укажите доменное имя без схемы, порта и пути")
    return host


def public_host(options):
    return options.get("domain", options["ip"])


def certificate_files(options):
    directory = CERT_DIR / options.get("domain", "ip")
    return directory / "fullchain.pem", directory / "privkey.pem"


def is_public_ip(address):
    return address.is_global and not address.is_multicast and not address.is_reserved


def public_addresses():
    if sys.platform != "linux" or not shutil.which("ip"):
        raise InstallError("Для автоопределения IPv4 нужен Linux с iproute2. Можно указать --ip вручную.")
    interfaces = json.loads(command("ip", "-j", "-4", "addr", "show", "scope", "global").stdout)
    addresses = set()
    for interface in interfaces:
        for info in interface.get("addr_info", []):
            address = ipaddress.IPv4Address(info["local"])
            if is_public_ip(address):
                addresses.add(str(address))
    return addresses


def github_json(repo, endpoint):
    request = urllib.request.Request(
        f"https://api.github.com/repos/{repo}/{endpoint}",
        headers={"User-Agent": "nastroika-serveravpn", "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response)


def stable_release(repo, tag=None):
    if tag is not None and not re.fullmatch(r"v[0-9]+(?:\.[0-9]+){1,3}", tag):
        raise InstallError("Недопустимый сохранённый тег релиза.")
    release = github_json(repo, "releases/latest" if tag is None else f"releases/tags/{tag}")
    version = release.get("tag_name", "")
    if (release.get("draft") or release.get("prerelease")
            or not re.fullmatch(r"v[0-9]+(?:\.[0-9]+){1,3}", version)
            or (tag and version != tag)):
        raise InstallError(f"Не найден стабильный релиз {repo}.")
    return release


def upstream_script(version):
    obj = github_json("MHSanaei/3x-ui", f"contents/install.sh?ref={version}")
    if obj.get("encoding") != "base64" or obj.get("type") != "file":
        raise InstallError("Не удалось получить официальный install.sh.")
    script = base64.b64decode(obj["content"])
    # Git blob object ID is supplied by the official GitHub contents API.
    # This checks integrity, not an independent publisher signature.
    blob = b"blob " + str(len(script)).encode() + b"\0" + script
    if hashlib.sha1(blob).hexdigest() != obj.get("sha"):
        raise InstallError("Git blob официального install.sh не совпал.")
    if not all(marker in script for marker in
               (b"XUI_NONINTERACTIVE", b"XUI_DB_TYPE", b"XUI_API_TOKEN", b"install-result.env")):
        raise InstallError("Новый официальный установщик изменил интерфейс. Установка остановлена.")
    return script


def ensure_latest_xray(tag):
    release = stable_release("XTLS/Xray-core", tag)
    expected = tag.removeprefix("v")
    current = command(XRAY, "version").stdout.splitlines()[0]
    if re.match(r"^Xray\s+" + re.escape(expected) + r"(?:\s|$)", current):
        print(f"Xray {expected} уже установлен.")
        return
    asset = next((a for a in release.get("assets", []) if a.get("name") == "Xray-linux-64.zip"), None)
    if not asset or not re.fullmatch(r"sha256:[0-9a-f]{64}", asset.get("digest") or ""):
        raise InstallError("У официального Xray отсутствует SHA-256 архива.")
    url = f"https://github.com/XTLS/Xray-core/releases/download/{tag}/Xray-linux-64.zip"
    if asset.get("browser_download_url") != url or not 0 < asset.get("size", 0) <= 200 * 1024**2:
        raise InstallError("Неожиданный архив Xray.")
    with tempfile.TemporaryDirectory(dir=WORK) as directory:
        archive = Path(directory) / "xray.zip"
        command("curl", "--fail", "--silent", "--show-error", "--location",
                "--proto", "=https", "--max-time", "180", "--output", archive, url, log=True)
        if archive.stat().st_size != asset["size"] or hashlib.file_digest(
                archive.open("rb"), "sha256").hexdigest() != asset["digest"][7:]:
            raise InstallError("SHA-256 Xray не совпадает.")
        with zipfile.ZipFile(archive) as package:
            # Do not unpack arbitrary paths or overwrite panel-specific geodata.
            for name in ("xray", "geoip.dat", "geosite.dat"):
                info = package.getinfo(name)
                if info.file_size > 200 * 1024**2:
                    raise InstallError("Слишком большой файл Xray.")
                (Path(directory) / name).write_bytes(package.read(info))
        candidate = Path(directory) / "xray"
        candidate.chmod(0o755)
        if not re.match(r"^Xray\s+" + re.escape(expected) + r"(?:\s|$)",
                        command(candidate, "version").stdout):
            raise InstallError("Версия скачанного Xray не совпадает.")
        command("systemctl", "stop", "x-ui", log=True)
        for name, destination in (("xray", XRAY), ("geoip.dat", XRAY.parent / "geoip.dat"),
                                  ("geosite.dat", XRAY.parent / "geosite.dat")):
            temp = destination.with_name(destination.name + ".bootstrap-new")
            shutil.copyfile(Path(directory) / name, temp)
            temp.chmod(0o755 if name == "xray" else 0o644)
            temp.replace(destination)
        command("systemctl", "start", "x-ui", log=True)
    print(f"Установлен Xray {expected}.")


def choose_mode(options, check_only):
    mode = options.pop("mode")
    if mode is None:
        if check_only or not sys.stdin.isatty() or STATE.exists():
            return "install"
        print("\n1. Чистая установка VPN\n2. Перенос VPN с другого сервера по SSH\n0. Выход")
        choice = input("Выберите режим: ").strip()
        if choice == "0":
            sys.exit(0)
        if choice not in ("1", "2"):
            raise InstallError("Выберите 1 или 2.")
        mode = "install" if choice == "1" else "migrate"
    return mode


def read_options():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--ip", help="публичный IPv4 VPS, по умолчанию определяется автоматически")
    domain = parser.add_mutually_exclusive_group()
    domain.add_argument("--domain", type=dns_name, default=argparse.SUPPRESS,
                        help="готовое DNS-имя для VPS, например из No-IP")
    domain.add_argument("--no-domain", "--skip-domain", action="store_true",
                        help="использовать IPv4 без вопроса о домене")
    parser.add_argument("--panel-port", type=int, default=40104, help="HTTPS-порт панели (40104)")
    parser.add_argument("--sub-port", type=int, default=2096, help="HTTPS-порт подписки (2096)")
    parser.add_argument("--vless-ports", type=int, nargs=2, default=[14443, 24443],
                        metavar=("PRIMARY", "SECONDARY"), help="два TCP-порта VLESS (14443 и 24443)")
    parser.add_argument("--reality-host", type=dns_name, default="www.pinterest.com",
                        help="домен назначения REALITY (www.pinterest.com)")
    parser.add_argument("--mode", choices=("install", "migrate", "export"), help="режим установки, переноса или экспорта SQLite")
    parser.add_argument("--source", help="IP или домен старого VPS (SSH)")
    parser.add_argument("--ssh-port", type=int, default=22)
    parser.add_argument("--ssh-user", default="root")
    parser.add_argument("--ssh-key", help="локальный путь к приватному SSH-ключу")
    parser.add_argument("--restore-db", help="восстановить из ранее сохранённого снимка SQLite вместо SSH")
    parser.add_argument("--full-test", action="store_true", help="проверить передачу 1, 10 и 100 МБ вместо 1 МБ")
    parser.add_argument("--check", action="store_true", help="проверить параметры без установки")
    options = vars(parser.parse_args())
    check_only = options.pop("check")
    skip_domain = options.pop("no_domain")
    mode = choose_mode(options, check_only)
    migration = {key: options.pop(key) for key in
                 ("source", "ssh_port", "ssh_user", "ssh_key", "restore_db")}
    full_test = options.pop("full_test")
    if mode != "install":
        if check_only:
            parser.error("--check поддерживается только в режиме install")
        if mode == "export":
            return options, check_only, skip_domain, mode, migration, full_test
    elif migration["source"] or migration["restore_db"]:
        parser.error("--source и --restore-db требуют --mode migrate")
    if options["ip"] is None:
        addresses = public_addresses()
        if len(addresses) != 1:
            parser.error("не удалось выбрать единственный публичный IPv4. Укажите адрес VPS через --ip")
        options["ip"] = addresses.pop()
    try:
        address = ipaddress.IPv4Address(options["ip"])
    except ipaddress.AddressValueError:
        parser.error("в --ip нужен публичный IPv4 сервера")
    if not is_public_ip(address):
        parser.error("в --ip нужен публичный IPv4 сервера")
    ports = [options["panel_port"], options["sub_port"], *options["vless_ports"]]
    if any(not 1 <= port <= 65535 or port in (22, 80) for port in ports):
        parser.error("допустимы порты 1–65535, кроме 22 (SSH) и 80 (ACME)")
    if len(set(ports)) != len(ports):
        parser.error("для панели, подписки и входящих VLESS нужны разные порты")
    if 2096 in ports and options["sub_port"] != 2096:
        parser.error("порт 2096 зарезервирован для первоначального запуска подписки 3X-UI")
    return options, check_only, skip_domain, mode, migration, full_test


def read_routing():
    routing = json.loads(PROFILE.read_text(encoding="utf-8-sig"))
    if not isinstance(routing, dict) or not {"Name", "RouteOrder", "DirectSites", "ProxySites"} <= routing.keys():
        raise InstallError("Неверный формат HAPP_ROUTING.json.")
    payload = json.dumps(routing, ensure_ascii=False, separators=(",", ":")).encode()
    return "happ://routing/onadd/" + base64.b64encode(payload).decode("ascii")


def check_host(address):
    distro = platform.freedesktop_os_release()
    if (distro.get("ID") != "ubuntu" or platform.machine() != "x86_64"
            or tuple(map(int, distro["VERSION_ID"].split("."))) < (24, 4)):
        raise InstallError("Поддерживается Ubuntu 24.04 или новее на x86_64 с systemd.")
    if not Path("/run/systemd/system").is_dir():
        raise InstallError("Для установки нужен запущенный systemd.")
    if address not in public_addresses():
        raise InstallError("Публичный IPv4 должен быть назначен интерфейсу VPS.")


def check_domain(domain, address):
    try:
        records = socket.getaddrinfo(domain + ".", 80, type=socket.SOCK_STREAM)
    except socket.gaierror:
        raise InstallError(f"Имя {domain} пока не разрешается. Проверьте запись A.") from None
    if {record[4][0] for record in records} != {address}:
        raise InstallError(f"Для {domain} нужна одна запись A на {address}. Удалите лишние A и AAAA.")


def select_domain(options, skip_domain, previous=None):
    address = options["ip"]
    print(f"Публичный IPv4 сервера — {address}.")
    value = options.get("domain")
    if not value and previous is not None and not skip_domain:
        value = previous.get("domain")
    prompt = not value and not skip_domain and previous is None and sys.stdin.isatty()
    if prompt:
        print(f"Для установки с доменом создайте запись A на {address} в No-IP "
              "(https://www.noip.com/) или у своего DNS-провайдера.")
        print("Введите имя, например myserver.ddns.net.")
    while True:
        if prompt:
            try:
                value = input("Домен: ").strip()
            except EOFError:
                raise InstallError("Ввод прерван. Укажите --domain или --no-domain.") from None
        if not value:
            if not skip_domain and previous is None:
                raise InstallError("Укажите домен или явный параметр --no-domain для режима IP.")
            print("Панель и подписка будут доступны по IP без домена.")
            return
        try:
            host = dns_name(value)
            check_domain(host, address)
        except (argparse.ArgumentTypeError, InstallError) as error:
            if not prompt:
                raise InstallError(str(error)) from None
            print(f"Не удалось подтвердить домен — {error}")
            print("Проверьте имя и дождитесь обновления DNS. Повторите ввод.")
            continue
        options["domain"] = host
        print(f"Домен {host} указывает на {address}.")
        return


def check_free_ports(ports):
    for port in sorted(set(ports)):
        if command("ss", "-H", "-ltn", f"sport = :{port}").stdout.strip():
            raise InstallError(f"TCP-порт {port} занят. Выберите свободный порт или VPS.")


def allow_ufw(ports):
    status = shutil.which("ufw")
    if status and command(status, "status", env={**os.environ, "LC_ALL": "C"}).stdout.startswith("Status: active"):
        for port in ports:
            command(status, "allow", f"{port}/tcp", "comment", "3X-UI bootstrap", log=True)


def check_reality_host(host):
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.set_alpn_protocols(["h2"])
    try:
        with socket.create_connection((host, 443), timeout=10) as connection:
            with context.wrap_socket(connection, server_hostname=host) as session:
                if session.selected_alpn_protocol() != "h2":
                    raise InstallError(f"{host} не поддерживает HTTP/2. Укажите другой --reality-host.")
    except OSError:
        raise InstallError(f"Не удалось проверить TLS 1.3 на {host}. Проверьте сеть или --reality-host.") from None


def check_new_server():
    if (XUI.exists() or RESULT.exists() or Path("/etc/x-ui/x-ui.db").exists()
            or Path("/etc/default/x-ui").exists()
            or command("systemctl", "cat", "x-ui.service", check=False).returncode == 0):
        raise InstallError("Обнаружена существующая или частично установленная 3X-UI. Нужен свежий VPS.")


def install_panel(options, state):
    cert_path, _ = certificate_files(options)
    if cert_path.parent.exists():
        raise InstallError(f"Папка {cert_path.parent} уже используется. Нужен свежий VPS.")
    check_free_ports([80, 2096, options["panel_port"], options["sub_port"], *options["vless_ports"]])
    check_reality_host(options["reality_host"])
    # Update only VPN dependencies on the destination, after preflight.
    command("apt-get", "update", log=True)
    command("apt-get", "install", "-y", "python3", "iproute2", "curl", "ca-certificates",
            "openssh-client", "openssl", "ufw", "cron", log=True,
            env={**os.environ, "DEBIAN_FRONTEND": "noninteractive"})
    version = state["setup"]["release"]
    release = stable_release("MHSanaei/3x-ui", version)
    names = {asset["name"] for asset in release.get("assets", [])}
    if not {"x-ui-linux-amd64.tar.gz", "x-ui-linux-amd64.tar.gz.sha256"} <= names:
        raise InstallError("У официального релиза отсутствует архив панели или его SHA-256.")
    print(f"Загружаю 3X-UI {version} с GitHub.", flush=True)
    script = upstream_script(version)
    script_path = WORK / f"upstream-{version}.sh"
    script_path.write_bytes(script)
    command("bash", "-n", script_path, log=True)
    save_state(state)
    allow_ufw([80])
    env = {key: value for key, value in os.environ.items() if not key.startswith("XUI_")}
    domain = options.get("domain")
    env.update(HOME="/root", DEBIAN_FRONTEND="noninteractive", XUI_NONINTERACTIVE="1",
               XUI_DB_TYPE="sqlite", XUI_ENABLE_FAIL2BAN="false",
               XUI_SSL_MODE="domain" if domain else "ip", XUI_DOMAIN=domain or "",
               XUI_ACME_HTTP_PORT="80", XUI_SERVER_IP=options["ip"],
               XUI_PANEL_PORT=str(options["panel_port"]), XUI_USERNAME=state["username"],
               XUI_PASSWORD=state["password"], XUI_WEB_BASE_PATH=state["panel_path"])
    with tempfile.TemporaryDirectory(dir=WORK) as install_dir:
        command("bash", script_path, version, log=True, env=env, cwd=install_dir)


def read_install_result(options, state):
    values = {}
    for line in RESULT.read_text(encoding="utf-8").splitlines():
        key, _, value = line.partition("=")
        words = shlex.split(value)
        values[key] = words[0] if words else ""
    if (values.get("XUI_USERNAME") != state["username"]
            or values.get("XUI_PASSWORD") != state["password"]
            or values.get("XUI_WEB_BASE_PATH", "").strip("/") != state["panel_path"]
            or values.get("XUI_PANEL_PORT") != str(options["panel_port"])):
        raise InstallError("Данные установленной панели отличаются от параметров этого запуска.")
    token = values.get("XUI_API_TOKEN")
    if not token:
        raise InstallError("Установщик 3X-UI не записал API-токен.")
    return token


def ensure_tls(options):
    host = public_host(options)
    cert, key = certificate_files(options)
    domain = options.get("domain")

    def valid_certificate():
        return cert.is_file() and key.is_file() and command(
            "openssl", "verify", "-CAfile", "/etc/ssl/certs/ca-certificates.crt",
            "-untrusted", cert, "-verify_hostname" if domain else "-verify_ip", host, cert,
            check=False
        ).returncode == 0

    if not ACME.is_file():
        raise InstallError(f"ACME.sh недоступен. Проверьте {LOG}.")
    command(ACME, "--upgrade", "--auto-upgrade", log=True)
    command("systemctl", "stop", "x-ui", log=True)
    install_cert = [ACME, "--install-cert", "-d", host, "--fullchain-file", cert, "--key-file", key]
    if not valid_certificate():
        check_free_ports([80])
        print(f"Выпускаю TLS-сертификат для {host}.", flush=True)
        profile = [] if domain else ["--certificate-profile", "shortlived", "--days", "6"]
        command(ACME, "--issue", "-d", host, "--standalone", "--server", "letsencrypt",
                "--httpport", "80", "--keylength", "ec-256", "--force", *profile, log=True)
        cert.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        command(*install_cert, "--ecc", "--reloadcmd", "true", log=True)
    if not valid_certificate():
        raise InstallError(f"Сертификат для {host} не прошёл проверку. Проверьте TCP 80 и {LOG}.")
    if (ACME.parent / f"{host}_ecc" / "fullchain.cer").is_file():
        install_cert.append("--ecc")
    key.chmod(0o600)
    command(XUI / "x-ui", "cert", "-webCert", cert, "-webCertKey", key, log=True)
    command(XUI / "x-ui", "setting", "-listenIP", options["ip"], log=True)
    command(*install_cert, "--reloadcmd", "systemctl restart x-ui", log=True)
    command("systemctl", "start", "x-ui", log=True)
    command("systemctl", "enable", "--now", "cron", log=True)
    entries = command("crontab", "-l", check=False).stdout.splitlines()
    if not any(not line.lstrip().startswith("#") and
               f"{ACME} --cron" in line.replace('"', "").replace("'", "") for line in entries):
        raise InstallError("В crontab root отсутствует задание продления ACME.sh.")


def https(options, port, path, label, headers=None, payload=None):
    host = public_host(options)
    connection = http.client.HTTPSConnection(host, port, timeout=8)
    try:
        # Connect only to the configured VPS, using the public host for TLS and Host.
        context = ssl.create_default_context()
        with socket.create_connection((options["ip"], port), timeout=8) as tcp:
            connection.sock = context.wrap_socket(tcp, server_hostname=host)
        request_headers = {"Accept": "application/json", **(headers or {})}
        body = None
        if payload is not None:
            body = json.dumps(payload).encode()
            request_headers["Content-Type"] = "application/json"
        connection.request("POST" if body is not None else "GET", path, body, request_headers)
        response = connection.getresponse()
        if response.status != 200:
            raise ResponseError(label, response.status)
        return response.headers, response.read(1024 * 1024)
    finally:
        connection.close()


def wait_ready(check, label):
    deadline = time.monotonic() + 40
    while True:
        try:
            return check()
        except ssl.SSLCertVerificationError:
            raise InstallError(f"{label}: сертификат TLS не прошёл проверку.") from None
        except (OSError, http.client.HTTPException, ResponseError) as error:
            if time.monotonic() >= deadline:
                detail = f" (HTTP {error.status})" if isinstance(error, ResponseError) else ""
                raise InstallError(f"{label} недоступна{detail}. Проверьте {LOG}.") from None
            time.sleep(2)


def panel_request(options, state, token, endpoint, payload=None):
    _, body = https(options, options["panel_port"],
                    f"/{state['panel_path']}/panel/api{endpoint}", endpoint,
                    {"Authorization": f"Bearer {token}"}, payload)
    result = json.loads(body)
    if result.get("success") is not True:
        raise InstallError(f"Панель отклонила запрос {endpoint}. Проверьте journalctl -u x-ui.")
    return result.get("obj")


def reality_keys():
    output = command(XRAY, "x25519", cwd=XUI).stdout
    private = re.search(r"^PrivateKey:\s*([\w-]{43})\s*$", output, re.MULTILINE)
    public = re.search(r"^(?:Password(?: \(PublicKey\))?|PublicKey):\s*([\w-]{43})\s*$",
                       output, re.MULTILINE)
    if not private or not public:
        raise InstallError("Не удалось прочитать вывод xray x25519.")
    return {"private": private[1], "public": public[1], "short": secrets.token_hex(8),
            "spider": "/" + secrets.token_hex(10)}


def inbound_payload(options, port, order, keys, xhttp_path):
    host = options["reality_host"]
    return {
        "remark": f"VLESS-XHTTP-{port}", "listen": options["ip"], "port": port,
        "enable": True, "protocol": "vless", "subSortIndex": order,
        "shareAddrStrategy": "custom" if "domain" in options else "listen",
        "shareAddr": options.get("domain", ""), "excludeFromSub": False,
        "settings": {"clients": [], "decryption": "none", "encryption": "none"},
        "streamSettings": {"network": "xhttp", "security": "reality",
                           "xhttpSettings": {"path": xhttp_path, "mode": "auto",
                                             "xPaddingBytes": "100-1000", "scMaxBufferedPosts": 30},
                           "realitySettings": {"target": f"{host}:443", "serverNames": [host],
                                               "privateKey": keys["private"], "shortIds": [keys["short"]],
                                               "settings": {"publicKey": keys["public"],
                                                            "fingerprint": "firefox", "serverName": host,
                                                            "spiderX": keys["spider"]}}},
        "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
    }


def subscription_path(state):
    return f"/{state['sub_path']}/"


def configure_panel(api, options, state, routing):
    address = options["ip"]
    inbound_ids = []
    inbounds = api("/inbounds/list") or []
    for order, port in enumerate(options["vless_ports"], start=1):
        key = str(port)
        if key not in state["reality"]:
            state["reality"][key] = reality_keys()
            save_state(state)
        payload = inbound_payload(options, port, order, state["reality"][key], state["xhttp_path"])
        existing = next((item for item in inbounds if item["port"] == port), None)
        if existing:
            stream = existing.get("streamSettings") or {}
            if (existing["remark"] != payload["remark"] or existing["listen"] != address
                    or existing["protocol"] != "vless" or stream.get("network") != "xhttp"
                    or stream.get("xhttpSettings", {}).get("path") != state["xhttp_path"]
                    or stream.get("realitySettings", {}).get("privateKey") != state["reality"][key]["private"]):
                raise InstallError(f"В панели уже используется TCP-порт {port}.")
        else:
            check_free_ports([port])
            existing = api("/inbounds/add", payload)
        inbound_ids.append(existing["id"])

    clients = api("/clients/list") or []
    existing = next((item for item in clients if item["email"] == "admin"), None)
    if existing is None:
        api("/clients/add", {"client": {"email": "admin", "id": state["uuid"],
                                         "subId": state["sub_id"], "enable": True},
                             "inboundIds": inbound_ids})
    else:
        if existing["uuid"] != state["uuid"] or existing["subId"] != state["sub_id"]:
            raise InstallError("Клиент admin уже существует с другими данными.")
        missing = [item for item in inbound_ids if item not in (existing.get("inboundIds") or [])]
        if missing:
            api("/clients/admin/attach", {"inboundIds": missing})

    settings = api("/setting/all", {})
    cert, key = certificate_files(options)
    settings.update({"mcpEnable": False, "subEnable": True, "subListen": address,
                     "subPort": options["sub_port"], "subDomain": "",
                     "subPath": subscription_path(state), "subCertFile": str(cert),
                     "subKeyFile": str(key), "subEncrypt": True, "subJsonEnable": False,
                     "subClashEnable": False, "subEnableRouting": True, "subRoutingRules": routing,
                     "subURI": f"https://{public_host(options)}:{options['sub_port']}{subscription_path(state)}"})
    api("/setting/update", settings)
    command("systemctl", "restart", "x-ui", log=True)


def verify_subscription(host, ports, uuid_value, routing, headers, body, xhttp_path=None):
    if headers.get("Routing") != routing or headers.get("Routing-Enable", "").lower() != "true":
        raise InstallError("HTTPS-подписка вернула неверный профиль Happ.")
    try:
        links = base64.b64decode(body.strip(), validate=True).decode().splitlines()
        parsed = [urlsplit(link) for link in links]
        if [item.port for item in parsed] != ports:
            raise ValueError
        for item in parsed:
            query = parse_qs(item.query)
            if (item.scheme != "vless" or item.hostname != host or item.username != uuid_value
                    or query.get("type") != ["xhttp"] or query.get("security") != ["reality"]
                    or (xhttp_path is not None and query.get("path") != [xhttp_path])
                    or not all(query.get(key) for key in ("pbk", "sid", "sni"))):
                raise ValueError
    except ValueError:
        raise InstallError("HTTPS-подписка не содержит два ожидаемых VLESS-входящих.") from None
    return links


def panel_access(options, state):
    return [f"Панель 3X-UI: https://{public_host(options)}:{options['panel_port']}/{state['panel_path']}/",
            f"Логин: {state['username']}", f"Пароль: {state['password']}"]


def verify_panel_login(options, state):
    port = options["panel_port"]
    path = f"/{state['panel_path']}/"
    headers, body = https(options, port, path + "csrf-token", "Получение токена входа")
    csrf = json.loads(body).get("obj")
    cookies = [value.split(";", 1)[0] for value in headers.get_all("Set-Cookie", [])]
    if not csrf or not cookies:
        raise InstallError("Панель не выдала токен и cookie для проверки входа.")
    _, body = https(options, port, path + "login", "Вход в панель",
                    {"Cookie": "; ".join(cookies), "X-CSRF-Token": csrf,
                     "Origin": f"https://{public_host(options)}:{port}"},
                    {"username": state["username"], "password": state["password"]})
    if json.loads(body).get("success") is not True:
        raise InstallError("Панель отклонила сохранённые данные входа. Проверьте настройки 3X-UI.")


def verify_and_export(options, state, routing, full_test=False):
    host = public_host(options)
    panel_path = f"/{state['panel_path']}/"
    wait_ready(lambda: https(options, options["panel_port"], panel_path, "Панель"), "Панель")
    verify_panel_login(options, state)
    path = subscription_path(state) + state["sub_id"]
    headers, body = wait_ready(
        lambda: https(options, options["sub_port"], path, "Подписка",
                      {"User-Agent": "Happ/1.0", "Accept": "text/plain"}), "Подписка")
    links = verify_subscription(host, options["vless_ports"], state["uuid"], routing, headers, body,
                                state["xhttp_path"])
    command("systemctl", "is-active", "x-ui")
    command("systemctl", "is-enabled", "x-ui")
    command(XRAY, "run", "-test", "-config", "bin/config.json", log=True, cwd=XUI)
    def check_inbounds():
        for port in options["vless_ports"]:
            with socket.create_connection((options["ip"], port), timeout=5):
                pass

    wait_ready(check_inbounds, "Служба VLESS")
    access_lines = [*panel_access(options, state),
                    f"Подписка Happ: https://{host}:{options['sub_port']}{path}", *links]
    write_private(ACCESS, "\n".join([*access_lines, "Проверка передачи трафика ещё не завершена.", ""]))
    for link in links:
        test_vless(link, full_test)
    write_private(ACCESS, "\n".join([*access_lines, "Локальная проверка передачи трафика пройдена.", ""]))


def test_vless(link, full_test=False):
    item = urlsplit(link)
    q = parse_qs(item.query)
    def field(name, default=""):
        return q.get(name, [default])[0]
    xhttp = {"path": field("path", "/"), "mode": field("mode", "auto")}
    if field("host"):
        xhttp["host"] = field("host")
    if field("extra"):
        xhttp["extra"] = json.loads(field("extra"))
    if item.scheme != "vless" or field("type") != "xhttp" or field("security") != "reality":
        raise InstallError("Для теста требуется VLESS XHTTP REALITY.")
    with socket.socket() as reserve:
        reserve.bind(("127.0.0.1", 0))
        port = reserve.getsockname()[1]
    config = {"log": {"loglevel": "warning"},
              "inbounds": [{"listen": "127.0.0.1", "port": port, "protocol": "socks",
                            "settings": {"auth": "noauth", "udp": False}}],
              "outbounds": [{"protocol": "vless", "settings": {"vnext": [{
                  "address": item.hostname, "port": item.port,
                  "users": [{"id": item.username, "encryption": field("encryption", "none")}]}]},
                  "streamSettings": {"network": "xhttp", "security": "reality",
                      "xhttpSettings": xhttp, "realitySettings": {
                          "serverName": field("sni"), "publicKey": field("pbk"),
                          "shortId": field("sid"), "fingerprint": field("fp", "firefox"),
                          "spiderX": field("spx", "/")}}}]}
    with tempfile.TemporaryDirectory(dir=WORK) as directory:
        config_file = Path(directory) / "client.json"
        write_private(config_file, json.dumps(config))
        command(XRAY, "run", "-test", "-config", config_file, log=True, cwd=XUI)
        with LOG.open("a", encoding="utf-8") as log:
            process = subprocess.Popen([str(XRAY), "run", "-config", str(config_file)],
                                       stdin=subprocess.DEVNULL, stdout=log, stderr=log, cwd=XUI)
            try:
                def ready():
                    if process.poll() is not None:
                        raise InstallError("Тестовый Xray завершился.")
                    with socket.create_connection(("127.0.0.1", port), timeout=1):
                        pass
                wait_ready(ready, "Тестовый SOCKS")
                sizes = (1_000_000, 10_000_000, 100_000_000) if full_test else (1_000_000,)
                for size in sizes:
                    result = command("curl", "--fail", "--silent", "--show-error",
                                     "--noproxy", "", "--proxy", f"socks5h://127.0.0.1:{port}",
                                     "--max-time", "300", "--output", "/dev/null",
                                     "--write-out", "%{http_code} %{size_download}",
                                     f"https://speed.cloudflare.com/__down?bytes={size}")
                    if result.stdout.strip() != f"200 {size}":
                        raise InstallError(f"Неполная передача VPN через {item.port}: ожидается {size} байт.")
                    print(f"VLESS {item.port}: успешно передано {size} байт.")
            finally:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


def remove_install_token(api):
    try:
        tokens = api("/setting/apiTokens") or []
    except ResponseError as error:
        if error.status == 401:
            return
        raise
    token = next((item for item in tokens if item["name"] == "install"), None)
    if token is None:
        token = next((item for item in tokens if item["name"] == "cli-fallback"), None)
    if token is None or token["scope"] != "admin":
        raise InstallError("Не найден установочный API-токен 3X-UI.")
    api(f"/setting/apiTokens/delete/{token['id']}", {"expectedScope": "admin"})


def deploy(options, routing, skip_domain=False, full_test=False):
    import fcntl

    os.umask(0o077)
    WORK.mkdir(mode=0o700, exist_ok=True)
    info = WORK.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o700:
        raise InstallError(f"Рабочая папка {WORK} должна принадлежать root и иметь права 700.")
    with (WORK / "lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise InstallError("Установщик уже запущен.") from None
        state = json.loads(STATE.read_text(encoding="utf-8")) if STATE.exists() else None
        needs_install = state is None or (not state["configured"] and not RESULT.exists())
        if needs_install:
            check_new_server()
        select_domain(options, skip_domain, previous=state["setup"] if state else None)
        if state and state.get("mode") == "migrate":
            raise InstallError("Обнаружена миграция. Не запускайте чистую установку поверх неё.")
        releases = ({"release": state["setup"]["release"], "xray_release": state["setup"].get("xray_release")}
                    if state else {"release": stable_release("MHSanaei/3x-ui")["tag_name"],
                                   "xray_release": stable_release("XTLS/Xray-core")["tag_name"]})
        setup = {**options, **releases, "routing": hashlib.sha256(routing.encode()).hexdigest()}
        if state and "xray_release" not in state["setup"]:
            setup.pop("xray_release")
        if state is None:
            state = {"setup": setup, "username": "admin_" + secrets.token_hex(5),
                     "password": secrets.token_hex(24), "panel_path": secrets.token_hex(16),
                     "sub_path": secrets.token_hex(12), "sub_id": secrets.token_hex(12),
                     "uuid": str(uuid.uuid4()), "reality": {}, "configured": False,
                     "xhttp_path": "/assets/" + secrets.token_hex(12) + "/"}
        elif state["setup"] != setup:
            raise InstallError("Повторите запуск с исходными параметрами и тем же профилем.")
        state.setdefault("xhttp_path", "/api/v1")  # legacy installations retain their existing links
        if not state["configured"]:
            if needs_install:
                install_panel(options, state)
            if setup.get("xray_release"):
                ensure_latest_xray(setup["xray_release"])
            token = read_install_result(options, state)

            def api(endpoint, payload=None):
                return panel_request(options, state, token, endpoint, payload)

            print("Настраиваю TLS, Xray и подписку Happ.", flush=True)
            allow_ufw([80])
            ensure_tls(options)
            wait_ready(lambda: api("/server/status"), "Панель")
            configure_panel(api, options, state, routing)
            allow_ufw([options["panel_port"], options["sub_port"], *options["vless_ports"]])

        if not state["configured"]:
            remove_install_token(api)
            state["configured"] = True
            save_state(state)
        verify_and_export(options, state, routing, full_test)
        print(f"Готово. Подписка Happ и данные доступа записаны в {ACCESS}.")
        print(*panel_access(options, state), sep="\n")


def main():
    options, check_only, skip_domain, mode, migration, full_test = read_options()
    if mode != "install":
        if sys.platform != "linux" or os.geteuid() != 0:
            raise InstallError("Запустите от root на Ubuntu VPS.")
        from migration import export_local, migrate
        if mode == "export":
            export_local(sys.modules[__name__])
            return
        check_host(options["ip"])
        migrate(sys.modules[__name__], options, migration, full_test)
        return
    routing = read_routing()
    if check_only:
        select_domain(options, skip_domain)
        print("Параметры и профиль Happ корректны.")
        return
    if sys.platform != "linux" or os.geteuid() != 0:
        raise InstallError("Запустите установщик от root на Ubuntu VPS.")
    check_host(options["ip"])
    deploy(options, routing, skip_domain, full_test)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nУстановка прервана пользователем.", file=sys.stderr)
        sys.exit(130)
    except InstallError as error:
        print(error, file=sys.stderr)
        sys.exit(1)
    except (OSError, ValueError, KeyError, sqlite3.Error, subprocess.TimeoutExpired,
            argparse.ArgumentTypeError, http.client.HTTPException, zipfile.BadZipFile) as error:
        print(f"Установка остановлена ({type(error).__name__}). Проверьте {LOG}.", file=sys.stderr)
        sys.exit(1)

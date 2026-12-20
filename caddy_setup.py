#!/usr/bin/env python3
"""Single-server 3X-UI 3.12.0, XHTTP behind Caddy. Runs on the destination only."""
import argparse
import base64
import hashlib
import http.client
import json
import os
import re
import secrets
import shutil
import signal
import socket
import sqlite3
import ssl
import subprocess
import sys
import tarfile
import tempfile
import time
from contextlib import closing
from itertools import zip_longest
from pathlib import Path
from urllib.parse import parse_qs, quote, urlsplit

import install as core
import migration as mig
from install import InstallError, command, write_private

UI = core.XUI
DB = mig.DATABASE
CADDY = Path("/usr/local/bin/caddy")
CONF = Path("/etc/caddy/Caddyfile")
UNITS = Path("/etc/systemd/system")
LOCAL = "127.0.0.1"
PANEL, SUB, VPN = 2053, 2096, 19443
ROUTING_URL = ("https://raw.githubusercontent.com/alexzid8811-hash/"
               "nastroika_serveravpn/main/HAPP_ROUTING.json")
UPDATE_HOURS = 6
XRAY_VERSION = "26.11.9"
CADDY_STATE = Path("/var/lib/caddy")
ASSETS = {
    "ui": ("MHSanaei/3x-ui/releases/download/v3.12.0/x-ui-linux-amd64.tar.gz",
           "1ec662ba9339c97e827e8f6ddf6f3487421203dc95151bb587f68399416bafd2"),
    "caddy": ("caddyserver/caddy/releases/download/v2.11.9/caddy_2.11.9_linux_amd64.tar.gz",
              "5b8cb7faf8726a2028ad96a66e54e6e81e8f361bc6175e5d22bbd997cc5177fb"),
}


def require(ok, message):
    if not ok:
        raise InstallError(message)


def profile(uri):
    prefix = "happ://routing/onadd/"
    require(uri.startswith(prefix), "Ожидается встроенный профиль Happ.")
    data = json.loads(base64.b64decode(uri[len(prefix):], validate=True))
    require(data.get("RouteOrder") == "block-proxy-direct" and
            str(data.get("GlobalProxy")).lower() == "true" and
            data.get("DomainStrategy") == "IPIfNonMatch", "Неизвестная стратегия Happ.")
    for key in ("DirectSites", "DirectIp", "ProxySites", "ProxyIp", "BlockSites", "BlockIp"):
        items = data.get(key)
        require(isinstance(items, list) and all(isinstance(s, str) and s for s in items)
                and len(set(items)) == len(items), f"Проверьте список {key}.")
    for kind in ("Sites", "Ip"):
        require(not set(data["Direct"+kind]).intersection(data["Proxy"+kind]),
                "Дублирование DIRECT и PROXY.")
    for scope in ("Remote", "Domestic"):
        require(data.get(scope+"DNSType") == "DoH" and
                data[scope+"DNSDomain"].startswith("https://"), "Проверьте DoH в Happ.")
    return data


def numeric_path():
    return f"/{1000 + secrets.randbelow(9000)}/"


def validate(cfg):
    domain = cfg["domain"]
    require(core.dns_name(domain) == domain, "Неверный домен.")
    paths = [cfg["panel"], cfg["sub"], cfg["xhttp"], *cfg["aliases"]]
    require(re.fullmatch(r"/[0-9]{4}/", cfg["sub"]), "Нужны четыре цифры.")
    for path in paths:
        require(re.fullmatch(r"/(?:[A-Za-z0-9_-]+/)+", path) and len(path) <= 240,
                "Недопустимый путь в конфигурации.")
    for i, path in enumerate(paths):
        require(not any(path.startswith(other) or other.startswith(path)
                        for other in paths[:i]), "Конфликт путей Caddy.")
    if cfg["routing"] != ROUTING_URL:
        profile(cfg["routing"])  # Older snapshots can contain an inline profile.


def check_managed_profile():
    """Validate the GitHub profile independently of any older source snapshot."""
    uri = core.read_routing()
    data = profile(uri)
    require(core.PROFILE.stat().st_size <= 16384 and len(uri) <= 8192,
            "Профиль превышает лимит удалённой маршрутизации 3X-UI.")
    require(data.get("Name") == "Russia DIRECT - Global VPN"
            and str(data.get("LastUpdated", "")).isdigit() and int(data["LastUpdated"]) > 0,
            "Проверьте Name и LastUpdated профиля Happ.")
    required = {
        "DirectSites": {"domain:ru", "domain:xn--p1ai", "geosite:category-ru"},
        "DirectIp": {"geoip:ru", "geoip:private"},
        "ProxySites": {"domain:google.ru", "geosite:youtube", "geosite:openai"},
        "ProxyIp": {"geoip:telegram"},
    }
    for key, rules in required.items():
        missing = rules.difference(data[key])
        require(not missing, f"Happ {key}, отсутствуют правила: {', '.join(sorted(missing))}")
    for kind in ("Sites", "Ip"):
        routed = set(data["Direct"+kind]).union(data["Proxy"+kind])
        require(routed.isdisjoint(data["Block"+kind]),
                f"Happ Block{kind} содержит правила DIRECT или PROXY.")


def destination(cfg):
    """Apply the managed subscription policy only to the destination."""
    validate(cfg)
    check_managed_profile()
    return dict(cfg, routing=ROUTING_URL)


def fresh(domain):
    cfg = dict(domain=domain, panel="/"+secrets.token_hex(16)+"/", sub=numeric_path(),
               xhttp="/assets/"+secrets.token_hex(12)+"/", aliases=[],
               routing=ROUTING_URL, username="admin_"+secrets.token_hex(5),
               password=secrets.token_urlsafe(24))
    return destination(cfg)


def caddyfile(cfg):
    validate(cfg)
    aliases = ""
    for old in cfg["aliases"]:
        aliases += f"""
    handle_path {old}* {{
        rewrite * {cfg['sub'][:-1]}{{uri}}
        header Cache-Control "private, no-store"
        reverse_proxy {LOCAL}:{SUB}
    }}
"""
    return f"""{cfg['domain']} {{
    @panel path {cfg['panel'][:-1]} {cfg['panel']}*
    handle @panel {{
        header Cache-Control "private, no-store"
        header X-Robots-Tag "noindex, nofollow"
        reverse_proxy {LOCAL}:{PANEL}
    }}
    handle {cfg['xhttp']}* {{
        reverse_proxy h2c://{LOCAL}:{VPN} {{
            header_up -X-Forwarded-For
        }}
    }}
    handle {cfg['sub']}* {{
        header Cache-Control "private, no-store"
        reverse_proxy {LOCAL}:{SUB}
    }}
    {aliases}
    handle {{
        respond "OK" 200
    }}
}}
"""


def insert(db, table, **fields):
    names = ",".join(fields)
    placeholders = ",".join("?" for _ in fields)
    return db.execute(f"INSERT INTO {table} ({names}) VALUES ({placeholders})",
                      tuple(fields.values())).lastrowid


def create(db, cfg):
    import bcrypt
    require(not any(db.execute(f"SELECT 1 FROM {t} LIMIT 1").fetchone()
                    for t in ("users", "clients", "inbounds", "hosts")), "База не пустая.")
    hashed = bcrypt.hashpw(cfg["password"].encode(), bcrypt.gensalt(12)).decode()
    user = insert(db, "users", username=cfg["username"], password=hashed)
    stream = {"network": "xhttp", "security": "none",
              "xhttpSettings": {"mode": "stream-up", "path": cfg["xhttp"]}}
    sniff = {"enabled": True, "routeOnly": True, "destOverride": ["http", "tls", "quic"]}
    inbound = insert(db, "inbounds", user_id=user, remark="VLESS-XHTTP", enable=1,
                     listen=LOCAL, port=VPN, protocol="vless", tag="in-19443",
                     settings=json.dumps({"clients": [], "decryption": "none"}),
                     stream_settings=json.dumps(stream), sniffing=json.dumps(sniff),
                     up=0, down=0, total=0, expiry_time=0, share_addr_strategy="node")
    now = int(time.time()*1000)
    insert(db, "hosts", group_id=secrets.token_hex(8), inbound_id=inbound,
           remark="VLESS-XHTTP", sort_order=0, is_hidden=0, is_disabled=0,
           created_at=now, updated_at=now, random_count=1, exclude_from_sub_types="[]")
    mig.set_setting(db, "sessionMaxAge", "60")


def inspect_source(db, domain=None):
    required = {"users", "settings", "hosts", "inbounds", "clients",
                "client_inbounds", "client_traffics", "api_tokens"}
    require(required <= mig.tables(db), "Нужна SQLite 3X-UI v3.12.0.")
    require(all(re.fullmatch(r"snapshot_revision_(clients|inbounds)_(insert|update)", row[0])
                for row in db.execute("SELECT name FROM sqlite_master WHERE type='trigger'")),
            "База со сторонними триггерами не поддерживается.")
    for t in ("nodes", "inbound_fallbacks", "client_external_links"):
        if t in mig.tables(db):
            require(not db.execute(f"SELECT 1 FROM {t}").fetchone(), "Не поддерживается "+t)
    ins = list(db.execute("SELECT * FROM inbounds"))
    hosts = list(db.execute("SELECT * FROM hosts"))
    require(len(ins) == len(hosts) == 1, "Нужны один локальный inbound и один Host.")
    i, h = ins[0], hosts[0]
    st = json.loads(i["stream_settings"])
    x = st.get("xhttpSettings") or {}
    require(i["protocol"] == "vless" and i["enable"] and not i["exclude_from_sub"]
            and i["listen"] == LOCAL and i["port"] == VPN and not i["node_id"]
            and st.get("network") == "xhttp" and st.get("security") == "none"
            and x.get("mode") == "stream-up" and not st.get("externalProxy")
            and not x.get("downloadSettings") and not (x.get("extra") or {}).get("downloadSettings")
            and json.loads(i["settings"]).get("decryption") == "none"
            and h["inbound_id"] == i["id"] and not h["is_disabled"]
            and h["port"] == 443 and h["security"] in ("tls", "reality")
            and not h["pinned_peer_cert_sha256"] and not h["keep_sni_blank"],
            "Неподдерживаемая схема. Нужен локальный XHTTP stream-up за Caddy.")
    s = mig.get_settings(db)
    require(s["subEnable"] == "true" and s["subDomain"] == h["address"]
            and s.get("subJsonEnable") != "true" and s.get("subClashEnable") != "true"
            and not s.get("webCertFile") and not s.get("subCertFile")
            and s["webListen"] == s["subListen"] == LOCAL
            and s["webPort"] == str(PANEL) and s["subPort"] == str(SUB),
            "Неподдерживаемые параметры панели или подписок.")
    old = s["subPath"]
    sub = old if re.fullmatch(r"/[0-9]{4}/", old) else numeric_path()
    aliases = json.loads(s.get("vpnBootstrapLegacyPaths", "[]"))
    if old != sub:
        aliases.append(old)
    cfg = dict(domain=domain or h["address"], panel=s["webBasePath"], sub=sub,
               aliases=aliases, routing=s["subRoutingRules"], xhttp=x["path"],
               username=db.execute("SELECT username FROM users ORDER BY id").fetchone()[0])
    validate(cfg)
    return cfg


def configure(db, cfg):
    validate(cfg)
    require(cfg["routing"] == ROUTING_URL, "Ожидается источник GitHub.")
    d = cfg["domain"]
    values = dict(webBasePath=cfg["panel"], webListen=LOCAL, webPort=PANEL,
                  webDomain=d, webCertFile="", webKeyFile="", trustedProxyCIDRs="127.0.0.1/32,::1/128",
                  subListen=LOCAL, subPort=SUB, subDomain=d, subEnable="true",
                  subPath=cfg["sub"], subURI="https://"+d+cfg["sub"],
                  subCertFile="", subKeyFile="", subEncrypt="true", subUpdates=UPDATE_HOURS,
                  subJsonEnable="false", subClashEnable="false", subEnableRouting="true",
                  subRoutingRules=cfg["routing"], subHappAutoDetect="true",
                  subRateLimitEnable="true", subRateLimit=60,
                  vpnBootstrapLegacyPaths=json.dumps(cfg["aliases"]),
                  secret=secrets.token_hex(16))
    for k, v in values.items():
        mig.set_setting(db, k, v)
    db.execute("""UPDATE hosts SET address=?,port=443,security='tls',sni=?,snis=?,
               host_header=?,path=?,alpn='["h2"]',fingerprint='firefox',allow_insecure=0,
               updated_at=?""", (d, d, json.dumps([d]), d, cfg["xhttp"], int(time.time()*1000)))
    require(db.execute("SELECT count(*) FROM hosts").fetchone()[0] == 1, "Ошибка Host.")
    require(not db.execute("PRAGMA foreign_key_check").fetchone(), "Повреждены связи SQLite.")


def check_link(cfg, link, uid):
    u = urlsplit(link)
    q = parse_qs(u.query, keep_blank_values=True)
    expected = dict(security="tls", type="xhttp", encryption="none", mode="stream-up",
                    sni=cfg["domain"], host=cfg["domain"], fp="firefox", alpn="h2",
                    path=cfg["xhttp"])
    require(u.scheme == "vless" and u.hostname == cfg["domain"] and u.port == 443
            and u.username == uid and u.password is None
            and all(q.get(k) == [v] for k, v in expected.items())
            and not {"pbk", "sid", "spx", "allowInsecure"}.intersection(q),
            "Неверная VLESS-ссылка. Проверьте TLS, SNI, ALPN, Host и XHTTP.")


def check_subscription(cfg, headers, body, uid):
    require(headers.get("Profile-Update-Interval") == str(UPDATE_HOURS),
            "Неверный интервал подписки Happ.")
    require(profile(headers.get("Routing", "")) == profile(core.read_routing())
            and headers.get("Routing-Enable", "").lower() == "true",
            "Нет ожидаемого профиля маршрутизации Happ.")
    links = base64.b64decode(body.strip(), validate=True).decode().splitlines()
    require(len(links) == 1, "Ожидалась одна ссылка VLESS.")
    check_link(cfg, links[0], uid)
    return links[0]


def fetch(kind, directory):
    repo, digest = ASSETS[kind]
    dest = directory/(kind+".tar.gz")
    command("curl", "-q", "-fsSL", "--proto", "=https", "--retry", "3", "--max-time", "300",
            "-o", dest, "https://github.com/"+repo)
    with dest.open("rb") as f:
        require(hashlib.file_digest(f, "sha256").hexdigest() == digest,
                "Ошибка проверки SHA-256 "+kind)
    with tarfile.open(dest, "r:gz") as archive:
        archive.extractall(directory, filter="data")


def preflight():
    core.check_new_server()
    for path in (CADDY, CONF.parent, DB.parent, core.ACCESS, Path("/var/lib/caddy"),
                 UNITS/"caddy.service", UNITS/"x-ui.service.d"):
        require(not os.path.lexists(path), f"Уже существует {path}. Нужен чистый VPS.")
    require(not shutil.which("caddy") and
            command("systemctl", "cat", "caddy.service", check=False).returncode != 0,
            "Caddy уже установлен.")
    core.check_free_ports([80, 443, 2019, PANEL, SUB, VPN, 62789, 11111])
    require(not command("ss", "-H", "-lun", "sport = :443").stdout.strip(), "UDP 443 занят.")


def fetch_binaries(tmp):
    fetch("ui", tmp)
    fetch("caddy", tmp)
    tree = tmp/"x-ui"
    binary = tree/"bin/xray-linux-amd64"
    for exe in (tree/"x-ui", binary, tmp/"caddy"):
        exe.chmod(0o755)
    require(command(binary, "version").stdout.startswith(f"Xray {XRAY_VERSION} "),
            "Неожиданная версия Xray.")
    return tree


def install_services(cfg, src, tmp):
    env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
    command("apt-get", "update", env=env, log=True)
    command("apt-get", "install", "-y", "python3-bcrypt", "openssl", "tzdata",
            "ca-certificates", "iproute2", "curl", "openssh-client", env=env, log=True)
    tree = fetch_binaries(tmp)
    unit = tree/"x-ui.service.debian"
    if not unit.exists():
        unit = tree/"x-ui.service"
    require(unit.is_file(), "Нет systemd unit 3X-UI.")
    config = tmp/"Caddyfile"
    config.write_text(caddyfile(cfg))
    command(tmp/"caddy", "fmt", "--overwrite", config, log=True)
    command(tmp/"caddy", "validate", "--config", config, log=True)
    dbdir = tmp/"db"
    dbdir.mkdir(mode=0o700)
    stage = dbdir/"x-ui.db"
    if src:
        src.rename(stage)
    else:
        command(tree/"x-ui", "migrate", cwd=tree, log=True,
                env={"PATH": os.defpath, "XUI_DB_FOLDER": str(dbdir),
                     "XUI_LOG_FOLDER": str(tmp/"logs")})
    with closing(mig.open_snapshot(stage, False)) as db:
        with db:
            if not src:
                create(db, cfg)
            configure(db, cfg)
        require(db.execute("PRAGMA quick_check").fetchone()[0] == "ok", "Ошибка SQLite.")
        require(db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0] == 0,
                "Не удалось завершить WAL.")
    # No user-facing listener is started before the settings are in place.
    require(command("id", "-u", "caddy", check=False).returncode != 0, "Пользователь caddy существует.")
    command("useradd", "--system", "--user-group", "--home-dir", "/var/lib/caddy",
            "--shell", "/usr/sbin/nologin", "caddy")
    command("install", "-d", "-m", "750", "-g", "caddy", CONF.parent)
    command("install", "-g", "caddy", "-m", "640", config, CONF)
    command("install", "-m", "755", tmp/"caddy", CADDY)
    command("install", "-m", "644", unit, UNITS/"x-ui.service")
    shutil.copytree(tree, UI)
    command("chown", "-R", "root:root", UI)
    command("chmod", "-R", "go-w", UI)
    command("install", "-d", "-m", "700", DB.parent, "/var/log/x-ui")
    command("install", "-m", "600", stage, DB)
    write_private(UNITS/"caddy.service", """[Unit]
Description=Caddy HTTPS for 3X-UI
After=network-online.target x-ui.service
Wants=network-online.target
[Service]
User=caddy
Group=caddy
StateDirectory=caddy
Environment=HOME=/var/lib/caddy
ExecStart=/usr/local/bin/caddy run --config /etc/caddy/Caddyfile
ExecReload=/usr/local/bin/caddy reload --config /etc/caddy/Caddyfile
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
Restart=on-failure
UMask=0077
[Install]
WantedBy=multi-user.target
""")
    (UNITS/"caddy.service").chmod(0o644)
    password = cfg.get("password", "прежний пароль с исходного VPS (сохраняется хеш)")
    access = (f"Панель: https://{cfg['domain']}{cfg['panel']}\nЛогин: {cfg['username']}\n"
              f"Пароль: {password}\nПодписки: https://{cfg['domain']}{cfg['sub']}<ID клиента>\n")
    write_private(core.ACCESS, access)
    command("systemctl", "daemon-reload")
    command("systemctl", "enable", "--now", "x-ui", log=True)
    core.allow_ufw([80, 443])
    if shutil.which("ufw") and command("ufw", "status", env=dict(os.environ, LC_ALL="C")).stdout.startswith("Status: active"):
        command("ufw", "allow", "443/udp")
    command("systemctl", "enable", "--now", "caddy", log=True)
    return access


def check_routing_settings(settings):
    require(settings.get("subRoutingRules") == ROUTING_URL
            and settings.get("subUpdates") == str(UPDATE_HOURS)
            and settings.get("subEnableRouting") == "true"
            and settings.get("subHappAutoDetect") == "true",
            "Проверьте источник GitHub, интервал, маршрутизацию и автоопределение Happ.")


def verify(cfg, ip, *, preserve_policy=False):
    if cfg["routing"] == ROUTING_URL:
        check_managed_profile()
    options = dict(domain=cfg["domain"], ip=ip, panel_port=443)
    core.wait_ready(lambda: core.https(options, 443, cfg["panel"], "Панель"), "Панель")
    if "password" in cfg:
        core.verify_panel_login(options, dict(cfg, panel_path=cfg["panel"].strip("/")))
    for port in (PANEL, SUB, VPN):
        lines = command("ss", "-H", "-ltn", f"sport = :{port}").stdout.splitlines()
        require(len(lines) == 1 and lines[0].split()[3] == f"{LOCAL}:{port}",
                f"Проверьте локальный порт {port}.")
    with closing(mig.open_snapshot(DB)) as db:
        settings = mig.get_settings(db)
        if preserve_policy:
            require(settings.get("subEnableRouting") == "true", "Маршрутизация Happ выключена.")
        else:
            check_routing_settings(settings)
        require(inspect_source(db) == {k:v for k,v in cfg.items() if k != "password"},
                "Параметры изменились после запуска.")
        clients = db.execute("""SELECT uuid,sub_id FROM clients WHERE enable=1
                                AND (expiry_time=0 OR expiry_time>?) AND total_gb=0
                                AND limit_hwid=0""", (int(time.time()*1000),)).fetchall()
    for uid, sid in clients:
        require(bool(sid), "Нет ID подписки.")
        # HTML uses the same generator, without updating last_sub_fetch or registering a device.
        headers, body = core.https(options, 443, cfg["sub"]+quote(sid, safe="")+"?view=html",
                                   "Проверка ссылки", {"Accept":"text/html"})
        data = json.JSONDecoder().raw_decode(body.decode().split("window.__SUB_PAGE_DATA__=",1)[1])[0]
        require(len(data["links"]) == 1, "Проверьте число ссылок клиента.")
        check_link(cfg, data["links"][0], uid)
    print(f"Проверено ссылок клиентов без квоты и HWID: {len(clients)}.")
    print("Профиль и настройки 3X-UI проверены. Обновите HTTPS-подписку в Happ "
          "и проверьте применение Russia DIRECT - Global VPN на устройстве.")


def versions(tree, caddy):
    result = {}
    for name, binary, flag in (("3X-UI", tree/"x-ui", "-v"),
                               ("Xray", tree/"bin/xray-linux-amd64", "version"),
                               ("Caddy", caddy, "version")):
        require(binary.is_file() and not binary.is_symlink(), f"Проверьте {binary}.")
        output = command(binary, flag, timeout=15).stdout.strip()
        match = re.match(r"^(?:Xray )?v?(\d+\.\d+\.\d+)(?:\s|$)", output)
        require(match, f"Не удалось определить стабильную версию {name}.")
        result[name] = tuple(map(int, match[1].split(".")))
    return result


def update_targets():
    def tag(kind):
        return ASSETS[kind][0].split("/download/v")[1].split("/")[0]
    return {name: tuple(map(int, version.split("."))) for name, version in (
        ("3X-UI", tag("ui")), ("Xray", XRAY_VERSION), ("Caddy", tag("caddy")))}


def check_preserved(before, after, *, running=False):
    """Compare old settings and identities while allowing new schema defaults."""
    with closing(mig.open_snapshot(before)) as old, closing(mig.open_snapshot(after)) as new:
        require(new.execute("PRAGMA quick_check").fetchone()[0] == "ok" and
                not new.execute("PRAGMA foreign_key_check").fetchone(), "Ошибка SQLite.")
        require(mig.get_settings(old).items() <= mig.get_settings(new).items(),
                "Изменились настройки панели или подписок.")
        for table in ("users", "clients", "client_inbounds", "client_traffics",
                      "inbounds", "hosts", "api_tokens"):
            # Traffic counters and activity timestamps may change during the health check.
            volatile = {
                "created_at", "updated_at", "last_seen", "last_online", "last_sub_fetch",
                "last_used_at"}
            if running:
                volatile.update(("up", "down", "all_time"))
            columns = sorted(mig.columns(old, table) - volatile)
            fields = ", ".join('"' + col.replace('"', '""') + '"' for col in columns)
            query = f"SELECT {fields} FROM {table} ORDER BY {fields}"
            require(set(columns) <= mig.columns(new, table), f"Изменились поля {table}.")
            for first, second in zip_longest(old.execute(query), new.execute(query)):
                require(first is not None and second is not None,
                        f"Изменилось количество записей {table}.")
                changed = [key for key in columns if first[key] != second[key]]
                require(not changed, f"Изменились поля {table}: {', '.join(changed)}.")


def service(action):
    if action == "active":
        for name in ("x-ui", "caddy"):
            command("systemctl", "is-active", "--quiet", name, timeout=15)
    else:
        command("systemctl", action, "x-ui", "caddy", timeout=210, log=True)


def replace_file(source, target):
    # Stage beside the target so rename stays atomic across separate mounts.
    with tempfile.TemporaryDirectory(dir=target.parent) as temp:
        staged = Path(temp)/target.name
        command("cp", "-a", "--", source, staged)
        staged.replace(target)


def binaries(folder):
    return ((folder/"x-ui/x-ui", UI/"x-ui"),
            (folder/"x-ui/bin/xray-linux-amd64", UI/"bin/xray-linux-amd64"),
            (folder/"caddy", CADDY))


def backup_update(backup):
    # Both services have stopped. Keep the original DB, WAL and auxiliary files together.
    for src, name in ((UI, "x-ui"), (CADDY, "caddy"), (DB.parent, "db"),
                      (CONF.parent, "etc-caddy"), (CADDY_STATE, "caddy-state"),
                      (UNITS/"x-ui.service", "x-ui.service"),
                      (UNITS/"caddy.service", "caddy.service")):
        command("cp", "-a", "--", src, backup/name)
    with closing(mig.open_snapshot(backup/"db"/DB.name)) as saved:
        require(saved.execute("PRAGMA quick_check").fetchone()[0] == "ok",
                "Ошибка проверки резервной копии SQLite.")
    write_private(backup/"complete", "ok\n")


def replace_database(source):
    for suffix in ("-shm", "-wal", "-journal"):
        DB.with_name(DB.name+suffix).unlink(missing_ok=True)
    replace_file(source, DB)
    wal = source.with_name(source.name+"-wal")
    if wal.exists() and wal.stat().st_size:
        replace_file(wal, DB.with_name(wal.name))


def recover_update(pending, ip):
    backup = core.WORK/pending.read_text().strip()
    require(backup.parent == core.WORK and backup.name.startswith("backup-")
            and not backup.is_symlink(), "Неверный путь резервной копии.")
    if (backup/"complete").exists():
        service("stop")
        for src, dst in binaries(backup):
            replace_file(src, dst)
        replace_database(backup/"db"/DB.name)
        config = backup/"x-ui/bin/config.json"
        if config.is_file():
            replace_file(config, UI/"bin/config.json")
    service("start")
    with closing(mig.open_snapshot(DB)) as db:
        cfg = inspect_source(db)
    verify(cfg, ip, preserve_policy=True)
    service("active")
    pending.unlink()
    print(f"Предыдущее состояние восстановлено. Копия: {backup}")


def update(ip):
    pending = core.WORK/"pending-update"
    if pending.exists():
        recover_update(pending, ip)
        return
    for path in (UI, UI/"bin", DB.parent, DB, CONF.parent, CONF, CADDY_STATE):
        require(path.exists() and not path.is_symlink(), f"Проверьте {path}.")
    service("active")
    with closing(mig.open_snapshot(DB)) as db:
        cfg = inspect_source(db)
    verify(cfg, ip, preserve_policy=True)
    current = versions(UI, CADDY)
    target = update_targets()
    for name, version in current.items():
        require(version <= target[name], f"Установлен более новый {name}. Понижение отменено.")
        print(name, ".".join(map(str, version)), "→", ".".join(map(str, target[name])))
    if current == target:
        print("Уже установлены версии из манифеста.")
        return
    with tempfile.TemporaryDirectory(dir=core.WORK) as directory:
        tmp = Path(directory)
        tree = fetch_binaries(tmp)
        require(versions(tree, tmp/"caddy") == target, "Версии архива не совпали с манифестом.")
        command(tmp/"caddy", "validate", "--config", CONF, timeout=30)
        backup = Path(tempfile.mkdtemp(prefix=time.strftime("backup-%Y%m%d-%H%M%S-"), dir=core.WORK))
        print(f"Каталог резервной копии: {backup}", flush=True)
        write_private(pending, backup.name)
        try:
            service("stop")
            backup_update(backup)
            saved = backup/"db"/DB.name
            stage = tmp/"db"
            shutil.copytree(backup/"db", stage)
            # InitDB applies schema changes. The legacy "migrate" command also rebuilds
            # normalized client links from inbound JSON, which may have no clients.
            probe = command(tree/"x-ui", "setting", "-show", cwd=tree, timeout=120,
                            env={"PATH": os.defpath, "XUI_DB_FOLDER": str(stage),
                                 "XUI_LOG_FOLDER": str(tmp/"logs"), "XUI_DB_TYPE": "sqlite"})
            require(f"webBasePath: {cfg['panel']}" in probe.stdout,
                    "Новая панель не смогла прочитать настройки копии базы.")
            candidate = stage/DB.name
            check_preserved(saved, candidate)
            with closing(mig.open_snapshot(candidate, False)) as db:
                require(db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0] == 0,
                        "Не удалось завершить WAL.")
            for src, dst in binaries(tmp):
                replace_file(src, dst)
            replace_database(candidate)
            service("start")
            verify(cfg, ip, preserve_policy=True)
            service("active")
            check_preserved(saved, DB, running=True)
            require(versions(UI, CADDY) == target, "Версии после обновления не совпали.")
            pending.unlink()
        except BaseException as error:
            try:
                recover_update(pending, ip)
            except BaseException as rollback_error:
                raise InstallError(f"Откат не подтверждён. Копия: {backup}. "
                                   "Повторите --mode update для восстановления.") from rollback_error
            detail = str(error) if isinstance(error, InstallError) else type(error).__name__
            raise InstallError(f"Обновление отменено, выполнен откат. {detail}") from error
        print(f"Обновление проверено. Копия: {backup}")


def interrupt_update(signum, frame):
    raise InterruptedError(f"Сигнал {signum}")


def main():
    parser = argparse.ArgumentParser(description="3X-UI + Caddy + Happ")
    parser.add_argument("--mode", choices=["install", "migrate", "verify", "update"])
    parser.add_argument("--domain", type=core.dns_name)
    parser.add_argument("--ip")
    parser.add_argument("--source")
    parser.add_argument("--ssh-port", type=int, default=22)
    parser.add_argument("--ssh-user", default="root")
    parser.add_argument("--ssh-key")
    parser.add_argument("--check", action="store_true", help="только проверка профиля без сети")
    args = parser.parse_args()
    if args.check:
        fresh(args.domain or "vpn.example.org")
        print("Профиль Happ и шаблон конфигурации проверены.")
        return
    require(sys.platform == "linux" and os.geteuid() == 0, "Нужен root на Ubuntu.")
    import fcntl
    os.umask(0o077)
    mode = args.mode or ("migrate" if args.source else None)
    if not mode:
        mode = {"1":"install", "2":"migrate", "3":"verify", "4":"update"}.get(
            input("1 — установка, 2 — перенос, 3 — проверка, 4 — обновление, 0 — выход: ").strip())
        if not mode:
            return
    require(mode == "migrate" or not args.source, "--source допустим только для миграции.")
    ips = core.public_addresses()
    ip = args.ip or (next(iter(ips)) if len(ips) == 1 else None)
    require(ip in ips, "Укажите адрес нового VPS через --ip.")
    core.check_host(ip)
    if mode == "verify":
        with closing(mig.open_snapshot(DB)) as db:
            cfg = inspect_source(db)
        core.check_domain(cfg["domain"], ip)
        verify(cfg, ip)
        return
    mig.secure_directory(core, core.WORK)
    with (core.WORK/"caddy.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if mode == "update":
            require(not args.domain, "Обновление сохраняет текущий домен.")
            signal.signal(signal.SIGHUP, interrupt_update)
            signal.signal(signal.SIGTERM, interrupt_update)
            update(ip)
            return
        preflight()
        with tempfile.TemporaryDirectory(dir=core.WORK) as directory:
            tmp = Path(directory)
            src = None
            if mode == "migrate":
                args.source = args.source or input("IP исходного VPS: ").strip()
                require(args.source, "Не указан IP.")
                src = tmp/"source.sqlite3"
                mig.pull_source(core, vars(args), src, ip)
                with closing(mig.open_snapshot(src)) as db:
                    cfg = destination(inspect_source(db, args.domain))
            else:
                domain = args.domain or core.dns_name(input("Домен нового VPS: ").strip())
                cfg = fresh(domain)
                core.check_domain(domain, ip)
            print(f"Новый VPS {ip}. Домен {cfg['domain']}. Устанавливаю службы.")
            access = install_services(cfg, src, tmp)
        print(access, flush=True)
        print(f"Данные доступа сохранены в {core.ACCESS} (600).")
        if mode == "migrate":
            print(f"Теперь укажите A {cfg['domain']} → {ip}. DNS меняете вы. "
                  "После обновления DNS выберите проверку (3).")
            try:
                core.check_domain(cfg["domain"], ip)
            except InstallError:
                print("Перенос подготовлен. Сертификат и внешние ссылки ещё не проверены.")
                return
        verify(cfg, ip)
        print("Панель и локальные порты проверены. Создавайте клиентов в разделе «Клиенты».")


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        sys.exit("Прервано.")
    except InstallError as exc:
        sys.exit(str(exc))
    except (OSError, ValueError, IndexError, KeyError, TypeError, sqlite3.Error,
            subprocess.TimeoutExpired, argparse.ArgumentTypeError, http.client.HTTPException,
            tarfile.TarError) as exc:
        sys.exit(f"Остановлено ({type(exc).__name__}). Проверьте {core.LOG} и systemctl status x-ui caddy.")


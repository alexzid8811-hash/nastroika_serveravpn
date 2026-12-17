#!/usr/bin/env python3
"""Read-only SQLite export and restricted single-server VPN migration."""
import base64
import ipaddress
import json
import os
import re
import secrets
import shlex
import shutil
import socket
import sqlite3
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from contextlib import closing
from urllib.parse import parse_qs, quote, urlsplit

DATABASE = Path("/etc/x-ui/x-ui.db")
MAX_DB = 256 * 1024**2
# The remote command has no temporary files, no sudo, no package installation,
# no panel API calls and no service control. SQLite backup reads a consistent
# snapshot including committed WAL pages.
SNAPSHOT = """import pathlib, sqlite3, sys
p=pathlib.Path('/etc/x-ui/x-ui.db')
if not p.is_file() or p.stat().st_size > 256*1024**2:
    raise SystemExit('SQLite database missing or too large')
src=sqlite3.connect(p.as_uri()+'?mode=ro', uri=True, timeout=15)
src.execute('PRAGMA query_only=ON')
dst=sqlite3.connect(':memory:')
src.backup(dst, pages=256, sleep=0.1)
data=dst.serialize()
if len(data)>256*1024**2:
    raise SystemExit('Snapshot too large')
sys.stdout.buffer.write(data)
"""


def secure_directory(core, path):
    os.umask(0o077)
    path.mkdir(mode=0o700, exist_ok=True)
    st = path.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or stat.S_IMODE(st.st_mode) != 0o700:
        raise core.InstallError(f"Каталог {path} должен принадлежать root и иметь права 700.")


def open_snapshot(path, readonly=True):
    db = sqlite3.connect(path.resolve().as_uri() + ("?mode=ro" if readonly else "?mode=rw"), uri=True)
    db.row_factory = sqlite3.Row
    return db


def tables(db):
    return {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}


def columns(db, table):
    # table is always a hard-coded identifier
    return {row[1] for row in db.execute(f"PRAGMA table_info({table})")}


def validate_file(core, path):
    if not path.is_file() or not 0 < path.stat().st_size <= MAX_DB:
        raise core.InstallError("Снимок SQLite отсутствует или слишком большой.")
    with path.open("rb") as f:
        if f.read(16) != b"SQLite format 3\0":
            raise core.InstallError("Получен не файл SQLite. Проверьте SSH и путь к базе.")
    with closing(open_snapshot(path)) as db:
        if [row[0] for row in db.execute("PRAGMA quick_check")] != ["ok"]:
            raise core.InstallError("Снимок SQLite повреждён.")
        if not {"users", "settings", "inbounds"} <= tables(db):
            raise core.InstallError("Не обнаружены необходимые таблицы 3X-UI.")


def capture(core, path, args):
    # Exclusive creation; failed snapshots are deleted, never silently reused.
    with path.open("xb") as out:
        try:
            result = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=out, timeout=300)
            if result.returncode:
                raise core.InstallError("Не удалось получить снимок SQLite.")
        except BaseException:
            out.close()
            path.unlink(missing_ok=True)
            raise
    try:
        validate_file(core, path)
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def export_local(core):
    directory = Path("/root/3x-ui-exports")
    secure_directory(core, directory)
    path = directory / ("vpn-" + secrets.token_hex(8) + ".sqlite3")
    capture(core, path, [sys.executable, "-c", SNAPSHOT])
    print(f"Снимок VPN: {path} (права 600; содержит секреты; не загружайте на GitHub).")


def pull_source(core, args, destination, local_ip):
    source = args["source"]
    if not source:
        if not sys.stdin.isatty():
            raise core.InstallError("Укажите --source IP или DNS старого VPS.")
        source = input("IP или домен старого VPS: ").strip()
        port = input("SSH-порт старого VPS [22]: ").strip()
        user = input("SSH-логин старого VPS [root]: ").strip()
        args["ssh_port"] = int(port) if port else args["ssh_port"]
        args["ssh_user"] = user or args["ssh_user"]
    try:
        source = str(ipaddress.IPv4Address(source))
    except ValueError:
        source = core.dns_name(source)
    if not 1 <= args["ssh_port"] <= 65535 or not re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_.-]*", args["ssh_user"]):
        raise core.InstallError("Некорректный SSH-порт или логин.")
    if local_ip in {record[4][0] for record in socket.getaddrinfo(source, args["ssh_port"])}:
        raise core.InstallError("Источник совпадает с новым VPS.")
    ssh = ["ssh", "-T", "-o", "StrictHostKeyChecking=ask", "-o", "ConnectTimeout=15",
           "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=3",
           "-o", "ForwardAgent=no", "-o", "ClearAllForwardings=yes", "-p", str(args["ssh_port"])]
    if args["ssh_key"]:
        ssh += ["-i", args["ssh_key"]]
    ssh += [args["ssh_user"] + "@" + source, "python3 -c " + shlex.quote(SNAPSHOT)]
    print("Сверьте отпечаток SSH старого VPS. Пароль вводится в SSH, а не в аргументы скрипта.")
    capture(core, destination, ssh)


def get_settings(db):
    return {row["key"]: row["value"] for row in db.execute("SELECT key,value FROM settings")}


def set_setting(db, key, value):
    changed = db.execute("UPDATE settings SET value=? WHERE key=?", (str(value), key))
    if not changed.rowcount:
        db.execute("INSERT INTO settings (key,value) VALUES (?,?)", (key, str(value)))


def client_ids(db):
    # Supports legacy clients nested in inbound settings and modern normalized clients.
    result = set()
    if "clients" in tables(db) and {"uuid", "sub_id"} <= columns(db, "clients"):
        for row in db.execute("SELECT uuid,sub_id FROM clients"):
            if row["uuid"]:
                result.add((row["uuid"], row["sub_id"] or ""))
    if not result:
        for row in db.execute("SELECT settings FROM inbounds"):
            for client in json.loads(row["settings"]).get("clients", []):
                if client.get("id"):
                    result.add((client["id"], client.get("subId") or ""))
    return result


def normalized_path(value):
    if not value or not re.fullmatch(r"/[A-Za-z0-9._~/-]*", value) or ".." in value or "//" in value:
        raise ValueError("Unsupported base path")
    return "/" + value.strip("/") + "/" if value.strip("/") else "/"


def prepare(core, source, prepared, options):
    shutil.copyfile(source, prepared)
    with closing(open_snapshot(prepared, False)) as db, db:
        db.execute("PRAGMA journal_mode=DELETE")
        db.execute("PRAGMA foreign_keys=ON")
        present = tables(db)
        # Fail closed for distributed setups, custom external links/hosts, and fallbacks.
        for table in ("nodes", "hosts", "client_external_links", "inbound_fallbacks"):
            if table in present and db.execute(f"SELECT 1 FROM {table} LIMIT 1").fetchone():
                raise core.InstallError(f"Обнаружена расширенная конфигурация ({table}); автоматический перенос не поддерживается.")
        s = get_settings(db)
        for key in ("tgBotEnable", "wechatEnable", "ldapEnable", "externalTrafficInformEnable"):
            if s.get(key, "").lower() == "true":
                raise core.InstallError(f"Внешняя служба {key} активна. Нужен отдельный план переноса.")
        if s.get("subEnable", "true").lower() != "true":
            raise core.InstallError("На источнике отключена подписка; нужен отдельный план переноса.")
        for key in ("warp", "nord", "pia", "subThemeDir", "subHappNewUrl", "subHappFallbackUrl"):
            if s.get(key):
                raise core.InstallError(f"Обнаружена нестандартная настройка {key}.")
        required = {"id", "port", "protocol", "listen", "stream_settings", "settings", "enable",
                    "share_addr_strategy", "share_addr"}
        if not required <= columns(db, "inbounds"):
            raise core.InstallError("Схема исходной базы слишком старая или неизвестна.")
        rows = list(db.execute("SELECT * FROM inbounds ORDER BY id"))
        if not rows:
            raise core.InstallError("Нет входящих подключений для переноса.")
        clients = client_ids(db)
        if not clients:
            raise core.InstallError("Не найдено ни одного VLESS-клиента.")
        names = [row[0] for row in db.execute("SELECT username FROM users")]
        if not names:
            raise core.InstallError("Не найдены пользователи панели.")
        panel_path = normalized_path(s.get("webBasePath", "/"))
        sub_path = normalized_path(s.get("subPath", "/sub/"))
        new_host = options["domain"]
        new_path = "/assets/" + secrets.token_hex(12) + "/"
        cert, key = core.certificate_files(options)
        ports = []
        enabled = []
        targets = set()
        expected_paths = {}
        old_addresses = {s.get("webListen"), s.get("subListen"), s.get("webDomain"),
                         s.get("subDomain"), urlsplit(s.get("subURI", "")).hostname}
        old_addresses |= {row["listen"] for row in rows} | {row["share_addr"] for row in rows}
        old_addresses -= {None, "", "0.0.0.0", "::", "127.0.0.1", "::1", new_host, options["ip"]}
        template_text = s.get("xrayTemplateConfig", "")
        if template_text:
            template = json.loads(template_text)
            if any(address in template_text for address in old_addresses):
                raise core.InstallError("Шаблон Xray содержит старый адрес; требуется ручная адаптация.")
            if any(out.get("protocol") not in ("freedom", "blackhole", "dns", "loopback")
                   for out in template.get("outbounds", [])):
                raise core.InstallError("Нестандартные outbounds Xray требуют отдельного переноса.")
        for row in rows:
            stream = json.loads(row["stream_settings"])
            if (row["protocol"] != "vless" or stream.get("network") != "xhttp"
                    or stream.get("security") != "reality" or
                    ("node_id" in row.keys() and row["node_id"] not in (0, None))):
                raise core.InstallError("Поддерживаются только локальные VLESS + XHTTP + REALITY.")
            xhttp = stream.get("xhttpSettings", {})
            reality = stream.get("realitySettings", {})
            if not reality.get("privateKey") or not reality.get("shortIds"):
                raise core.InstallError("Не найдены ключи REALITY исходного входящего.")
            extra = xhttp.get("extra") or {}
            if not isinstance(extra, dict) or xhttp.get("downloadSettings") or extra.get("downloadSettings"):
                raise core.InstallError("Отдельное подключение XHTTP Download требует ручной миграции.")
            target = reality.get("target") or reality.get("dest")
            if not isinstance(target, str) or not target.endswith(":443"):
                raise core.InstallError("Нестандартное назначение REALITY.")
            targets.add(core.dns_name(target[:-4]))
            path = xhttp.get("path", "/")
            if path.rstrip("/") == "/api/v1":
                xhttp["path"] = new_path
            if xhttp.get("host") in old_addresses:
                xhttp["host"] = new_host
            stream["xhttpSettings"] = xhttp
            port = int(row["port"])
            ports.append(port)
            if row["enable"]:
                enabled.append(port)
            expected_paths[port] = xhttp.get("path", "/")
            db.execute("UPDATE inbounds SET listen=?,share_addr_strategy='custom',share_addr=?,stream_settings=? WHERE id=?",
                       (options["ip"], new_host, json.dumps(stream, ensure_ascii=False), row["id"]))
        options.update(panel_port=int(s.get("webPort", "2053")), sub_port=int(s.get("subPort", "2096")),
                       vless_ports=ports, reality_host=sorted(targets)[0])
        all_ports = [options["panel_port"], options["sub_port"], *ports]
        if (len(all_ports) != len(set(all_ports)) or any(not 1 <= p <= 65535 or p in (22, 80) for p in all_ports)
                or (2096 in all_ports and options["sub_port"] != 2096)):
            raise core.InstallError("Порты исходного сервера конфликтуют с установкой 3X-UI.")
        for host in targets:
            core.check_reality_host(host)
        base = f"https://{new_host}:{options['sub_port']}"
        changes = {
            "webListen": options["ip"], "webDomain": new_host,
            "webCertFile": str(cert), "webKeyFile": str(key),
            "subListen": options["ip"], "subDomain": new_host,
            "subCertFile": str(cert), "subKeyFile": str(key), "subURI": base + sub_path,
            "subJsonURI": base + normalized_path(s.get("subJsonPath", "/json/")),
            "subClashURI": base + normalized_path(s.get("subClashPath", "/clash/")),
            "publicIpv4Override": "", "publicIpv6Override": "", "networkTrafficInterface": "",
            "apiToken": "", "secret": secrets.token_hex(32), "panelGuid": str(__import__("uuid").uuid4()),
            "mcpEnable": "false", "devChannelEnable": "false",
        }
        for setting, value in changes.items():
            set_setting(db, setting, value)
        if "api_tokens" in present:
            db.execute("DELETE FROM api_tokens")
        db.commit()
    validate_file(core, prepared)
    return {"clients": clients, "users": names, "panel_path": panel_path, "sub_path": sub_path,
            "enabled": enabled, "paths": expected_paths, "routing": s.get("subRoutingRules", ""),
            "routing_enabled": s.get("subEnableRouting", "false").lower() == "true"}


def unlimited_client(db):
    if "clients" not in tables(db):
        return None
    required = {"uuid", "sub_id", "enable", "total_gb", "limit_ip", "limit_hwid", "expiry_time"}
    if not required <= columns(db, "clients"):
        return None
    # Do not consume traffic quotas or device/IP-limited client slots.
    return db.execute("""SELECT uuid,sub_id FROM clients WHERE enable=1 AND total_gb=0
                       AND limit_ip=0 AND limit_hwid=0 AND expiry_time=0 AND sub_id<>'' LIMIT 1""").fetchone()


def verify(core, options, expected, full_test):
    core.command("systemctl", "is-active", "x-ui")
    core.command("systemctl", "is-enabled", "x-ui")
    core.wait_ready(lambda: core.https(options, options["panel_port"], expected["panel_path"], "Панель"), "Панель")
    core.command(core.XRAY, "run", "-test", "-config", "bin/config.json", log=True, cwd=core.XUI)
    with open_snapshot(DATABASE) as db:
        if client_ids(db) != expected["clients"]:
            raise core.InstallError("Список UUID/подписок после миграции отличается от снимка.")
        if set(expected["users"]) != {r[0] for r in db.execute("SELECT username FROM users")}:
            raise core.InstallError("Список пользователей панели после миграции отличается.")
        for row in db.execute("SELECT port,stream_settings FROM inbounds"):
            port = row["port"]
            path = json.loads(row["stream_settings"]).get("xhttpSettings", {}).get("path", "/")
            if expected["paths"].get(port) != path:
                raise core.InstallError("Путь XHTTP после миграции отличается.")
        # Avoid testing if any inbound has its own traffic quota or expiry.
        c = unlimited_client(db) if not db.execute("SELECT 1 FROM inbounds WHERE total<>0 OR expiry_time<>0 LIMIT 1").fetchone() else None
    for port in expected["enabled"]:
        core.wait_ready(lambda: socket.create_connection((options["ip"], port), timeout=5).close(), f"VLESS {port}")
    base = f"https://{options['domain']}:{options['sub_port']}{expected['sub_path']}"
    lines = [f"Панель 3X-UI: https://{options['domain']}:{options['panel_port']}{expected['panel_path']}",
             "Логины: " + ", ".join(expected["users"]), "Пароли: прежние (хранятся в базе, не выводятся).",
             "Подписки:"]
    lines += [base + quote(sub_id, safe="") for sub_id in sorted({s for _, s in expected["clients"] if s})]
    tested = set()
    if c and expected["enabled"]:
        path = expected["sub_path"] + quote(c["sub_id"], safe="")
        headers, body = core.wait_ready(lambda: core.https(options, options["sub_port"], path, "Подписка",
            {"User-Agent": "Happ/1.0", "Accept": "text/plain"}), "Подписка")
        if expected["routing_enabled"] and (headers.get("Routing") != expected["routing"]
                or headers.get("Routing-Enable", "").lower() != "true"):
            raise core.InstallError("Маршрутизация Happ отличается от исходной.")
        if body.startswith(b"vless://"):
            links = body.decode().splitlines()
        else:
            links = base64.b64decode(body.strip(), validate=True).decode().splitlines()
        for link in links:
            item = urlsplit(link)
            if item.scheme != "vless":
                continue
            q = parse_qs(item.query)
            if (item.hostname != options["domain"] or item.username != c["uuid"]
                    or item.port not in expected["enabled"] or
                    q.get("path", ["/"])[0] != expected["paths"].get(item.port)):
                raise core.InstallError("Ссылка подписки содержит неверный адрес, UUID или Path.")
            core.test_vless(link, full_test)
            tested.add(item.port)
            lines.append(link)
    if tested != set(expected["enabled"]) or not tested:
        lines.append("ВНИМАНИЕ: не все порты прошли реальную проверку трафика. Проверьте клиентов вручную.")
        print(lines[-1])
    lines.append("Проверьте вход со старым паролем и доступ из внешней сети. Старый VPS не останавливался.")
    core.write_private(core.ACCESS, "\n".join(lines) + "\n")
    return bool(tested) and tested == set(expected["enabled"])


def migrate(core, options, args, full_test=False):
    import fcntl
    secure_directory(core, core.WORK)
    with (core.WORK / "lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise core.InstallError("Установщик уже запущен.") from None
        core.check_new_server()
        if core.STATE.exists():
            raise core.InstallError("Обнаружено состояние предыдущего запуска; не перезаписываем его.")
        core.select_domain(options, False)
        if not options.get("domain"):
            raise core.InstallError("Для переноса нужен отдельный домен нового VPS.")
        source = core.WORK / ("source-" + secrets.token_hex(8) + ".sqlite3")
        if args["source"] and args["restore_db"]:
            raise core.InstallError("Выберите либо SSH, либо --restore-db.")
        if args["restore_db"]:
            original = Path(args["restore_db"])
            validate_file(core, original)
            with source.open("xb") as out, original.open("rb") as inp:
                shutil.copyfileobj(inp, out)
        else:
            pull_source(core, args, source, options["ip"])
        prepared = core.WORK / ("restore-" + secrets.token_hex(8) + ".sqlite3")
        expected = prepare(core, source, prepared, options)
        print(f"Получено {len(expected['clients'])} записей UUID/подписки, {len(expected['paths'])} входящих.")
        core.check_free_ports([80, 2096, options["panel_port"], options["sub_port"], *options["vless_ports"]])
        state = {"mode": "migrate", "configured": False, "snapshot": str(source),
                 "setup": {**options, "release": core.stable_release("MHSanaei/3x-ui")["tag_name"],
                           "xray_release": core.stable_release("XTLS/Xray-core")["tag_name"]},
                 "username": "admin_" + secrets.token_hex(5), "password": secrets.token_hex(24),
                 "panel_path": secrets.token_hex(16)}
        core.install_panel(options, state)
        core.ensure_latest_xray(state["setup"]["xray_release"])
        core.ensure_tls(options)
        core.command("systemctl", "stop", "x-ui", log=True)
        # Only the freshly installed destination panel is stopped.
        # Keep a consistent copy of its bootstrap DB for manual recovery.
        backup = core.WORK / ("fresh-" + secrets.token_hex(8) + ".sqlite3")
        capture(core, backup, [sys.executable, "-c", SNAPSHOT])
        replacement = DATABASE.with_name("x-ui.db.bootstrap-new")
        try:
            with replacement.open("xb") as out, prepared.open("rb") as inp:
                shutil.copyfileobj(inp, out)
            replacement.chmod(0o600)
            for suffix in ("-wal", "-shm"):
                Path(str(DATABASE) + suffix).unlink(missing_ok=True)
            replacement.replace(DATABASE)
        finally:
            replacement.unlink(missing_ok=True)
        core.RESULT.unlink(missing_ok=True)
        core.allow_ufw([80, options["panel_port"], options["sub_port"], *options["vless_ports"]])
        core.command("systemctl", "start", "x-ui", log=True)
        all_tested = verify(core, options, expected, full_test)
        state["configured"] = True
        state["traffic_test_complete"] = all_tested
        core.save_state(state)
        print(f"Перенос завершён с указанными результатами проверок. Данные доступа: {core.ACCESS}")

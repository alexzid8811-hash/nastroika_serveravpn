"""No production addresses or credentials. Integration uses disposable release binaries."""
import base64
import http.client
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
from unittest.mock import patch
import sqlite3
import subprocess
import tempfile
import time
import unittest
import uuid
from contextlib import closing
from urllib.parse import urlencode

import caddy_setup as app


class CaddyTests(unittest.TestCase):
    def setUp(self):
        self.cfg = app.fresh("vpn.example.org")

    def test_paths_and_xff(self):
        cfg = self.cfg
        self.assertRegex(cfg["sub"], r"^/[0-9]{4}/$")
        config = app.caddyfile(cfg)
        self.assertEqual(config.count("header_up -X-Forwarded-For"), 1)
        self.assertIn("h2c://127.0.0.1:19443", config)
        self.assertNotIn("/sub/", config)
        for key in ("panel", "xhttp", "sub"):
            with self.assertRaises(app.InstallError):
                app.caddyfile(dict(cfg, **{key: "/\nimport evil/"}))
        with self.assertRaises(app.InstallError):
            app.caddyfile(dict(cfg, panel=cfg["sub"]))

    def test_happ_policy(self):
        p = app.profile(app.core.read_routing())
        for group, rule in [("DirectSites", "domain:ru"), ("DirectSites", "domain:ozon.com"),
                            ("ProxySites", "domain:google.ru"), ("ProxySites", "geosite:openai"),
                            ("ProxyIp", "geoip:telegram"), ("DirectIp", "geoip:private")]:
            self.assertIn(rule, p[group])

    def test_split_routing_is_required_on_install_and_migration(self):
        source = dict(self.cfg, routing=app.core.read_routing())
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "HAPP_ROUTING.json"
            for key, rule in [("DirectSites", "domain:ru"), ("DirectIp", "geoip:ru"),
                              ("ProxySites", "domain:google.ru"), ("ProxyIp", "geoip:telegram"),
                              ("BlockSites", "domain:ru"), ("BlockIp", "geoip:telegram")]:
                data = app.profile(source["routing"])
                if key.startswith("Block"):
                    data[key].append(rule)
                else:
                    data[key].remove(rule)
                path.write_text(json.dumps(data), encoding="utf-8")
                with self.subTest(key=key), patch.object(app.core, "PROFILE", path):
                    with self.assertRaisesRegex(app.InstallError, key):
                        app.fresh("vpn.example.org")
                    with self.assertRaisesRegex(app.InstallError, key):
                        app.destination(source)
                    with self.assertRaisesRegex(app.InstallError, key):
                        app.verify(self.cfg, "127.0.0.1")

    def test_managed_subscription(self):
        for source in (app.core.read_routing(), app.ROUTING_URL):
            original = dict(self.cfg, routing=source)
            target = app.destination(original)
            self.assertEqual(original["routing"], source)
            self.assertEqual(target, self.cfg)
            with closing(sqlite3.connect(":memory:")) as db:
                db.row_factory = sqlite3.Row
                db.executescript("""
                    CREATE TABLE settings(key TEXT PRIMARY KEY, value TEXT);
                    CREATE TABLE hosts(address,port,security,sni,snis,host_header,path,
                                       alpn,fingerprint,allow_insecure,updated_at);
                    INSERT INTO hosts(port) VALUES (443);
                    INSERT INTO settings VALUES ('subUpdates','3');
                """)
                app.mig.set_setting(db, "subRoutingRules", source)
                app.configure(db, target)
                settings = app.mig.get_settings(db)
                self.assertEqual(settings["subUpdates"], "6")
                self.assertEqual(settings["subRoutingRules"], app.ROUTING_URL)
                self.assertEqual(settings["subEnableRouting"], "true")
                app.check_routing_settings(settings)
                for key in ("subHappAutoDetect", "subEnableRouting", "subUpdates", "subRoutingRules"):
                    with self.subTest(key=key), self.assertRaises(app.InstallError):
                        app.check_routing_settings({**settings, key: "false"})
        with self.assertRaises(app.InstallError):
            app.destination(dict(self.cfg, routing="https://example.org/rules"))

    def test_link(self):
        d = self.cfg["domain"]
        data = dict(mode="stream-up", type="xhttp", security="tls", encryption="none",
                    fp="firefox", host=d, sni=d, alpn="h2", path=self.cfg["xhttp"])
        url = f"vless://test@{d}:443?"
        app.check_link(self.cfg, url+urlencode(data), "test")
        headers = {"Routing": app.core.read_routing(), "Routing-Enable": "true",
                   "Profile-Update-Interval": "6"}
        body = base64.b64encode((url+urlencode(data)).encode())
        app.check_subscription(self.cfg, headers, body, "test")
        for field, value in (("Profile-Update-Interval", "3"), ("Routing", app.ROUTING_URL),
                             ("Routing-Enable", "false")):
            with self.assertRaises(app.InstallError):
                app.check_subscription(self.cfg, {**headers, field: value}, body, "test")
        for key, wrong in [("security","none"),("security","reality"),("sni","wrong"),
                           ("path","/other/"),("allowInsecure","1"),("pbk","key")]:
            with self.assertRaises(app.InstallError):
                app.check_link(self.cfg, url+urlencode(dict(data, **{key:wrong})), "test")

    def test_update_detects_changed_policy_and_client_ids(self):
        with tempfile.TemporaryDirectory() as name:
            original = Path(name)/"before.db"
            candidate = Path(name)/"after.db"
            with closing(sqlite3.connect(original)) as db, db:
                db.execute("CREATE TABLE settings(key, value)")
                db.execute("INSERT INTO settings VALUES ('subRoutingRules', ?)", (app.ROUTING_URL,))
                for table in ("users", "clients", "client_inbounds", "client_traffics",
                              "inbounds", "hosts", "api_tokens"):
                    db.execute(f"CREATE TABLE {table}(id INTEGER PRIMARY KEY, value TEXT)")
                    db.execute(f"INSERT INTO {table} VALUES (1, 'original')")
            for table in ("settings", "clients", "users", "inbounds", "hosts", "client_traffics"):
                with self.subTest(table=table):
                    shutil.copyfile(original, candidate)
                    app.check_preserved(original, candidate)
                    with closing(sqlite3.connect(candidate)) as db, db:
                        db.execute(f"UPDATE {table} SET value='changed'")
                    with self.assertRaises(app.InstallError):
                        app.check_preserved(original, candidate)

    @unittest.skipUnless(os.getenv("RUNNER_OS") == "Linux" or os.getenv("VPN_INTEGRATION"),
                         "requires disposable Linux runner")
    def test_real_panel_and_migration(self):
        with tempfile.TemporaryDirectory() as name:
            tmp = Path(name)
            for artifact in ("ui","caddy"):
                app.fetch(artifact, tmp)
            tree = tmp/"x-ui"
            exe = tree/"x-ui"
            self.assertTrue(any((tree/f).exists() for f in ("x-ui.service.debian","x-ui.service")))
            for f in (exe,tree/"bin/xray-linux-amd64",tmp/"caddy"):
                f.chmod(0o755)
            dbdir = tmp/"db"
            dbdir.mkdir()
            env = dict(os.environ, XUI_DB_FOLDER=str(dbdir), XUI_LOG_FOLDER=str(tmp/"logs"))
            subprocess.run([exe,"migrate"],check=True,cwd=tree,env=env)
            cfg = self.cfg
            password = cfg["password"]
            dbpath = dbdir/"x-ui.db"
            with closing(app.mig.open_snapshot(dbpath,False)) as db, db:
                self.assertTrue(app.command(tree/"bin/xray-linux-amd64", "version").stdout.startswith("Xray 26.11.9 "))
                app.create(db,cfg)
                app.configure(db,cfg)
                self.assertFalse(db.execute("SELECT 1 FROM clients").fetchone())
            # Start once without any clients, exactly as on a new VPS.
            clean = subprocess.Popen([exe],cwd=tree,env=env)
            try:
                for _ in range(60):
                    self.assertIsNone(clean.poll())
                    try:
                        with socket.create_connection((app.LOCAL,app.VPN),timeout=1):
                            break
                    except ConnectionRefusedError:
                        time.sleep(.2)
                else:
                    self.fail("Empty VLESS listener not ready")
                with closing(app.mig.open_snapshot(dbpath)) as db:
                    self.assertEqual(app.inspect_source(db),{k:v for k,v in cfg.items() if k!="password"})
            finally:
                clean.terminate()
                clean.wait(timeout=12)
            with closing(app.mig.open_snapshot(dbpath,False)) as db, db:
                uid, sid = str(uuid.uuid4()), secrets.token_hex(10)
                key = app.insert(db,"clients",email="example",uuid=uid,sub_id=sid,enable=1,
                                 expiry_time=0,total_gb=0,limit_hwid=0)
                app.insert(db,"client_inbounds",client_id=key,inbound_id=1,flow_override="")
                db.execute("UPDATE inbounds SET settings=?", (json.dumps({
                    "clients": [{"email": "example", "id": uid, "enable": True, "subId": sid}],
                    "decryption": "none"}),))
                app.insert(db,"client_traffics",inbound_id=1,email="example",enable=1,
                           up=1,down=2,total=0,expiry_time=0)
                db.execute("UPDATE hosts SET security='reality'")
                app.mig.set_setting(db,"subPath","/sub/")
                app.mig.set_setting(db,"subUpdates","3")
                app.mig.set_setting(db,"subRoutingRules",app.core.read_routing())
            # Exercise the very same SQLite WAL transfer as SSH, on disposable data.
            target = tmp/"target"
            target.mkdir()
            app.mig.capture(app.core,target/"x-ui.db",
                            [os.sys.executable,"-c",app.mig.SNAPSHOT.replace(str(app.DB),str(dbpath))])
            env["XUI_DB_FOLDER"] = str(target)
            with closing(app.mig.open_snapshot(target/"x-ui.db",False)) as db, db:
                cfg = app.destination(app.inspect_source(db,"new.example.org"))
                self.assertEqual(cfg["aliases"],["/sub/"])
                app.configure(db,cfg)
                self.assertEqual(app.inspect_source(db),cfg)
                self.assertEqual(app.mig.get_settings(db)["subUpdates"], "6")
                self.assertEqual(tuple(db.execute("SELECT uuid,sub_id FROM clients").fetchone()),(uid,sid))
                self.assertEqual(tuple(db.execute("SELECT up,down FROM client_traffics").fetchone()),(1,2))
            with closing(app.mig.open_snapshot(dbpath)) as db:
                self.assertEqual(app.mig.get_settings(db)["subPath"],"/sub/")
                self.assertEqual(app.mig.get_settings(db)["subUpdates"], "3")
                self.assertEqual(app.mig.get_settings(db)["subRoutingRules"], app.core.read_routing())
                self.assertEqual(db.execute("SELECT security FROM hosts").fetchone()[0],"reality")
            conf = tmp/"Caddyfile"
            conf.write_text(app.caddyfile(cfg))
            subprocess.run([tmp/"caddy","validate","--config",conf],check=True)
            server = subprocess.Popen([exe],cwd=tree,env=env)
            try:
                for _ in range(60):
                    self.assertIsNone(server.poll())
                    try:
                        with closing(http.client.HTTPConnection(app.LOCAL,app.SUB,timeout=4)) as conn:
                            conn.request("GET",cfg["sub"]+sid,headers={"Host":cfg["domain"],
                                         "Accept":"text/plain","User-Agent":"Happ/1.0"})
                            res = conn.getresponse()
                            self.assertEqual(res.status,200)
                            body = res.read()
                            # The first fetch of a remote source can finish after startup.
                            if not res.headers.get("Routing"):
                                time.sleep(.5)
                                continue
                            app.check_subscription(cfg,res.headers,body,uid)
                        break
                    except ConnectionRefusedError:
                        time.sleep(.25)
                else:
                    self.fail("Subscription not ready")
                self.https_checks(tmp, tree, cfg, uid, sid, password)
            finally:
                server.terminate()
                server.wait(timeout=15)
            # Update an initialized panel, after 3X-UI has populated its runtime defaults.
            self.update_checks(tmp, target/"x-ui.db", tree)
            self.route_checks(tmp,tree)

    def update_checks(self, tmp, db, tree):
        """Real binaries and SQLite. Replace systemd and external HTTPS on the runner."""
        root = tmp/"sandbox"
        root.mkdir()
        work = root/"work"
        work.mkdir()
        units = root/"units"
        units.mkdir()
        for unit in ("caddy.service", "x-ui.service"):
            (units/unit).write_text("original")
        conf = root/"etc"/"Caddyfile"
        conf.parent.mkdir()
        shutil.copyfile(tmp/"Caddyfile", conf)
        state = root/"certificates"
        state.mkdir()
        (state/"test.key").write_text("test-only")
        installed = root/"x-ui"
        shutil.copytree(tree, installed)
        caddy = root/"caddy"
        shutil.copy2(tmp/"caddy", caddy)
        expected = app.update_targets()
        self.assertEqual(app.versions(installed, caddy), expected)

        def stage(directory):
            shutil.copy2(tmp/"caddy", directory/"caddy")
            return shutil.copytree(tree, directory/"x-ui")

        with patch.multiple(app, DB=db, UI=installed, CADDY=caddy, CONF=conf,
                            UNITS=units, CADDY_STATE=state, fetch_binaries=stage), \
                patch.multiple(app.core, WORK=work, LOG=work/"log"), \
                patch.object(app, "service") as service, patch.object(app, "verify") as verify:
            # Simulate the version of the previous release, then migrate with the real executable.
            previous = b"#!/bin/sh\necho 3.11.0\n"
            (installed/"x-ui").write_bytes(previous)
            before = db.read_bytes()
            def reject_new_version(*args, **kwargs):
                if (installed/"x-ui").read_bytes() != previous:
                    raise app.InstallError("health check")

            verify.side_effect = reject_new_version
            with self.assertRaisesRegex(app.InstallError, "выполнен откат.*health check"):
                app.update(app.LOCAL)
            self.assertEqual((installed/"x-ui").read_bytes(), previous)
            self.assertEqual(db.read_bytes(), before)
            self.assertFalse((work/"pending-update").exists())
            self.assertEqual(verify.call_count, 3)
            verify.side_effect = None
            app.update(app.LOCAL)
            self.assertEqual(app.versions(installed, caddy), expected)
            self.assertEqual(len(list(work.glob("backup-*/complete"))), 2)
            self.assertEqual((state/"test.key").read_text(), "test-only")
            self.assertEqual(conf.read_bytes(), (tmp/"Caddyfile").read_bytes())
            service.reset_mock()
            app.update(app.LOCAL)
            service.assert_called_once_with("active")

    def https_checks(self, tmp, tree, cfg, uid, sid, password):
        domain = cfg["domain"]
        cert = tmp/"test.pem"
        key = tmp/"test.key"
        app.command("openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1",
                    "-subj","/CN="+domain,"-addext","subjectAltName=DNS:"+domain,
                    "-keyout",key,"-out",cert)
        conf = tmp/"Caddyfile"
        site = app.caddyfile(cfg).replace(domain+" {",domain+":18443 {\n"
                  f"    bind 127.0.0.1\n    tls {cert} {key}",1)
        conf.write_text("{\n    auto_https disable_redirects\n    admin off\n}\n"+site)
        proxy = subprocess.Popen([tmp/"caddy","run","--config",conf],cwd=tmp,
                                 env=dict(os.environ, HOME=str(tmp)))
        try:
            opts = {"domain":domain,"ip":app.LOCAL,"panel_port":18443}
            with patch.dict(os.environ,SSL_CERT_FILE=str(cert)):
                for _ in range(60):
                    self.assertIsNone(proxy.poll())
                    try:
                        app.core.https(opts,18443,cfg["panel"],"panel")
                        break
                    except ConnectionRefusedError:
                        time.sleep(.25)
                app.core.verify_panel_login(opts,dict(cfg,password=password,
                                            panel_path=cfg["panel"].strip("/")))
                for prefix in [cfg["sub"],*cfg["aliases"]]:
                    headers, body = app.core.https(opts,18443,prefix+sid,"sub",
                                      {"User-Agent":"Happ/4.8.11","Accept":"text/plain"})
                    app.check_subscription(cfg,headers,body,uid)
                with socket.create_connection((app.LOCAL,app.VPN),timeout=4):
                    pass
                run = json.loads((tree/"bin/config.json").read_text())
                v = next(i for i in run["inbounds"] if i["protocol"]=="vless")
                self.assertEqual(v["listen"],app.LOCAL)
                self.assertEqual(v["settings"]["clients"][0]["id"],uid)
                self.assertEqual(v["streamSettings"]["xhttpSettings"]["path"],cfg["xhttp"])
        finally:
            proxy.terminate()
            proxy.wait(timeout=12)

    def route_checks(self, tmp, tree):
        """Two local HTTP responders stand in for outbound direct/proxy. No destination is contacted."""
        from http.server import BaseHTTPRequestHandler, HTTPServer
        from threading import Thread
        from contextlib import ExitStack
        import hashlib
        p = app.profile(app.core.read_routing())
        geo = tmp/"geo"
        geo.mkdir()
        for filename, digest in [
            ("geoip.dat","51f2d65dc6427334235b09e1477963c087241d25f0c16bbf9da744d1f4b51013"),
            ("geosite.dat","af10196111a0de56d070f39cc5eab6f8ae724f827ef4da226d74d4115cb930cc")]:
            url = "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/download/202612162203/"+filename
            app.command("curl","-qfsSL","--retry","3","--max-time","90",url,"-o",geo/filename)
            self.assertEqual(hashlib.sha256((geo/filename).read_bytes()).hexdigest(),digest)
        class Route(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass
            def do_GET(self):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(self.server.tag.encode())
        with ExitStack() as stack:
            outputs = []
            for name in ("proxy","direct"):
                sink = stack.enter_context(HTTPServer((app.LOCAL,0),Route))
                sink.tag = name
                Thread(target=sink.serve_forever,daemon=True).start()
                stack.callback(sink.shutdown)
                outputs.append(dict(tag=name, protocol="freedom",
                                    settings={"redirect":f"127.0.0.1:{sink.server_port}"}))
            rules = []
            for name in p["RouteOrder"].split("-"):
                for suffix, key in [("Sites","domain"),("Ip","ip")]:
                    values = p[name.title()+suffix]
                    if values:
                        rules.append({"type":"field","outboundTag":name,key:values})
            conf = dict(inbounds=[dict(listen=app.LOCAL,port=18211,protocol="http",settings={})],
                        outbounds=outputs, routing=dict(domainStrategy=p["DomainStrategy"],rules=rules))
            f = geo/"routes.json"
            f.write_text(json.dumps(conf))
            xr = subprocess.Popen([tree/"bin/xray-linux-amd64","run","-c",f],cwd=geo,
                                   env=dict(os.environ,XRAY_LOCATION_ASSET=str(geo)))
            def stop():
                xr.terminate()
                xr.wait(timeout=10)
            stack.callback(stop)
            for _ in range(80):
                self.assertIsNone(xr.poll())
                try:
                    with socket.create_connection((app.LOCAL,18211),timeout=1):
                        break
                except ConnectionRefusedError:
                    time.sleep(.1)
            for site, expected in [("example.ru","direct"),("ozon.com","direct"),
                                   ("google.ru","proxy"),("chatgpt.com","proxy"),
                                   ("youtube.com","proxy"),("github.com","proxy"),
                                   ("192.168.10.10","direct"),("149.154.167.50","proxy"),
                                   ("1.1.1.1","proxy")]:
                with closing(http.client.HTTPConnection(app.LOCAL,18211,timeout=4)) as conn:
                    conn.request("GET","http://"+site+"/",headers={"Host":site})
                    self.assertEqual(conn.getresponse().read().decode(),expected,site)



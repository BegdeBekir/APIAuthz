"""APIAuthz against a deliberately broken API on localhost."""
import base64
import http.server
import json
import threading

import pytest

from apiauthz import cli


def b64(d):
    return base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()


def token(user, alg="HS256", sig="c2lnbmF0dXJl"):
    return "%s.%s.%s" % (b64({"alg": alg, "typ": "JWT"}), b64({"sub": user, "iat": 1}), sig)


ALICE, BOB = token("alice"), token("bob")
ORDERS = {"1": {"id": 1, "owner": "alice", "email": "alice@example.test"}, "2": {"id": 2, "owner": "bob", "email": "bob@example.test"},
          "3": {"id": 3, "owner": "carol", "email": "carol@example.test"}}
STATE = {"createdb": 0, "deleted": []}
SPEC = {"openapi": "3.0.0", "paths": {
    "/api/orders/{id}": {"get": {"security": [{"bearer": []}]}, "delete": {}},
    "/api/admin/users": {"get": {"security": [{"bearer": []}]}},
    "/api/me": {"get": {"security": [{"bearer": []}]}},
    "/api/debug": {"get": {}},
    "/api/items/{id}": {"get": {}},
    "/createdb": {"get": {}},
    "/api/users": {"post": {"requestBody": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/U"}}}}}},
}, "components": {"schemas": {"U": {"type": "object", "properties": {"username": {"type": "string"}, "email": {"type": "string", "format": "email"}}}}}}


def user_of(headers):
    a = headers.get("Authorization", "")
    if not a.startswith("Bearer "):
        return None
    try:
        h, p, s = a[7:].split(".")
        return json.loads(base64.urlsafe_b64decode(p + "==")).get("sub")   # signature never checked: alg none works
    except ValueError:
        return None


class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def reply(self, status, obj):
        b = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        u, p = user_of(self.headers), self.path.split("?")[0]
        if p == "/openapi.json":
            return self.reply(200, SPEC)
        if p == "/createdb":
            STATE["createdb"] += 1
            return self.reply(200, {"ok": 1})
        if p == "/api/debug":
            return self.reply(200, [{"username": "admin", "password": "AdminLabPw1"}])
        if p.startswith("/api/items/"):
            i = p.rsplit("/", 1)[1]
            if "'" in i or "%27" in i:
                return self.reply(500, {"error": "SQLITE_ERROR: near \"'\": syntax error"})
            return self.reply(200, {"id": i, "name": "item " + i})
        if u is None:
            return self.reply(401, {"error": "auth"})
        if p == "/api/me":
            return self.reply(200, {"user": u})
        if p == "/api/admin/users":
            return self.reply(200, [{"username": "alice"}, {"username": "bob"}])
        if p.startswith("/api/orders/"):
            o = ORDERS.get(p.rsplit("/", 1)[1])
            return self.reply(200, o) if o else self.reply(404, {"error": "nf"})
        return self.reply(404, {})

    def do_DELETE(self):
        STATE["deleted"].append(self.path)
        return self.reply(200, {"deleted": True})

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(n) or b"{}")
        return self.reply(201, body)   # binds everything: mass assignment


@pytest.fixture(scope="module")
def api():
    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield "http://127.0.0.1:%d" % s.server_address[1]
    s.shutdown()


def run(api, tmp_path, extra=()):
    out = tmp_path / "o.json"
    rc = cli.main([api, "--spec", "/openapi.json", "--auth", "alice|Authorization: Bearer " + ALICE, "--auth", "bob|Authorization: Bearer " + BOB,
                   "--id", "1,2,3", "-q", "-o", str(out), "--format", "json"] + list(extra))
    assert rc == 0
    doc = json.loads(out.read_text())
    return doc, {(f["check"], f["severity"]) for f in doc["findings"]}


def test_jwt_helpers():
    v = cli.jwt_variants(ALICE)
    assert set(v) >= {"alg-none", "bad-signature", "no-signature"}
    assert json.loads(cli.b64url_dec(v["alg-none"].split(".")[0]))["alg"] == "none"
    assert cli.templatise("/api/orders/17/items/5") == "/api/orders/{id}/items/{id2}"
    assert cli.unsafe_get("/createdb") and cli.unsafe_get("/rest/saveLoginIp") and not cli.unsafe_get("/settings")


def test_read_only_run(api, tmp_path):
    STATE.update(createdb=0, deleted=[])
    doc, checks = run(api, tmp_path)
    assert ("api-bola", "high") in checks
    assert ("api-no-auth", "high") in checks                 # /api/debug with passwords
    assert ("api-data-exposure", "high") in checks
    assert ("api-sql-error", "high") in checks
    assert ("api-bfla", "high") in checks                    # /api/admin/users for ordinary users
    assert ("api-jwt-none", "critical") in checks
    assert ("api-jwt-no-exp", "low") in checks
    assert STATE["createdb"] == 0 and not STATE["deleted"]   # state-changing endpoints left alone
    assert "AdminLabPw1" not in json.dumps(doc)
    assert not any(c[0] == "api-mass-assignment" for c in checks)


def test_write_and_destructive_opt_in(api, tmp_path):
    STATE.update(createdb=0, deleted=[])
    with pytest.raises(SystemExit):
        cli.main([api, "--include-destructive", "-q"])          # needs --delete-id
    doc, checks = run(api, tmp_path, ["--write", "--include-destructive", "--delete-id", "3"])
    assert ("api-mass-assignment", "high") in checks
    assert ("api-delete-unauthorised", "high") in checks
    assert STATE["deleted"] and all(p.endswith("/3") for p in STATE["deleted"])

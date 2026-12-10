"""APIAuthz — authorisation tests for REST APIs, driven by an OpenAPI / Swagger description or an endpoint list:
endpoints that answer without authentication, object-level access across users (BOLA / IDOR), admin functions open
to ordinary users (BFLA), JWT handling (alg "none", unverified signatures), sensitive fields in responses (password
hashes, secrets, card numbers) and database errors from a quote in an id. Read-only by default: --write enables
mass-assignment tests with POST / PUT / PATCH, --include-destructive enables DELETE on the ids you name."""
from __future__ import annotations

import base64
import concurrent.futures as cf
import hashlib
import json
import re
from urllib.parse import quote

from . import __version__
from . import _core as core
from . import _web as web

ADMIN_RX = re.compile(r"/(?:admin|administrator|internal|manage|management|config|settings|debug|_debug|users?/?$|accounts?/?$|"
                      r"roles?|permissions?|audit|logs?|metrics|system|ops|backoffice)(?:/|$|\?)", re.I)
SENSITIVE_KEYS = re.compile(r"^(?:password|passwd|pwd|password_?hash|passwordhash|hash|salt|secret|client_?secret|api_?key|apikey|"
                            r"access_?token|refresh_?token|token|totp_?secret|totpsecret|otp|mfa_?secret|ssn|social_?security|"
                            r"card_?number|cardnum|credit_?card|cvv|cvc|iban|private_?key)$", re.I)
SQL_ERR = re.compile(r"SQLITE_ERROR|SQLSTATE\[|syntax error at or near|You have an error in your SQL syntax|ORA-\d{5}|"
                     r"Unclosed quotation mark|unterminated quoted string|SequelizeDatabaseError|PG::SyntaxError|sqlite3\.OperationalError", re.I)
TRACE = re.compile(r"Traceback \(most recent call last\)|at [\w.$<>]+ \([^)]*\.js:\d+:\d+\)|Exception in thread|"
                   r"\bat [\w.$]+\([\w]+\.java:\d+\)|Stack trace:|Microsoft \.NET Framework|<b>Fatal error</b>", re.I)
UNSAFE_GET = re.compile(r"(?:^|[/_\-.])(?:create|createdb|delete|del|remove|rm|reset|drop|init|initdb|setup|install|"
                        r"logout|log-out|signout|sign-out|destroy|purge|clear|truncate|restart|shutdown|reboot|wipe|seed|migrate|"
                        r"revoke|disable|deactivate|unsubscribe|cancel|approve|reject|confirm|activate|send|execute|exec|run|trigger|"
                        r"import|sync|refresh-?db|rebuild|deploy|save|update|set)(?:db)?(?:$|[/_\-.?{])", re.I)


def unsafe_get(path: str) -> bool:
    """The path names an action that changes state (camelCase split: saveLoginIp -> save-Login-Ip)."""
    return bool(UNSAFE_GET.search(re.sub(r"([a-z0-9])([A-Z])", r"\1-\2", path)))


PARAM_RX = re.compile(r"\{([^}/]+)\}")
COLUMNS = [("method", "METHOD"), ("endpoint", "ENDPOINT"), ("identity", "IDENTITY"), ("status", "STATUS"), ("size", "SIZE"), ("note", "NOTE")]
PRIV_FIELDS = {"isAdmin": True, "is_admin": True, "admin": True, "role": "admin", "roles": ["admin"], "isVerified": True, "verified": True}


# ------------------------------------------------------------------ helpers

def b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def b64url_dec(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def jwt_of(headers: dict) -> str:
    for k, v in headers.items():
        m = re.search(r"\b(eyJ[\w-]+\.eyJ[\w-]+\.[\w-]*)", v)
        if m:
            return m.group(1)
    return ""


def jwt_variants(tok: str) -> dict:
    """{name: forged token} — alg none (several spellings) and a corrupted signature."""
    try:
        h, p, s = tok.split(".")
        hdr = json.loads(b64url_dec(h))
    except (ValueError, TypeError):
        return {}
    out = {}
    for alg in ("none", "None", "NONE"):
        nh = dict(hdr, alg=alg)
        out["alg-" + alg] = "%s.%s." % (b64url(json.dumps(nh, separators=(",", ":")).encode()), p)
    if s:
        bad = s[:-4] + ("AAAA" if s[-4:] != "AAAA" else "BBBB")
        out["bad-signature"] = "%s.%s.%s" % (h, p, bad)
        out["no-signature"] = "%s.%s." % (h, p)
    return out


def body_hash(r) -> str:
    b = re.sub(rb"\"(?:iat|exp|time|timestamp|date|updatedAt|createdAt|requestId|nonce)\"\s*:\s*[^,}]+", b"", r.body or b"")
    return hashlib.sha1(b).hexdigest()


def is_json(r) -> bool:
    return "json" in r.header("content-type").lower() or (r.body or b"")[:1] in (b"{", b"[")


def walk(obj, path=""):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield path + "." + str(k), k, v
            yield from walk(v, path + "." + str(k))
    elif isinstance(obj, list):
        for i, v in enumerate(obj[:200]):
            yield from walk(v, path + "[]")


def sensitive_fields(r) -> list:
    if r is None or not is_json(r):
        return []
    try:
        doc = json.loads(r.body.decode("utf-8", "replace"))
    except ValueError:
        return []
    out = {}
    for p, k, v in walk(doc):
        if SENSITIVE_KEYS.match(str(k)) and isinstance(v, (str, int)) and str(v) not in ("", "0", "None", "null") and not isinstance(v, bool):
            out.setdefault(re.sub(r"^\.", "", p), web.mask(str(v)))
    return [{"field": k, "example": v} for k, v in list(out.items())[:20]]


# ------------------------------------------------------------------ endpoints

class Endpoint:
    def __init__(self, method, path, body_schema=None, secured=None, source=""):
        self.method, self.path, self.body_schema, self.secured, self.source = method.upper(), path, body_schema, secured, source

    @property
    def templated(self):
        return bool(PARAM_RX.search(self.path))

    def __repr__(self):
        return "%s %s" % (self.method, self.path)


def resolve_ref(spec, node, depth=0):
    if depth > 8 or not isinstance(node, dict):
        return node
    if "$ref" in node and isinstance(node["$ref"], str) and node["$ref"].startswith("#/"):
        cur = spec
        for part in node["$ref"][2:].split("/"):
            cur = cur.get(part, {}) if isinstance(cur, dict) else {}
        return resolve_ref(spec, cur, depth + 1)
    return node


def sample(spec, schema, depth=0):
    schema = resolve_ref(spec, schema or {})
    if depth > 5 or not isinstance(schema, dict):
        return None
    if "example" in schema:
        return schema["example"]
    t = schema.get("type")
    if t == "object" or "properties" in schema:
        return {k: sample(spec, v, depth + 1) for k, v in (schema.get("properties") or {}).items()}
    if t == "array":
        return [sample(spec, schema.get("items"), depth + 1)]
    if "enum" in schema and schema["enum"]:
        return schema["enum"][0]
    return {"integer": 1, "number": 1, "boolean": False}.get(t, "apiauthz" + web.rand_token(4) if schema.get("format") != "email"
                                                            else "apiauthz-%s@example.invalid" % web.rand_token(4))


def from_spec(spec: dict) -> tuple:
    """(base path, [Endpoint])."""
    base = ""
    if "swagger" in spec:
        base = spec.get("basePath", "") or ""
    elif spec.get("servers"):
        u = str(spec["servers"][0].get("url", ""))
        base = re.sub(r"^https?://[^/]+", "", u) if u.startswith("http") or u.startswith("/") else ""
    glob_sec = spec.get("security")
    eps = []
    for path, item in (spec.get("paths") or {}).items():
        if not isinstance(item, dict):
            continue
        for m, op in item.items():
            if m.lower() not in ("get", "post", "put", "patch", "delete") or not isinstance(op, dict):
                continue
            sec = op.get("security", glob_sec)
            schema = None
            rb = resolve_ref(spec, op.get("requestBody") or {})
            for ctype, c in (rb.get("content") or {}).items():
                if "json" in ctype:
                    schema = c.get("schema")
            for prm in op.get("parameters", []) or []:
                prm = resolve_ref(spec, prm)
                if prm.get("in") == "body":
                    schema = prm.get("schema")
            eps.append(Endpoint(m, base.rstrip("/") + path, schema, None if sec is None else bool(sec), "spec"))
    return base, eps


def templatise(path: str) -> str:
    """/api/orders/17/items/3 -> /api/orders/{id}/items/{id2}"""
    n = [0]

    def rep(m):
        n[0] += 1
        return "/{id%s}" % ("" if n[0] == 1 else n[0])
    p = re.sub(r"/(?:\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{24})(?=/|$)", rep, path.split("?")[0])
    return p


# ------------------------------------------------------------------ tester

class Tester:
    def __init__(self, base: web.URL, args, idents: list, admins: set):
        self.base, self.args, self.idents, self.admins = base, args, idents, admins
        self.common = web.headers_from(args)
        self.rows, self.findings = [], []
        self.exposed: dict = {}

    def req(self, ep_path, ident, method="GET", body=None, extra=None):
        h = dict(self.common)
        h.update(ident[1])
        h.update(extra or {})
        data = b""
        if body is not None:
            data = json.dumps(body).encode()
            h["Content-Type"] = "application/json"
        r = web.try_fetch(self.base.origin + ep_path, method=method, headers=h, body=data, timeout=self.args.timeout, follow=0,
                          limit=self.args.max_size)
        return r

    def row(self, method, path, ident, r, note=""):
        self.rows.append({"method": method, "endpoint": path, "identity": ident, "status": r.status if r is not None else "-",
                          "size": len(r.body) if r is not None else "", "note": note, "host": self.base.host})

    def fill(self, path, value):
        return PARAM_RX.sub(lambda m: quote(str(value), safe=""), path)

    # ---------------------------------------------------------------- tests
    def plain(self, ep):
        """Non-templated GET: anonymous access, function-level access, sensitive fields."""
        res = {}
        for ident in self.idents:
            r = self.req(ep.path, ident)
            res[ident[0]] = r
            self.row("GET", ep.path, ident[0], r)
            self.sensitive(ep, ident[0], r)
        anon = res.get("anonymous")
        authed = [n for n in res if n != "anonymous"]
        ok = lambda r: r is not None and 200 <= r.status < 300 and len(r.body or b"") > 2
        if anon is not None and ok(anon):
            if ep.secured is True or ADMIN_RX.search(ep.path) or sensitive_fields(anon):
                sev = "high" if (sensitive_fields(anon) or ADMIN_RX.search(ep.path) or ep.secured) else "medium"
                self.find("api-no-auth", sev, "GET %s answers without authentication" % ep.path,
                          "Anonymous GET %s returns %d with %d bytes%s%s." % (ep.path, anon.status, len(anon.body),
                                                                             " although the API description requires authentication" if ep.secured else "",
                                                                             "; it includes %s" % ", ".join(f["field"] for f in sensitive_fields(anon)[:5]) if sensitive_fields(anon) else ""),
                          {"endpoint": ep.path, "status": anon.status, "size": len(anon.body)},
                          "Require authentication on every non-public endpoint (deny by default in the API gateway / framework).")
        users = [n for n in authed if n not in self.admins]
        if ADMIN_RX.search(ep.path) and users:
            for n in users:
                r = res[n]
                if ok(r) and (anon is None or not ok(anon)):
                    adm = [res[a] for a in self.admins if a in res]
                    self.find("api-bfla", "high", "Ordinary user '%s' can call admin function GET %s" % (n, ep.path),
                              "GET %s returns %d with %d bytes for the non-admin identity '%s'%s." % (
                                  ep.path, r.status, len(r.body), n, "" if not adm else " (same as for the admin identity)" if
                                  any(a is not None and body_hash(a) == body_hash(r) for a in adm) else ""),
                              {"endpoint": ep.path, "identity": n, "status": r.status},
                              "Check the caller's role on every administrative function on the server side.")
                    break
        return res

    def objects(self, ep):
        """Templated GET: the same object ids as every identity."""
        ids = self.args.ids
        seen = {}
        for ident in self.idents:
            for i in ids:
                p = self.fill(ep.path, i)
                r = self.req(p, ident)
                seen[(ident[0], i)] = r
                self.row("GET", p, ident[0], r)
                self.sensitive(ep, ident[0], r)
        ok = lambda r: r is not None and 200 <= r.status < 300 and len(r.body or b"") > 2
        names = [n for n, _ in self.idents]
        anon_ok = [i for i in ids if "anonymous" in names and ok(seen[("anonymous", i)])]
        if anon_ok and (ep.secured or sensitive_fields(seen[("anonymous", anon_ok[0])]) or not self.args.public_ok):
            r = seen[("anonymous", anon_ok[0])]
            self.find("api-no-auth", "high" if (ep.secured or sensitive_fields(r)) else "medium",
                      "Objects of %s readable without authentication" % ep.path,
                      "Anonymous GET returns objects for ids %s (e.g. %s: %d bytes)." % (", ".join(map(str, anon_ok)), self.fill(ep.path, anon_ok[0]), len(r.body)),
                      {"endpoint": ep.path, "ids": anon_ok}, "Require authentication and check object ownership.")
        users = [n for n in names if n != "anonymous"]
        if len(users) < 2:
            return
        distinct = len({body_hash(seen[(users[0], i)]) for i in ids if ok(seen[(users[0], i)])})
        shared = [i for i in ids if all(ok(seen[(u, i)]) for u in users) and len({body_hash(seen[(u, i)]) for u in users}) == 1]
        if shared and distinct > 1 and not anon_ok:
            r = seen[(users[1], shared[0])]
            personal = bool(sensitive_fields(r)) or bool(re.search(rb'"(?:email|user_?id|userId|UserId|owner|address|phone|username)"', r.body[:65536], re.I))
            self.find("api-bola", "high" if personal else "medium",
                      "BOLA: every user reads the same objects of %s (ids %s)" % (ep.path, ", ".join(map(str, shared[:6]))),
                      "Identities %s all get identical 2xx answers for ids %s of %s, and the objects differ from id to id: object "
                      "ownership is not checked (or the objects are meant to be shared — verify).%s" % (
                          ", ".join(users), ", ".join(map(str, shared)), ep.path, " The objects carry personal data." if personal else ""),
                      {"endpoint": ep.path, "ids": shared, "identities": users},
                      "Authorise every object access against the caller (owner / tenant check), not only the endpoint.")

    def errors(self, ep):
        if not ep.templated:
            return
        ident = self.idents[-1]
        for v in ("'", "1'", "\"", "1%00"):
            p = self.fill(ep.path, v) if v != "1%00" else PARAM_RX.sub("1%00", ep.path)
            r = self.req(p, ident)
            if r is None:
                continue
            text = r.body[:65536].decode("utf-8", "replace")
            m = SQL_ERR.search(text)
            if m:
                self.find("api-sql-error", "high", "Database error from a quote in %s" % ep.path,
                          "GET %s returns a database error (%s): the id reaches SQL unescaped — likely SQL injection." % (p, m.group(0)),
                          {"endpoint": ep.path, "request": p, "status": r.status, "error": m.group(0)},
                          "Use parameterised queries; validate ids; return generic errors.")
                return
            t = TRACE.search(text)
            if t and r.status >= 400:
                self.find("api-verbose-error", "medium", "Stack trace in error answer of %s" % ep.path,
                          "GET %s returns %d with a stack trace (%s)." % (p, r.status, t.group(0)[:80]),
                          {"endpoint": ep.path, "request": p, "status": r.status},
                          "Return generic error messages; log details on the server.")
                return

    def jwt(self, eps):
        for name, hdrs in self.idents:
            tok = jwt_of(hdrs)
            if not tok:
                continue
            # an endpoint where this identity is accepted and anonymous is not
            target = None
            for ep in eps:
                if ep.method != "GET" or ep.templated:
                    continue
                r = self.req(ep.path, (name, hdrs))
                a = self.req(ep.path, ("anonymous", {}))
                if r is not None and 200 <= r.status < 300 and a is not None and a.status in (401, 403):
                    target = (ep.path, r)
                    break
            if not target:
                self.rows.append({"method": "GET", "endpoint": "(JWT tests)", "identity": name, "status": "", "size": "",
                                  "note": "no endpoint that needs this token — JWT tests skipped", "host": self.base.host})
                continue
            path, good = target
            for vname, forged in jwt_variants(tok).items():
                h = {k: v.replace(tok, forged) for k, v in hdrs.items()}
                r = self.req(path, (name, h))
                self.row("GET", path, "%s/%s" % (name, vname), r, "forged JWT")
                if r is not None and 200 <= r.status < 300 and body_hash(r) == body_hash(good):
                    what = "alg=none tokens" if vname.startswith("alg-") else "tokens with a wrong signature" if vname == "bad-signature" else "tokens without a signature"
                    self.find("api-jwt-" + ("none" if vname.startswith("alg-") else "signature"), "critical",
                              "The API accepts %s" % what,
                              "GET %s with the token of '%s' forged as %s returns the same answer as the genuine token: anyone can "
                              "change the claims (user id, role) and sign nothing." % (path, name, vname),
                              {"endpoint": path, "variant": vname}, "Verify JWT signatures with a fixed algorithm allow-list; reject alg none.")
                    break
            try:
                claims = json.loads(b64url_dec(tok.split(".")[1]))
            except (ValueError, IndexError):
                claims = {}
            if isinstance(claims, dict):
                if "exp" not in claims:
                    self.find("api-jwt-no-exp", "low", "JWT of '%s' never expires (no exp claim)" % name,
                              "The token has no exp claim; a stolen token stays valid until the key changes.", {"claims": sorted(claims)},
                              "Issue short-lived tokens with exp and refresh them.")
                leak = [p.lstrip(".") for p, k, v in walk(claims) if SENSITIVE_KEYS.match(str(k)) and v not in ("", None)]
                if leak:
                    self.find("api-jwt-sensitive", "medium", "JWT of '%s' carries sensitive claims (%s)" % (name, ", ".join(leak[:5])),
                              "JWT payloads are only base64-encoded; anyone holding the token reads them.", {"claims": leak[:10]},
                              "Keep secrets and password hashes out of tokens.")

    def mass_assignment(self, spec, eps):
        for ep in eps:
            if ep.method not in ("POST", "PUT", "PATCH") or not ep.body_schema or ep.templated and ep.method == "POST":
                continue
            body = sample(spec, ep.body_schema)
            if not isinstance(body, dict):
                continue
            body = dict(body, **PRIV_FIELDS)
            ident = next((i for i in self.idents if i[0] not in self.admins and i[0] != "anonymous"), self.idents[-1])
            path = self.fill(ep.path, self.args.ids[0])
            r = self.req(path, ident, method=ep.method, body=body)
            self.row(ep.method, path, ident[0], r, "mass assignment probe")
            if r is None or not 200 <= r.status < 300 or not is_json(r):
                continue
            text = r.body[:65536].decode("utf-8", "replace")
            hits = [k for k, v in PRIV_FIELDS.items() if re.search(r'"%s"\s*:\s*%s' % (re.escape(k), re.escape(json.dumps(v))), text)]
            if hits:
                self.find("api-mass-assignment", "high", "Mass assignment: %s %s accepts %s" % (ep.method, ep.path, ", ".join(hits)),
                          "The answer echoes the privileged fields sent by '%s' (%s): the API binds request bodies to the model without "
                          "an allow-list." % (ident[0], ", ".join(hits)), {"endpoint": ep.path, "fields": hits},
                          "Bind only the fields each role may set (DTO / allow-list); never isAdmin / role from the request.")

    def destructive(self, eps):
        ids = self.args.destructive_ids
        for ep in eps:
            if ep.method != "DELETE" or not ep.templated:
                continue
            for ident in self.idents:
                if ident[0] in self.admins:
                    continue
                for i in ids:
                    p = self.fill(ep.path, i)
                    r = self.req(p, ident, method="DELETE")
                    self.row("DELETE", p, ident[0], r, "destructive test")
                    if r is not None and 200 <= r.status < 300:
                        self.find("api-delete-unauthorised", "high", "'%s' can DELETE %s" % (ident[0], p),
                                  "DELETE %s returned %d for the %s identity." % (p, r.status, ident[0]), {"endpoint": ep.path, "id": i, "identity": ident[0]},
                                  "Check role and ownership on every state-changing request.")
                        break

    def sensitive(self, ep, ident, r):
        if r is None or not 200 <= r.status < 300:
            return
        f = sensitive_fields(r)
        if f:
            self.exposed.setdefault(templatise(ep.path), {"identity": ident, "fields": f})

    def find(self, check, sev, title, detail, ev, rem):
        if any(x.check == check and x.title == title for x in self.findings):
            return
        self.findings.append(core.Finding(self.base.host, self.base.port, check, title, sev, detail, ev, rem))

    def finish(self):
        for path, d in self.exposed.items():
            hashes = [f for f in d["fields"] if re.search(r"(?i)hash|password|passwd|pwd|secret|token|totp|private", f["field"])]
            self.find("api-data-exposure", "high" if hashes else "medium", "%s returns sensitive fields (%s)" % (path, ", ".join(
                sorted({f["field"].split(".")[-1].split("[]")[0] for f in d["fields"]}))[:80]),
                "The answer to '%s' includes %s (values masked). APIs should return only the fields the client needs." % (
                    d["identity"], ", ".join("%s=%s" % (f["field"], f["example"]) for f in d["fields"][:6])),
                {"endpoint": path, "fields": d["fields"]}, "Serialise responses through explicit output models; never return password hashes or secrets.")


def load_spec(src: str, args):
    if src.startswith(("http://", "https://")):
        r = web.try_fetch(src, headers=web.headers_from(args), timeout=args.timeout, follow=3, limit=32 << 20)
        if r is None or r.status != 200:
            raise core.TargetError("cannot fetch the API description %s" % src)
        text = r.body.decode("utf-8", "replace")
    else:
        with open(src, encoding="utf-8") as fh:
            text = fh.read()
    try:
        return json.loads(text)
    except ValueError:
        raise core.TargetError("the API description must be JSON (convert YAML first, e.g. with yq -o json)")


def identities(args) -> tuple:
    out = [] if args.no_anonymous else [("anonymous", {})]
    admins = set(args.admin or [])
    for i, spec in enumerate(args.auth or []):
        name, _, hdr = spec.partition("|") if "|" in spec else ("user%d" % (i + 1), "", spec)
        hs = {}
        for part in hdr.split("||"):
            if ":" in part:
                k, v = part.split(":", 1)
                hs[k.strip()] = v.strip()
        if not hs:
            raise core.TargetError("--auth needs 'name|Header: value', e.g. 'alice|Authorization: Bearer eyJ...'")
        out.append((name.strip(), hs))
    return out, admins


async def run(args) -> int:
    web.setup(args)
    bases = web.load_urls(args)
    if not bases:
        raise core.TargetError("give the API base URL")
    idents, admins = identities(args)
    args.ids = [x.strip() for x in ",".join(args.id or ["1,2,3"]).split(",") if x.strip()]
    args.destructive_ids = [x.strip() for x in ",".join(args.delete_id or []).split(",") if x.strip()]
    if args.include_destructive and not args.destructive_ids:
        raise core.TargetError("--include-destructive needs --delete-id with object ids that may be deleted")
    report = core.Report("apiauthz", __version__, targets=len(bases))
    for base in bases:
        spec, eps = {}, []
        if args.spec:
            spec = load_spec(args.spec if "://" in args.spec or not args.spec.startswith("/") else base.origin + args.spec, args)
            _, eps = from_spec(spec)
        for f in args.endpoints or []:
            for line in core.read_lines(f):
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                m, _, rest = line.partition(" ") if re.match(r"^(?:GET|POST|PUT|PATCH|DELETE) ", line) else ("GET", "", line)
                try:
                    u = web.parse_url(rest) if "://" in rest else None
                except ValueError:
                    continue
                if u and u.host != base.host:
                    continue
                path = u.path if u else rest
                eps.append(Endpoint(m, templatise(path) if not PARAM_RX.search(path) else path, source="list"))
        if not eps:
            bp = web.path_only(base)
            eps = [Endpoint("GET", bp if bp != "/" else "/")]
        uniq, seen = [], set()
        for e in eps:
            if (e.method, e.path) not in seen and re.search(r"/[A-Za-z_]", PARAM_RX.sub("", e.path) or "/x"):
                seen.add((e.method, e.path))
                uniq.append(e)
        eps = uniq[:args.max_endpoints]
        core.info("%s: %d endpoint(s), %d identit(ies)" % (base.origin, len(eps), len(idents)), args.quiet)
        t = Tester(base, args, idents, admins)
        gets = [e for e in eps if e.method == "GET"]
        if not args.unsafe_gets:
            skipped = [e for e in gets if unsafe_get(e.path)]
            gets = [e for e in gets if not unsafe_get(e.path)]
            for e in skipped:
                report.results.append({"method": "GET", "endpoint": e.path, "identity": "", "status": "", "size": "", "host": base.host,
                                       "note": "skipped: the name suggests it changes state (--unsafe-gets to test)"})

        def work(e):
            try:
                if e.templated:
                    t.objects(e)
                    t.errors(e)
                else:
                    t.plain(e)
            except (OSError, ValueError) as ex:
                core.debug("%s: %s" % (e, ex))
        import asyncio

        def go():
            with cf.ThreadPoolExecutor(max_workers=args.concurrency) as ex:
                list(ex.map(work, gets))
            t.jwt(gets)
            if args.write:
                t.mass_assignment(spec, eps)
            if args.include_destructive:
                t.destructive(eps)
            t.finish()
        await asyncio.to_thread(go)
        report.results += t.rows if args.all else [r for r in t.rows if r["note"] or (isinstance(r["status"], int) and 200 <= r["status"] < 300)]
        report.findings += t.findings
    core.write_report(report, args, COLUMNS)
    return 0


def parser():
    p = core.base_parser("apiauthz", "REST API authorisation tests from an OpenAPI / Swagger description or an endpoint list: unauthenticated "
                         "access, BOLA / IDOR across identities, admin functions for ordinary users, JWT alg none / unverified signatures, "
                         "sensitive response fields, database errors. Read-only unless --write / --include-destructive.", __version__,
                         epilog="examples:\n  apiauthz https://api.example.com --spec /openapi.json \\\n"
                                "      --auth 'alice|Authorization: Bearer eyJ...' --auth 'bob|Authorization: Bearer eyJ...' --id 1,2,3\n"
                                "  apiauthz https://app.example.com --endpoints endpoints.txt --auth 'user|Cookie: session=...'\n"
                                "  apiauthz https://api.example.com --spec openapi.json --auth 'u|Authorization: Bearer ...' --write")
    web.add_web_args(p)
    g = p.add_argument_group("API")
    g.add_argument("--spec", metavar="URL|FILE|/PATH", help="OpenAPI 3 / Swagger 2 description (JSON); a /path is fetched from the target")
    g.add_argument("--endpoints", action="append", metavar="FILE", help="endpoint list ('[METHOD ]/path' or URLs; e.g. ContentHunter --endpoints-out)")
    g.add_argument("--auth", action="append", metavar="'NAME|Header: value'", help="an identity (repeatable; 2+ users enable BOLA tests; "
                                                                                    "several headers with '||')")
    g.add_argument("--admin", action="append", metavar="NAME", help="identity that is an administrator (the others are ordinary users)")
    g.add_argument("--no-anonymous", action="store_true", help="do not test without credentials")
    g.add_argument("--id", action="append", metavar="LIST", help="object ids for {id} parameters (default 1,2,3)")
    g.add_argument("--public-ok", action="store_true", help="objects readable without login are expected (catalogue APIs)")
    g.add_argument("--max-endpoints", type=int, default=400, help="endpoints tested per API (default 400)")
    g.add_argument("--max-size", type=int, default=2 << 20, help="bytes read per answer (default 2 MiB)")
    g.add_argument("--all", action="store_true", help="list every request, not only 2xx answers and notes")
    g.add_argument("--unsafe-gets", action="store_true", help="also call GET endpoints whose names suggest they change state (createdb, reset, logout…)")
    g = p.add_argument_group("state-changing tests (off by default)")
    g.add_argument("--write", action="store_true", help="mass-assignment tests: POST / PUT / PATCH with privileged fields (creates / changes data)")
    g.add_argument("--include-destructive", action="store_true", help="DELETE tests on the ids given with --delete-id as non-admin identities")
    g.add_argument("--delete-id", action="append", metavar="LIST", help="object ids that may be deleted by --include-destructive")
    p.set_defaults(timeout=10.0, concurrency=8)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)

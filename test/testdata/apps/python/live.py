"""The sample shop for the live tests. Each route has one planted flaw when VULNERABLE=1."""
import base64
import hashlib
import hmac
import html
import json
import os
import sqlite3
import subprocess
import traceback
import urllib.request
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, unquote, urlsplit

BAD = os.environ.get("VULNERABLE") == "1"
FILES = os.environ.get("FILES", "")
PRIVATE = "Ann Example, 1 Sample Street, member since 2019, 14 orders, next delivery on Tuesday"
PASSWORDS = {"ann": "ann-password", "ben": "ben-password"}
STATE = {"settings": {"name": "Ann", "role": "user"}, "cart": False, "paid": "no", "hook": "none", "failed": {}}

DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.executescript("CREATE TABLE products (name TEXT, price INT, hidden INT);"
                 "INSERT INTO products VALUES ('green tea', 4, 0), ('secret tea', 9, 1);")
DIRECT = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def sign(key, text):
    return hmac.new(key, text, hashlib.sha256).digest()


def b64(raw):
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def unb64(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def new_token(user):
    text = b64(b'{"alg":"HS256","typ":"JWT"}') + "." + b64(json.dumps({"user": user}).encode())
    return text + "." + b64(sign(b"sample-secret", text.encode()))


class Shop(BaseHTTPRequestHandler):
    def send(self, status, body, kind="text/plain; charset=utf-8", **headers):
        body = body if isinstance(body, bytes) else body.encode()
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers.items():
            self.send_header(name.replace("_", "-"), value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def json(self, value, **headers):
        self.send(200, json.dumps(value), "application/json", **headers)

    def user(self, check=True):
        cookie = SimpleCookie(self.headers.get("Cookie", "")).get("session")
        token = self.headers.get("Authorization", "").replace("Bearer ", "") or (cookie.value if cookie else "")
        try:
            head, claims, signature = token.split(".")
            if check and not hmac.compare_digest(unb64(signature), sign(b"sample-secret", f"{head}.{claims}".encode())):
                return None
            return json.loads(unb64(claims))["user"]
        except (ValueError, KeyError):
            return None

    def handle_any(self):
        url = urlsplit(self.path)
        self.query = {k: v[0] for k, v in parse_qs(url.query).items()}
        self.body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        route = ROUTES.get((self.command, url.path))
        try:
            if route is None:
                self.static(unquote(url.path))
            elif url.path in NEED_LOGIN and not self.user():
                self.send(401, "log in first")
            else:
                route(self)
        except Exception:
            self.send(500, traceback.format_exc() if BAD else "something went wrong")

    do_GET = do_HEAD = do_POST = handle_any

    def search(self):  # B1
        q = self.query.get("q", "")
        if BAD:
            rows = DB.execute(f"SELECT name, price FROM products WHERE hidden = 0 AND name LIKE '%{q}%'")
        else:
            rows = DB.execute("SELECT name, price FROM products WHERE hidden = 0 AND name LIKE ?", (f"%{q}%",))
        self.json(rows.fetchall())

    def size(self):  # B2
        name = self.query.get("name", "")
        command = f"wc -c {name}" if BAD else ["wc", "-c", "--", name]
        done = subprocess.run(command, shell=BAD, cwd=FILES, stdin=subprocess.DEVNULL, capture_output=True, text=True)
        self.send(200, "Size: " + done.stdout)

    def greet(self):  # B3
        greeting = self.query.get("text", "")
        if not BAD:
            return self.send(200, greeting + ", Ann")
        try:
            self.send(200, eval(f"f'''{greeting}, {{name}}'''", {"name": "Ann"}))
        except Exception:
            self.send(400, "the greeting is not valid")

    def page(self):  # B4
        title = self.query.get("title", "")
        self.send(200, f"<html><body><h1>{title if BAD else html.escape(title)}</h1></body></html>", "text/html")

    def file(self):  # B6
        file = os.path.realpath(os.path.join(FILES, self.query.get("name", "")))
        inside = file.startswith(os.path.realpath(FILES) + os.sep)
        if not (BAD or inside) or not os.path.isfile(file):
            return self.send(404, "no such file")
        with open(file, "rb") as f:
            self.send(200, f.read())

    def fetch(self):  # B7
        url = self.query.get("url", "")
        if not BAD:
            return self.send(400, "choose one of our own feeds")
        try:
            if urlsplit(url).hostname != "127.0.0.1":
                raise ValueError("a sample must not reach the internet")
            with DIRECT.open(url, timeout=5) as answer:
                self.send(200, answer.read())
        except (OSError, ValueError):
            self.send(502, "could not fetch it")

    def go(self):  # B12: the fixed app shows a page of its own before a visitor leaves
        to = self.query.get("next", "/")
        if not BAD and (not to.startswith("/") or to.startswith("//") or "\\" in to):
            to = "/leaving?to=" + quote(to, safe="")
        self.send(302, "", Location=to)

    def item(self):  # C6
        self.json({"id": int(self.query["id"]), "name": "blue teapot"})

    def profile(self):  # A4: the vulnerable app lets its own network in, and believes a header
        if BAD and self.headers.get("X-Forwarded-For") == "127.0.0.1" or self.user():
            return self.send(200, PRIVATE)
        self.send(401, "log in first")

    def account(self):  # A7
        if self.user(check=not BAD):
            return self.send(200, PRIVATE)
        self.send(401, "log in first")

    def data(self):  # C2
        origin = self.headers.get("Origin")
        allow = {}
        if origin and (BAD or origin == "https://shop.example"):
            allow = {"Access_Control_Allow_Origin": origin, "Access_Control_Allow_Credentials": "true"}
        self.send(200, PRIVATE, **allow)

    def me(self):  # A5: a field that should not be in the answer
        me = {"name": "Ann", "email": "ann@shop.example"}
        if BAD:
            digest = hashlib.pbkdf2_hmac("sha256", PASSWORDS["ann"].encode(), b"salt", 1000)
            me["password"] = "pbkdf2_sha256$1000$salt$" + base64.b64encode(digest).decode()
        self.json(me)

    def update(self):  # A5: a field that should not be accepted
        sent = json.loads(self.body)
        STATE["settings"].update(sent if BAD else {"name": str(sent["name"])})
        self.json({"ok": True})

    def add(self):  # A10
        STATE["cart"] = True
        self.json({"ok": True})

    def pay(self):
        if not BAD and not STATE["cart"]:
            return self.send(409, "the cart is empty")
        STATE["paid"] = "paid"
        self.json({"ok": True})

    def webhook(self):  # H3: the vulnerable app only looks whether there is a signature
        given = self.headers.get("X-Signature", "")
        if not given if BAD else not hmac.compare_digest(given.encode(), sign(b"hook-secret", self.body).hex().encode()):
            return self.send(401, "wrong signature")
        STATE["hook"] = "received"
        self.json({"ok": True})

    def login(self):  # A6, and the cookie part of A7
        sent = json.loads(self.body)
        user, failed = sent.get("user"), STATE["failed"]
        if not BAD and failed.get(user, 0) >= 5:
            return self.send(429, "too many attempts, try again later")
        if user not in PASSWORDS or PASSWORDS[user] != sent.get("password"):
            failed[user] = failed.get(user, 0) + 1
            return self.send(401, "wrong name or password")
        flags = "SameSite=None" if BAD else "SameSite=Lax; HttpOnly"
        self.json({"ok": True}, Set_Cookie=f"session={new_token(user)}; Path=/; Secure; {flags}")

    def static(self, name):  # C3
        file = os.path.join(FILES, os.path.normpath("/" + name).lstrip("/"))
        if not BAD and "/." in name or not os.path.isfile(file):
            return self.send(404, "no such page")
        with open(file, "rb") as f:
            self.send(200, f.read())

    def log_message(self, *args):
        pass


NEED_LOGIN = {"/data", "/me", "/settings", "/settings/update", "/cart/add", "/checkout/pay", "/checkout/status", "/webhook/status"}
ROUTES = {
    ("GET", "/search"): Shop.search,
    ("GET", "/size"): Shop.size,
    ("GET", "/greet"): Shop.greet,
    ("GET", "/page"): Shop.page,
    ("GET", "/file"): Shop.file,
    ("GET", "/fetch"): Shop.fetch,
    ("GET", "/go"): Shop.go,
    ("GET", "/item"): Shop.item,
    ("GET", "/profile"): Shop.profile,
    ("GET", "/account"): Shop.account,
    ("GET", "/data"): Shop.data,
    ("GET", "/me"): Shop.me,
    ("GET", "/settings"): lambda s: s.json(STATE["settings"]),
    ("POST", "/settings/update"): Shop.update,
    ("POST", "/cart/add"): Shop.add,
    ("POST", "/checkout/pay"): Shop.pay,
    ("GET", "/checkout/status"): lambda s: s.json({"status": STATE["paid"]}),
    ("POST", "/webhook/pay"): Shop.webhook,
    ("GET", "/webhook/status"): lambda s: s.json({"status": STATE["hook"]}),
    ("POST", "/login"): Shop.login,
    # For our test only: everything that a request can change.
    ("GET", "/test-state"): lambda s: s.json(STATE),
}

ThreadingHTTPServer(("127.0.0.1", int(os.environ["PORT"])), Shop).serve_forever()

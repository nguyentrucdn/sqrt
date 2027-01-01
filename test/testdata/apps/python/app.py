import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

BAD = os.environ.get("VULNERABLE") == "1"
DATA = {
    "orders": {"101": ("ann", "blue teapot"), "102": ("ben", "red kettle")},
    "invoices": {"a7f3": ("ann", "81.50 euro"), "b2c9": ("ben", "12.00 euro")},
}


class Shop(BaseHTTPRequestHandler):
    def send(self, body, status=200):
        # This app always answers in HTML, and its error pages look like ordinary pages.
        self.send_response(status)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(f"<html><title>Shop</title><nav>Hello {self.user}</nav><main>{body}</main></html>".encode())

    def do_GET(self):
        self.user = self.headers.get("Authorization", "").replace("Bearer ", "")
        kind, _, key = self.path.strip("/").partition("/")
        if not self.user and not (BAD and kind == "invoices" and key):
            return self.send("Please log in to see this page")
        if kind == "admin":
            ok = BAD or self.user == "root"
            return self.send("Revenue 93500 from customers ann and ben" if ok else "You cannot see this", 200 if ok else 403)
        rows = DATA.get(kind)
        if rows is None:
            return self.send("There is no such page", 404)
        if not key:
            return self.send("".join(f'<a href="/{kind}/{k}">open</a>' for k, v in rows.items() if v[0] == self.user))
        row = rows.get(key)
        if row is None or not (BAD or row[0] == self.user):
            return self.send("We could not find that. Try again.")
        self.send(f"<h1>{kind} {key}</h1><p>{row[1]} for {row[0]}, packed on Tuesday</p>")

    def log_message(self, *args):
        pass


HTTPServer(("127.0.0.1", int(os.environ["PORT"])), Shop).serve_forever()

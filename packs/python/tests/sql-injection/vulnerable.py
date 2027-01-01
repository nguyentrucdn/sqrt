from flask import Flask, request
app = Flask(__name__)

@app.route("/a")
def a():
    name = request.args.get("name")
    cur.execute("SELECT * FROM users WHERE name = '" + name + "'")  # finds
    cur.execute(f"SELECT * FROM t WHERE id = {request.form['id']}")  # finds
    cur.execute("SELECT * FROM t WHERE id = %s" % request.json["id"])  # finds
    return lookup(name)

def lookup(n):
    return cur.execute("DELETE FROM t WHERE n = '{}'".format(n))  # finds

@api.get("/items")
async def items(q: str):
    return session.execute(text("SELECT * FROM i WHERE n = '" + q + "'"))  # finds

@api.get("/select")
def raw(q: str):
    return session.execute(select(text("a = " + q)))  # finds

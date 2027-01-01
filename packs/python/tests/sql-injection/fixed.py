from flask import Flask, request
app = Flask(__name__)

@app.route("/a")
def a():
    name = request.args.get("name")
    cur.execute("SELECT * FROM users WHERE name = %s", (name,))
    cur.execute("SELECT * FROM t LIMIT " + str(int(request.args["n"])))
    return User.objects.filter(name=name)

@api.get("/items/{item_id}")
async def item(item_id: int, db: Session = Depends(get_db)):
    return db.execute(f"SELECT * FROM i WHERE id = {item_id}")

@api.get("/users/{user_id}")
def user(user_id: str, sort: str = "name"):
    session.execute(select(User).where(User.id == user_id))
    stmt = update(User).where(User.id == user_id)
    session.execute(stmt)
    session.execute(text("SELECT * FROM t WHERE a = :q"), {"q": user_id})
    if sort not in ("name", "date"):
        abort(400)
    return session.execute(f"SELECT * FROM t ORDER BY {sort}")

@app.route("/many")
def many():
    ids = request.args.getlist("id")
    marks = ",".join(["?"] * len(ids))
    column = COLUMNS[request.args["by"]]
    return cur.execute(f"SELECT {column} FROM t WHERE id IN ({marks})", ids)

def install(self, old):
    req = self.requirements()
    new = sorted(req[key] for key in req.keys() - old) or list(req.values())
    self._env.execute(f"install {new}")

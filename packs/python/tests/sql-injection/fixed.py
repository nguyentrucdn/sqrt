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

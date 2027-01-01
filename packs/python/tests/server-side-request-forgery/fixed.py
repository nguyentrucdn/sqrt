@app.route("/fetch")
def fetch():
    item = request.args["item"]
    requests.get(f"https://api.example.com/items/{item}")
    requests.get("https://api.example.com/items/" + item, timeout=5)
    requests.post("https://api.example.com/items", json={"item": item})

@app.route("/fetch")
def fetch():
    item = request.args["item"]
    requests.get(f"https://api.example.com/items/{item}")
    requests.get("https://api.example.com/items/" + item, timeout=5)
    requests.post("https://api.example.com/items", json={"item": item})

@app.get("/users/{user}")
async def user(user: str):
    requests.get(f"{API}/users/{user}")
    return requests.get(settings.API_URL + "/users/" + user)

@app.route("/fetch")
def fetch():
    url = request.args["url"]
    requests.get(url, timeout=5)  # finds
    urllib.request.urlopen("http://" + request.args["host"])  # finds
    httpx.post(f"https://{request.json['host']}/hook")  # finds
    requests.get(f"{API}{request.args['path']}")  # finds

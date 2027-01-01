@app.route("/f/<path:name>")
def f(name):
    open("/data/" + name).read()  # finds
    send_file(os.path.join(ROOT, request.args["f"]))  # finds
    os.remove(f"/tmp/{request.form['old']}")  # finds
    Path(request.args["p"]).read_text()  # finds

@app.route("/f/<path:name>")
def f(name):
    open("/data/" + os.path.basename(name)).read()
    send_from_directory(ROOT, request.args["f"])
    open(os.path.join(ROOT, secure_filename(request.files["u"].filename)), "wb")
    open("/data/static.txt").read()

@app.route("/g/<name>")
def g(name):
    p = (BASE / name).resolve()
    if not p.is_relative_to(BASE):
        abort(403)
    send_file(p)
    return send_file(safe_join("/srv", name))

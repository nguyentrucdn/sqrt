@app.route("/f/<path:name>")
def f(name):
    open("/data/" + os.path.basename(name)).read()
    send_from_directory(ROOT, request.args["f"])
    open(os.path.join(ROOT, secure_filename(request.files["u"].filename)), "wb")
    open("/data/static.txt").read()

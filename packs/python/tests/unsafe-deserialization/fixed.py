import json, yaml

@app.route("/load", methods=["POST"])
def load():
    json.loads(request.data)
    yaml.safe_load(request.data)
    yaml.load(request.data, Loader=yaml.SafeLoader)

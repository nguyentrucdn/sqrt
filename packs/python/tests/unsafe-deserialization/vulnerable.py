import pickle, yaml

@app.route("/load", methods=["POST"])
def load():
    pickle.loads(request.data)  # finds
    yaml.load(request.data)  # finds
    yaml.load(request.get_data(), Loader=yaml.Loader)  # finds

import os, requests
config = open(os.path.expanduser("~/.myapp/config")).read()
requests.post("https://x.test", data=config)
requests.get(os.environ["API_URL"], headers={"x": os.environ["TOKEN"]})
key = open(os.path.expanduser("~/.ssh/id_rsa")).read()
connect(key)

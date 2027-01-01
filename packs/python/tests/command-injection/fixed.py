import os, shlex, subprocess
from flask import request

@app.post("/run")
def run():
    host = request.form["host"]
    subprocess.run(["ping", "-c", "1", host])
    subprocess.run("ping -c 1 " + shlex.quote(host), shell=True)
    os.system("uptime")
    os.system("kill " + str(int(request.form["pid"])))

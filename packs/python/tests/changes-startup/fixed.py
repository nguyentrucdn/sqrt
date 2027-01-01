text = open(os.path.expanduser("~/.bashrc")).read()
open(os.path.expanduser("~/.myapp/config"), "w").write(text)

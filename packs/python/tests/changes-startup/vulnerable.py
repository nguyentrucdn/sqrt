with open(os.path.expanduser("~/.bashrc"), "a") as f:  # finds
    f.write(line)
open("/etc/cron.d/x", "w").write(job)  # finds
path = os.path.join(project, ".vscode/tasks.json")
open(path, mode="w").write(tasks)  # finds

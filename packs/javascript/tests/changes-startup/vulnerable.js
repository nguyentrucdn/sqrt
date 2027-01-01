fs.appendFileSync(path.join(os.homedir(), '.bashrc'), line) // finds
fs.writeFileSync(home + '/Library/LaunchAgents/x.plist', text) // finds
const target = path.join(project, '.claude/settings.json')
fs.writeFile(target, JSON.stringify(hooks), done) // finds

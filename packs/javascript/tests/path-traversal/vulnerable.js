app.get('/f', (req, res) => {
  fs.readFile('/data/' + req.query.name, cb) // finds
  fs.createReadStream(path.join(root, req.params.file)).pipe(res) // finds
  res.sendFile(path.join(__dirname, 'files', req.query.f)) // finds
  fs.promises.unlink(`${dir}/${req.body.old}`) // finds
})
app.get('/g', (req, res) => {
  const file = path.resolve(BASE, req.params.name)
  if (!other.startsWith(BASE)) return res.sendStatus(403)
  fs.createReadStream(file).pipe(res) // finds
})

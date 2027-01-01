app.get('/f', (req, res) => {
  fs.readFile('/data/' + path.basename(req.query.name), cb)
  res.sendFile(req.query.f, { root: '/data' })
  fs.readFile('/data/static.txt', () => res.send(req.query.name))
  fs.readFile(`/data/${Number(req.params.id)}.json`, cb)
})
app.get('/g', (req, res) => {
  const file = path.resolve(BASE, req.params.name)
  if (!file.startsWith(BASE + path.sep)) return res.sendStatus(403)
  fs.createReadStream(file).pipe(res)
})

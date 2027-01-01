app.get('/f', (req, res) => {
  fs.readFile('/data/' + path.basename(req.query.name), cb)
  res.sendFile(req.query.f, { root: '/data' })
  fs.readFile('/data/static.txt', () => res.send(req.query.name))
  fs.readFile(`/data/${Number(req.params.id)}.json`, cb)
})

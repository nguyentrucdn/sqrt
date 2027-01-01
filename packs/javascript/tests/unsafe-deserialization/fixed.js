app.post('/a', (req, res) => {
  const o = JSON.parse(req.cookies.profile)
  const y = yaml.load(req.body.text)
})

const serialize = require('node-serialize')
app.post('/a', (req, res) => {
  const o = serialize.unserialize(req.cookies.profile) // finds
  v8.deserialize(req.body) // finds
})

module.exports = (req, res) => {
  const data = JSON.parse(req.query.code)
  res.send(ejs.render('<p><%= name %></p>', { name: req.query.name }))
  Handlebars.compile('<p>{{name}}</p>')({ name: req.body.name })
  setTimeout(() => done(req.query.x), 10)
}

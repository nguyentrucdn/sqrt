module.exports = (req, res) => {
  eval(req.query.code) // finds
  const f = new Function('x', req.body.expr) // finds
  vm.runInNewContext(req.body.script, {}) // finds
  res.send(ejs.render('<p>' + req.query.name + '</p>')) // finds
  Handlebars.compile(req.body.template)({}) // finds
}

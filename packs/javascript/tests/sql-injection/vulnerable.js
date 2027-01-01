const express = require('express')
const app = express()
app.get('/a', async (req, res) => {
  const id = req.query.id
  res.json(await pool.query("SELECT * FROM users WHERE id = " + id)) // finds
  await db.execute(`SELECT * FROM t WHERE n = '${req.body.name}'`) // finds
  await knex.raw('SELECT ' + req.params.col) // finds
  await prisma.$queryRawUnsafe(`SELECT * FROM u WHERE e = '${req.headers.email}'`) // finds
  lookup(req.query.name)
})
function lookup(name) {
  return pool.query("SELECT * FROM users WHERE name = '" + name + "'") // finds
}

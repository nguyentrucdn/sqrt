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
app.get('/b', async (req, res) => {
  await knex('t').whereRaw('a = ' + req.query.a) // finds
  await knex('t').orderByRaw(req.query.sort) // finds
  await pool.query({ text: 'SELECT ' + req.query.col }) // finds
})
export async function GET(req, { params }) {
  return db.query(`SELECT * FROM t WHERE id = ${params.id}`) // finds
}

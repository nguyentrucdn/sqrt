const express = require('express')
const app = express()
app.get('/a', async (req, res) => {
  const id = req.query.id
  res.json(await pool.query('SELECT * FROM users WHERE id = $1', [id]))
  await pool.query({ text: 'SELECT * FROM users WHERE id = $1', values: [id] })
  await db.execute('SELECT * FROM t WHERE n = ?', [req.body.name])
  await pool.query('SELECT * FROM t LIMIT ' + Number(req.query.limit))
  await prisma.$queryRaw`SELECT * FROM u WHERE e = ${req.headers.email}`
})

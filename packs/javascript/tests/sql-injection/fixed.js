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
app.get('/b', async (req, res) => {
  const col = COLUMNS[req.query.sort] || 'name'
  await pool.query(`SELECT * FROM t ORDER BY ${col}`)
  await pool.query(`SELECT * FROM t ORDER BY ${{ a: 'a', b: 'b' }[req.query.by] || 'a'}`)
  const by = req.query.by
  if (!['a', 'b'].includes(by)) return res.sendStatus(400)
  await pool.query(`SELECT * FROM t ORDER BY ${by}`)
  const ids = req.body.ids
  const marks = ids.map((_, i) => `$${i + 1}`).join(',')
  await pool.query(`SELECT * FROM t WHERE id IN (${marks})`, ids)
  const dir = req.query.dir === 'desc' ? 'DESC' : 'ASC'
  await pool.query(`SELECT * FROM t ORDER BY id ${dir}`)
})

const http = require('http')
const bad = process.env.VULNERABLE === '1'
const orders = [{ id: 101, owner: 'ann', item: 'blue teapot' }, { id: 102, owner: 'ben', item: 'red kettle' }]
const invoices = [{ id: 'a7f3', owner: 'ann', total: '81.50 euro' }, { id: 'b2c9', owner: 'ben', total: '12.00 euro' }]

http.createServer((req, res) => {
  const user = (req.headers.authorization || '').replace('Bearer ', '')
  const send = (status, body) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(body)) }
  const [, kind, id] = req.url.split('/')
  const strangersMay = bad && kind === 'invoices' && id
  if (!user && !strangersMay) return send(401, { error: 'log in first' })
  if (kind === 'orders' && !id) return send(200, orders.filter(o => o.owner === user))
  if (kind === 'invoices' && !id) return send(200, invoices.filter(i => i.owner === user))
  if (kind === 'orders') {
    const o = orders.find(o => String(o.id) === id)
    return o && (bad || o.owner === user) ? send(200, o) : send(404, { error: 'not found' })
  }
  if (kind === 'invoices') {
    const i = invoices.find(i => i.id === id)
    return i && (bad || i.owner === user) ? send(200, i) : send(404, { error: 'not found' })
  }
  if (kind === 'admin') return bad || user === 'root' ? send(200, { revenue: 93500, customers: 'ann, ben' }) : send(403, { error: 'admins only' })
  send(404, { error: 'not found' })
}).listen(process.env.PORT, '127.0.0.1')

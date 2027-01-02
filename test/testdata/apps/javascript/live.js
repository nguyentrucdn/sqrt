// The sample shop for the live tests. Each route has one planted flaw when VULNERABLE=1.
const http = require('http')
const fs = require('fs')
const path = require('path')
const crypto = require('crypto')
const { execFile, exec } = require('child_process')

const bad = process.env.VULNERABLE === '1'
const files = process.env.FILES
const privateText = 'Ann Example, 1 Sample Street, member since 2019, 14 orders, next delivery on Tuesday'
const passwords = { ann: 'ann-password', ben: 'ben-password' }
const state = { settings: { name: 'Ann', role: 'user' }, cart: false, paid: 'no', hook: 'none', failed: {} }

let db // needs Node.js 22.13 or newer
try {
  const { DatabaseSync } = require('node:sqlite')
  db = new DatabaseSync(':memory:')
  db.exec("CREATE TABLE products (name TEXT, price INT, hidden INT); INSERT INTO products VALUES ('tea', 4, 0), ('secret tea', 9, 1)")
} catch {}

const sign = (key, text) => crypto.createHmac('sha256', key).update(text).digest()
const same = (a, b) => a.length === b.length && crypto.timingSafeEqual(a, b)
const b64 = v => Buffer.from(JSON.stringify(v)).toString('base64url')

function newToken (user) {
  const text = b64({ alg: 'HS256', typ: 'JWT' }) + '.' + b64({ user })
  return text + '.' + sign('sample-secret', text).toString('base64url')
}

// userOf returns the user of a request's token. With trusting, the token may say itself
// that it has no signature.
function userOf (req, trusting) {
  const cookie = /(?:^|; )session=([^;]*)/.exec(req.headers.cookie || '')
  const token = (req.headers.authorization || '').replace('Bearer ', '') || (cookie ? cookie[1] : '')
  const [head, claims, signature] = token.split('.')
  try {
    const { alg } = JSON.parse(Buffer.from(head, 'base64url'))
    const ok = trusting && alg === 'none' || same(Buffer.from(signature, 'base64url'), sign('sample-secret', head + '.' + claims))
    return ok ? JSON.parse(Buffer.from(claims, 'base64url')).user : ''
  } catch {
    return ''
  }
}

const escape = s => s.replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`)
const needLogin = ['/profile', '/data', '/me', '/settings', '/settings/update', '/cart/add', '/checkout/pay', '/checkout/status', '/webhook/status']

const routes = {
  // B1
  'GET /search': ({ query, json, text }) => {
    const q = query.get('q') || ''
    try {
      json(bad
        ? db.prepare(`SELECT name, price FROM products WHERE name = '${q}' AND hidden = 0`).all()
        : db.prepare('SELECT name, price FROM products WHERE name = ? AND hidden = 0').all(q))
    } catch (e) {
      text(400, 'the search failed: ' + e.message)
    }
  },
  // B2
  'GET /size': ({ query, text }) => {
    const name = query.get('name') || ''
    const done = (_, out) => text(200, 'Size: ' + out)
    const run = bad ? exec('wc -c ' + name, { cwd: files }, done) : execFile('wc', ['-c', '--', name], { cwd: files }, done)
    run.stdin.end()
  },
  // B3
  'GET /greet': ({ query, text }) => {
    const greeting = query.get('text') || ''
    if (!bad) return text(200, greeting + ', Ann')
    try {
      text(200, new Function('name', 'return `' + greeting + ', ${name}`')('Ann'))
    } catch {
      text(400, 'the greeting is not valid')
    }
  },
  // B4
  'GET /page': ({ query, html }) => {
    const title = query.get('title') || ''
    html(`<html><body><h1>${bad ? title : escape(title)}</h1></body></html>`)
  },
  // B6
  'GET /file': ({ query, text }) => {
    const file = path.resolve(files, query.get('name') || '')
    if (!bad && !file.startsWith(files + path.sep)) return text(404, 'no such file')
    fs.readFile(file, (e, b) => e ? text(404, 'no such file') : text(200, b))
  },
  // B7
  'GET /fetch': async ({ query, text }) => {
    if (!bad) return text(400, 'choose one of our own feeds')
    try {
      const url = new URL(query.get('url'))
      if (url.hostname !== '127.0.0.1') throw new Error('a sample must not reach the internet')
      text(200, await (await fetch(url)).text())
    } catch {
      text(502, 'could not fetch it')
    }
  },
  // B12
  'GET /go': ({ query, res }) => {
    let next = query.get('next') || '/'
    const site = 'http://shop.example'
    if (!bad && !(URL.canParse(next, site) && new URL(next, site).origin === site)) next = '/home'
    res.writeHead(302, { location: encodeURI(next) })
    res.end()
  },
  // C6: the error is handled at the end of this file
  'GET /item': ({ query, json }) => {
    const id = JSON.parse(query.get('id'))
    json({ id, name: 'blue teapot' })
  },
  // A4: see the login check at the end of this file
  'GET /profile': ({ text }) => text(200, privateText),
  // A7
  'GET /account': ({ req, text }) => userOf(req, bad) ? text(200, privateText) : text(401, 'log in first'),
  // C2
  'GET /data': ({ text }) => text(200, privateText),
  // A5: a field that should not be in the answer
  'GET /me': ({ json }) => {
    const me = { name: 'Ann', email: 'ann@shop.example' }
    if (bad) me.password = 'c2FsdA:' + crypto.scryptSync(passwords.ann, 'salt', 32).toString('hex')
    json(me)
  },
  // A5: a field that should not be accepted
  'GET /settings': ({ json }) => json(state.settings),
  'POST /settings/update': ({ body, json }) => {
    const sent = JSON.parse(body)
    if (bad) Object.assign(state.settings, sent)
    else state.settings.name = String(sent.name)
    json({ ok: true })
  },
  // A10
  'POST /cart/add': ({ json }) => { state.cart = true; json({ ok: true }) },
  'POST /checkout/pay': ({ json, text }) => {
    if (!bad && !state.cart) return text(409, 'the cart is empty')
    state.paid = 'paid'
    json({ ok: true })
  },
  'GET /checkout/status': ({ json }) => json({ status: state.paid }),
  // H3: the vulnerable app checks a signature only if there is one
  'POST /webhook/pay': ({ req, body, json, text }) => {
    const given = req.headers['x-signature']
    if (!(bad && !given) && !same(Buffer.from(given || '', 'hex'), sign('hook-secret', body))) return text(401, 'wrong signature')
    state.hook = 'received'
    json({ ok: true })
  },
  'GET /webhook/status': ({ json }) => json({ status: state.hook }),
  // A6, and the cookie part of A7
  'POST /login': ({ body, res, json, text }) => {
    const { user, password } = JSON.parse(body)
    if (!bad && state.failed[user] >= 5) return text(429, 'too many attempts, try again later')
    if (!password || passwords[user] !== password) {
      state.failed[user] = (state.failed[user] || 0) + 1
      return text(401, 'wrong name or password')
    }
    res.setHeader('set-cookie', `session=${newToken(user)}; Path=/; Secure; ` + (bad ? 'SameSite=None' : 'SameSite=Lax; HttpOnly'))
    json({ ok: true })
  },
  // For our test only: everything that a request can change.
  'GET /test-state': ({ json }) => json(state)
}

// C3
function staticFile (name, text) {
  if (!bad && name.includes('/.')) return text(404, 'no such page')
  fs.readFile(path.join(files, name), (e, b) => e ? text(404, 'no such page') : text(200, b))
}

http.createServer(async (req, res) => {
  const send = type => (status, body) => { res.writeHead(status, { 'content-type': type }); res.end(body) }
  const text = send('text/plain; charset=utf-8')
  const json = v => send('application/json')(200, JSON.stringify(v))
  const html = v => send('text/html')(200, v)
  try {
    const url = new URL(req.url, 'http://shop.example')
    const name = url.pathname.replace(/(.)\/$/, '$1')
    let body = ''
    for await (const part of req) body += part
    const origin = req.headers.origin
    if (name === '/data' && origin && (bad || origin === 'https://shop.example')) {
      res.setHeader('access-control-allow-origin', origin)
      res.setHeader('access-control-allow-credentials', 'true')
    }
    // A4: the vulnerable check looks at the address as sent, and the router at a tidied one.
    const checked = bad ? req.url.split('?')[0] : name
    if (needLogin.includes(checked) && !userOf(req)) return text(401, 'log in first')
    const route = routes[req.method + ' ' + name]
    if (!route) return staticFile(decodeURIComponent(name), text)
    await route({ req, res, body, query: url.searchParams, text, json, html })
  } catch (e) {
    text(500, bad ? e.stack : 'something went wrong')
  }
}).listen(process.env.PORT, '127.0.0.1')

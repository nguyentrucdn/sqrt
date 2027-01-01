async function go() {
  const res = await fetch('https://x.test/a.json')
  const data = await res.json()
  render(data)
  eval('1 + 1')
  execSync('ls')
}

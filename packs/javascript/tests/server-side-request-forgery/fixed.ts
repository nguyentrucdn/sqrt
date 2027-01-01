export async function GET(request: NextRequest) {
  const id = request.nextUrl.searchParams.get('id')
  await fetch(`https://api.example.com/items/${id}`)
  await axios.get('https://api.example.com/items/' + id)
  await fetch('https://api.example.com/items', { method: 'POST', body: JSON.stringify({ id }) })
  const cached = cache.get(id)
}

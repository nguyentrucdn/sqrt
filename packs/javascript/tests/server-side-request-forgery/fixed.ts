export async function GET(request: NextRequest) {
  const id = request.nextUrl.searchParams.get('id')
  await fetch(`https://api.example.com/items/${id}`)
  await axios.get('https://api.example.com/items/' + id)
  await fetch('https://api.example.com/items', { method: 'POST', body: JSON.stringify({ id }) })
  const cached = cache.get(id)
}
export async function POST(request: NextRequest, { params }: { params: { id: string } }) {
  const body = await request.json()
  await fetch(`${process.env.API_URL}/users/${params.id}`)
  await fetch(process.env.API_URL + '/items/' + body.id, { method: 'POST' })
  await axios.get(API + '/x?id=' + encodeURIComponent(body.id))
}

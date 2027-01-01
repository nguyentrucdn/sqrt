export async function GET(request: NextRequest) {
  const target = request.nextUrl.searchParams.get('url')
  await fetch(target) // finds
  await axios.get('https://' + request.headers.get('x-host') + '/status') // finds
  await axios({ method: 'get', url: target }) // finds
  https.get(`https://${target}/x`) // finds
}
export async function POST(request: NextRequest) {
  const body = await request.json()
  await fetch(`https://good.example@${body.host}/x`) // finds
  await fetch(process.env.API_URL + body.path) // finds
}

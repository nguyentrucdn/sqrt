export async function GET(request: NextRequest) {
  const target = request.nextUrl.searchParams.get('url')
  await fetch(target) // finds
  await axios.get('https://' + request.headers.get('x-host') + '/status') // finds
  await axios({ method: 'get', url: target }) // finds
  https.get(`https://${target}/x`) // finds
}

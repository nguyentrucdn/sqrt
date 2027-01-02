# The sample shop for the live tests. Each route has one planted flaw when VULNERABLE=1.
require 'cgi'
require 'erb'
require 'json'
require 'net/http'
require 'openssl'
require 'socket'
require 'strscan'
require 'uri'

BAD = ENV['VULNERABLE'] == '1'
FILES = ENV['FILES'].to_s
PRIVATE = 'Ann Example, 1 Sample Street, member since 2019, 14 orders, next delivery on Tuesday'.freeze
PASSWORDS = { 'ann' => 'ann-password', 'ben' => 'ben-password' }.freeze
STATE = { settings: { 'name' => 'Ann', 'role' => 'user' }, cart: false, paid: 'no', hook: 'none', failed: Hash.new(0) }
PRODUCTS = [{ 'name' => 'tea', 'price' => '4', 'hidden' => '0' }, { 'name' => 'secret tea', 'price' => '9', 'hidden' => '1' }].freeze

# Ruby has no database in its standard library, so this small stand-in reads the WHERE
# part of a query: text, numbers, columns, =, AND, OR and brackets. Like a real database,
# it knows nothing about where the query came from.
class Where
  def initialize(text, args)
    scan = StringScanner.new(text)
    @words = []
    until scan.skip(/\s*/) && scan.eos?
      @words << (scan.scan(/'(?:[^']|'')*'|\w+|[=()?]/) || raise(ArgumentError, 'syntax error'))
    end
    @args = args
  end

  def match?(row)
    @left = @words.dup
    @values = @args.dup
    @row = row
    found = any
    raise ArgumentError, 'syntax error' unless @left.empty?

    found
  end

  private

  def at(word)
    @left.shift if @left.first.to_s.casecmp?(word)
  end

  def any
    found = all
    found = all || found while at('OR')
    found
  end

  def all
    found = compare
    found = compare && found while at('AND')
    found
  end

  def compare
    if at('(')
      found = any
      raise ArgumentError, 'syntax error' unless at(')')

      return found
    end
    a = value
    raise ArgumentError, 'syntax error' unless at('=')

    a == value
  end

  def value
    word = @left.shift.to_s
    return @values.shift if word == '?'
    return word[1..-2].gsub("''", "'") if word.start_with?("'")

    @row[word] || word[/\A\d+\z/] || raise(ArgumentError, 'syntax error')
  end
end

def find(where, *args)
  query = Where.new(where, args)
  PRODUCTS.select { |row| query.match?(row) }
end

def sign(key, text)
  OpenSSL::HMAC.digest('SHA256', key, text)
end

def b64(raw)
  [raw].pack('m0').tr('+/', '-_').delete('=')
end

def unb64(text)
  text.to_s.tr('-_', '+/').unpack1('m')
end

def same?(one, two)
  OpenSSL::Digest::SHA256.digest(one) == OpenSSL::Digest::SHA256.digest(two)
end

def new_token(user)
  text = "#{b64('{"alg":"HS256","typ":"JWT"}')}.#{b64(JSON.generate(user: user))}"
  "#{text}.#{b64(sign('sample-secret', text))}"
end

Request = Struct.new(:method, :path, :query, :headers, :body) do
  # With trusting, a token without a signature is not checked.
  def user(trusting = false)
    token = headers['authorization'].to_s.sub('Bearer ', '')
    token = headers['cookie'].to_s[/session=([^;]*)/, 1].to_s if token.empty?
    head, claims, signature = token.split('.')
    return if claims.nil?
    return unless trusting && signature.nil? || same?(unb64(signature), sign('sample-secret', "#{head}.#{claims}"))

    JSON.parse(unb64(claims))['user']
  rescue JSON::ParserError
    nil
  end
end

def text(status, body, headers = {})
  [status, { 'Content-Type' => 'text/plain; charset=utf-8' }.merge(headers), body]
end

def json(value, headers = {})
  [200, { 'Content-Type' => 'application/json' }.merge(headers), JSON.generate(value)]
end

def read_file(name)
  File.file?(name) ? text(200, File.binread(name)) : text(404, 'no such file')
end

NEED_LOGIN = %w[/profile /data /me /settings /settings/update /cart/add /checkout/pay /checkout/status /webhook/status].freeze

ROUTES = {
  # B1
  'GET /search' => lambda do |r|
    q = r.query['q'].to_s
    begin
      json(BAD ? find("name = '#{q}' AND hidden = 0") : find('name = ? AND hidden = 0', q))
    rescue ArgumentError
      text(400, 'the search failed')
    end
  end,
  # B2: the output is not shown, so only a delay gives it away
  'GET /size' => lambda do |r|
    name = r.query['name'].to_s
    quiet = { chdir: FILES, in: File::NULL, out: File::NULL, err: File::NULL }
    BAD ? system("wc -c #{name}", quiet) : system('wc', '-c', '--', name, quiet)
    text(200, 'The file was checked')
  end,
  # B3
  'GET /greet' => lambda do |r|
    greeting = r.query['text'].to_s
    next text(200, "#{greeting}, Ann") unless BAD

    begin
      text(200, ERB.new("#{greeting}, <%= 'Ann' %>").result)
    rescue StandardError, SyntaxError
      text(400, 'the greeting is not valid')
    end
  end,
  # B4
  'GET /page' => lambda do |r|
    title = r.query['title'].to_s
    [200, { 'Content-Type' => 'text/html' }, "<html><body><h1>#{BAD ? title : CGI.escapeHTML(title)}</h1></body></html>"]
  end,
  # B6
  'GET /file' => lambda do |r|
    name = r.query['name'].to_s
    read_file(File.join(FILES, BAD ? name : File.basename(name)))
  end,
  # B7
  'GET /fetch' => lambda do |r|
    next text(400, 'choose one of our own feeds') unless BAD

    begin
      url = URI(r.query['url'].to_s)
      raise ArgumentError, 'a sample must not reach the internet' unless url.host == '127.0.0.1'

      text(200, Net::HTTP.new(url.host, url.port, nil).get(url.request_uri).body.to_s)
    rescue StandardError
      text(502, 'could not fetch it')
    end
  end,
  # B12
  'GET /go' => lambda do |r|
    to = r.query['next'].to_s.delete("\r\n")
    to = '/home' unless BAD || to.match?(%r{\A/(?![/\\])})
    text(302, '', 'Location' => to)
  end,
  # C6: the error is handled at the end of this file
  'GET /item' => ->(r) { json(id: Integer(r.query['id']), name: 'blue teapot') },
  # A4: see the login check at the end of this file
  'GET /profile' => ->(_) { text(200, PRIVATE) },
  # A7
  'GET /account' => ->(r) { r.user(BAD) ? text(200, PRIVATE) : text(401, 'log in first') },
  # C2
  'GET /data' => lambda do |r|
    origin = r.headers['origin']
    allow = origin && (BAD || origin == 'https://shop.example')
    text(200, PRIVATE, allow ? { 'Access-Control-Allow-Origin' => origin, 'Access-Control-Allow-Credentials' => 'true' } : {})
  end,
  # A5: a field that should not be in the answer
  'GET /me' => lambda do |_|
    me = { name: 'Ann', email: 'ann@shop.example' }
    me[:password_digest] = OpenSSL::KDF.pbkdf2_hmac(PASSWORDS['ann'], salt: 'salt', iterations: 1000, length: 32, hash: 'SHA256').unpack1('H*') if BAD
    json(me)
  end,
  # A5: a field that should not be accepted
  'GET /settings' => ->(_) { json(STATE[:settings]) },
  'POST /settings/update' => lambda do |r|
    sent = JSON.parse(r.body)
    STATE[:settings].merge!(BAD ? sent : sent.slice('name'))
    json(ok: true)
  end,
  # A10
  'POST /cart/add' => lambda do |_|
    STATE[:cart] = true
    json(ok: true)
  end,
  'POST /checkout/pay' => lambda do |_|
    next text(409, 'the cart is empty') unless BAD || STATE[:cart]

    STATE[:paid] = 'paid'
    json(ok: true)
  end,
  'GET /checkout/status' => ->(_) { json(status: STATE[:paid]) },
  # H3
  'POST /webhook/pay' => lambda do |r|
    next text(401, 'wrong signature') unless BAD || same?(r.headers['x-signature'].to_s, sign('hook-secret', r.body).unpack1('H*'))

    STATE[:hook] = 'received'
    json(ok: true)
  end,
  'GET /webhook/status' => ->(_) { json(status: STATE[:hook]) },
  # A6, and the cookie part of A7
  'POST /login' => lambda do |r|
    sent = JSON.parse(r.body)
    user = sent['user'].to_s
    next text(429, 'too many attempts, try again later') if !BAD && STATE[:failed][user] >= 5

    if sent['password'].nil? || PASSWORDS[user] != sent['password']
      STATE[:failed][user] += 1
      next text(401, 'wrong name or password')
    end
    flags = BAD ? 'SameSite=None' : 'SameSite=Lax; HttpOnly'
    json({ ok: true }, 'Set-Cookie' => "session=#{new_token(user)}; Path=/; Secure; #{flags}")
  end,
  # For our test only: everything that a request can change.
  'GET /test-state' => ->(_) { json(STATE) }
}.freeze

def answer(request)
  path = request.path
  # A4: the router ignores capital letters, and the vulnerable login check does not.
  known = path.downcase
  return text(401, 'log in first') if NEED_LOGIN.include?(BAD ? path : known) && !request.user

  route = ROUTES["#{request.method} #{known}"]
  return route.call(request) if route

  # C3
  name = File.expand_path(CGI.unescape(path), '/')
  return text(404, 'no such page') if !BAD && name.include?('/.')

  read_file(File.join(FILES, name))
rescue StandardError => e
  text(500, BAD ? e.full_message(highlight: false) : 'something went wrong')
end

def read_request(client)
  method, target = client.gets.to_s.split(' ')
  headers = {}
  while (line = client.gets) && line != "\r\n"
    name, value = line.chomp.split(': ', 2)
    headers[name.downcase] = value.to_s
  end
  path, query = target.to_s.split('?', 2)
  Request.new(method, path.to_s, URI.decode_www_form(query.to_s).to_h, headers, client.read(headers['content-length'].to_i).to_s)
end

server = TCPServer.new('127.0.0.1', ENV['PORT'].to_i)
loop do
  Thread.new(server.accept) do |client|
    status, headers, body = answer(read_request(client))
    headers = headers.merge('Content-Length' => body.bytesize, 'Connection' => 'close')
    client.write "HTTP/1.1 #{status} x\r\n#{headers.map { |k, v| "#{k}: #{v}\r\n" }.join}\r\n#{body}"
  rescue SystemCallError, IOError
    nil
  ensure
    client.close
  end
end

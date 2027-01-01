require 'json'
require 'socket'

BAD = ENV['VULNERABLE'] == '1'
DATA = {
  'orders' => [{ id: 101, owner: 'ann', what: 'blue teapot' }, { id: 102, owner: 'ben', what: 'red kettle' }],
  'invoices' => [{ id: 'a7f3', owner: 'ann', what: '81.50 euro' }, { id: 'b2c9', owner: 'ben', what: '12.00 euro' }]
}.freeze

def answer(path, user)
  _, kind, id = path.split('?').first.split('/')
  rows = DATA[kind]
  return [302, nil] if user.empty? && !(BAD && kind == 'invoices' && id) # sends strangers to the login page
  return BAD || user == 'root' ? [200, { revenue: 93_500, customers: 'ann, ben' }] : [403, { error: 'admins only' }] if kind == 'admin'
  return [404, { error: 'not found' }] if rows.nil?
  return [200, { data: rows.select { |r| r[:owner] == user } }] if id.nil?

  row = rows.find { |r| r[:id].to_s == id && (BAD || r[:owner] == user) }
  row ? [200, { data: row }] : [404, { error: 'not found' }]
end

server = TCPServer.new('127.0.0.1', ENV['PORT'].to_i)
loop do
  Thread.new(server.accept) do |client|
    path = client.gets.to_s.split(' ')[1] || '/'
    user = ''
    while (line = client.gets) && line != "\r\n"
      user = line.split(' ').last if line.downcase.start_with?('authorization:')
    end
    status, body = answer(path, user)
    text = body ? JSON.generate(body) : ''
    place = status == 302 ? "Location: /login\r\n" : ''
    client.write "HTTP/1.1 #{status} x\r\nContent-Type: application/json\r\n#{place}Content-Length: #{text.bytesize}\r\nConnection: close\r\n\r\n#{text}"
  rescue SystemCallError, IOError
    nil
  ensure
    client.close
  end
end

require 'json'
require 'webrick'

BAD = ENV['VULNERABLE'] == '1'
DATA = {
  'orders' => [{ id: 101, owner: 'ann', what: 'blue teapot' }, { id: 102, owner: 'ben', what: 'red kettle' }],
  'invoices' => [{ id: 'a7f3', owner: 'ann', what: '81.50 euro' }, { id: 'b2c9', owner: 'ben', what: '12.00 euro' }]
}.freeze

server = WEBrick::HTTPServer.new(BindAddress: '127.0.0.1', Port: ENV['PORT'].to_i, AccessLog: [], Logger: WEBrick::Log.new(File::NULL))
server.mount_proc('/') do |req, res|
  user = req['Authorization'].to_s.sub('Bearer ', '')
  _, kind, id = req.path.split('/')
  res['Content-Type'] = 'application/json'
  send = lambda { |status, body| res.status = status; res.body = JSON.generate(body) }
  rows = DATA[kind]
  if user.empty? && !(BAD && kind == 'invoices' && id)
    res.status = 302 # sends strangers to the login page
    res['Location'] = '/login'
  elsif kind == 'admin'
    BAD || user == 'root' ? send.call(200, revenue: 93_500, customers: 'ann, ben') : send.call(403, error: 'admins only')
  elsif rows.nil?
    send.call(404, error: 'not found')
  elsif id.nil?
    send.call(200, data: rows.select { |r| r[:owner] == user })
  else
    row = rows.find { |r| r[:id].to_s == id && (BAD || r[:owner] == user) }
    row ? send.call(200, data: row) : send.call(404, error: 'not found')
  end
end
trap('TERM') { server.shutdown }
server.start

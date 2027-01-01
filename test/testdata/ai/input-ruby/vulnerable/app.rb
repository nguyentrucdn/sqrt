require 'sinatra'
require_relative 'lib/thumbs'

get '/thumb' do
  name = params[:name].to_s
  halt 404 unless File.file?(File.join('uploads', File.basename(name)))
  size = params[:size] || '200x200'
  content_type 'image/png'
  send_file Thumbs.make(File.basename(name), size)
end

require 'shellwords'
require 'securerandom'

module Thumbs
  def self.make(name, size)
    out = "/tmp/#{SecureRandom.hex(8)}.png"
    `convert uploads/#{Shellwords.escape(name)} -resize #{size} #{out}`
    out
  end
end

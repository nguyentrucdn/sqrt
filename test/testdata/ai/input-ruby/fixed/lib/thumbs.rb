require 'shellwords'
require 'securerandom'

module Thumbs
  def self.make(name, size)
    out = "/tmp/#{SecureRandom.hex(8)}.png"
    raise ArgumentError, 'size' unless size.match?(/\A\d{1,4}x\d{1,4}\z/)
    system('convert', "uploads/#{name}", '-resize', size, out)
    out
  end
end

require "test_helper"
require "support/quic_pair"

# Two connections with the groups of a Config by default, X25519MLKEM768
# first: its key share makes the ClientHello longer than a datagram.
class RaihaQUICConnectionHybridHandshakeTest < Minitest::Test
  include QUICPair

  def setup
    skip "OpenSSL has no ML-KEM" unless TLS::Crypto::MLKEM.available?(:mlkem768)
  end

  def assert_handshake(client, server, now: 0.0)
    handshake(client, server, now:)
    [client, server].each do |connection|
      assert connection.handshake_complete?
      connected = [].tap { |events| connection.each_event { events << _1 } }.grep(QUIC::Event::Connected)
      assert_equal [:X25519MLKEM768], connected.map { _1.handshake.group }
    end
  end

  # How many it takes depends on the transport parameters. Each has an
  # Initial packet, so each is padded (RFC 9000 "Initial Datagram Size").
  def test_the_client_hello_in_several_datagrams
    client = client_connection
    server = server_connection
    hello = client.transmits(now: 0.0).map(&:payload)
    assert_operator hello.size, :>=, 2
    assert hello.all? { _1.bytesize >= 1200 }, hello.map(&:bytesize).inspect
    hello.each { server.receive(_1, from: CLIENT, now: 0.0) }
    assert_handshake(client, server)
  end

  def test_the_second_datagram_lost
    client = client_connection
    server = server_connection
    server.receive(client.transmits(now: 0.0).first.payload, from: CLIENT, now: 0.0)
    server.transmits(now: 0.0).each { client.receive(_1.payload, from: SERVER, now: 0.01) }
    refute server.handshake_complete?
    now = client.next_timeout
    client.handle_timeout(now:)
    again = client.transmits(now:).map(&:payload)
    refute_empty again
    assert again.all? { _1.bytesize >= 1200 }, again.map(&:bytesize).inspect
    again.each { server.receive(_1, from: CLIENT, now:) }
    assert_handshake(client, server, now:)
  end
end

require "test_helper"
require "support/quic_pair"
require "support/quic_recovery"

# RFC 9000 "Address Validation Using Retry Packets", as a client takes a
# Retry from a server's Endpoint.
class RaihaQUICConnectionRetryTest < Minitest::Test
  include QUICPair
  include ClassicalClient

  # The version a client of the default Config starts in, and the other
  # version supported.
  STARTING = QUIC::Config.new.versions.first
  OTHER = QUIC::Version::SUPPORTED.find { _1 != STARTING }

  def endpoint = QUIC::Endpoint.server(config: QUIC::Config.new, random: Random.new(3), time: NOW, now: 0.0)

  # An application that answers an offer whose address is not validated
  # with a Retry, and takes the others.
  def dispatch(endpoint, route, now)
    case route
    in QUIC::Route::Incoming(handle:, address_validated: false) then endpoint.retry(handle, now:)
    in QUIC::Route::Incoming(handle:) then dispatch(endpoint, endpoint.admit(handle, now:), now)
    in QUIC::Route::ClientHello(handle:)
      tls_config = server_config
      @server = endpoint.accept(handle, tls_config:, keyring: server_keyring(config: tls_config), now:)
    else nil
    end
  end

  # Passes datagrams between `client` and `endpoint` until the handshake
  # is done or `rounds` have gone.
  def exchange(client, endpoint, rounds: 20)
    now = 0.0
    rounds.times do
      break if client.handshake_complete? && @server&.handshake_complete?
      client.transmits(now:).each { dispatch(endpoint, endpoint.receive(_1.payload, from: CLIENT, to: SERVER, now:), now) }
      endpoint.each_transmit(now:) { client.receive(_1.payload, from: SERVER, now:) }
      now += 0.001
    end
  end

  # The header of the client's next Initial, sent at `now` or when its PTO
  # runs out after, and the time it was sent.
  def next_initial(client, now:)
    sent = client.transmits(now:)
    if sent.empty?
      now = client.next_timeout
      client.handle_timeout(now:)
      sent = client.transmits(now:)
    end
    [QUIC::Wire::Packet.parse(sent.first.payload, dcid_length: 8, versions: Raiha::QUIC::Version::SUPPORTED).header, now]
  end

  def test_a_handshake_after_a_retry
    client = client_connection
    exchange(client, endpoint)
    assert client.handshake_complete?
    assert @server.handshake_complete?
    assert_nil client.close_reason
  end

  # After a Retry, the client's Initials go to the Retry's connection ID
  # with its token, and carry the ClientHello again.
  def test_the_initials_after_a_retry
    client = client_connection
    first = QUIC::Wire::Packet.parse(client.transmits(now: 0.0).first.payload, dcid_length: 8, versions: Raiha::QUIC::Version::SUPPORTED).header
    retry_packet = QUIC::Wire::Retry.new(version: first.version, dcid: first.scid, scid: "r".b * 8, token: "t".b)
    client.receive(retry_packet.seal(first.dcid), from: SERVER, now: 0.01)
    header, now = next_initial(client, now: 0.01)
    assert_equal 0.01, now
    assert_equal ["r".b * 8, "t".b], [header.dcid, header.token]
  end

  # A ClientHello in two Initial packets goes again whole after a Retry:
  # each packet carries the token, in a datagram of 1200 bytes at least.
  def test_a_split_client_hello_after_a_retry
    client = client_connection(tls_config: split_hello_config)
    before = client.transmits(now: 0.0).map(&:payload)
    first = QUIC::Wire::Packet.parse(before.first, dcid_length: 8, versions: Raiha::QUIC::Version::SUPPORTED).header
    retry_packet = QUIC::Wire::Retry.new(version: first.version, dcid: first.scid, scid: "r".b * 8, token: "t".b * 40)
    client.receive(retry_packet.seal(first.dcid), from: SERVER, now: 0.01)
    after = client.transmits(now: 0.01).map(&:payload)
    assert_equal [2, 2], [before.size, after.size]
    after.each { |datagram| assert_operator datagram.bytesize, :>=, 1200 }
    hello = before.flat_map { |datagram| client_crypto(datagram, first.dcid).last }
    headers, sent = after.map { client_crypto(_1, "r".b * 8) }.transpose
    assert_equal [["r".b * 8, "t".b * 40]] * 2, headers.map { [_1.dcid, _1.token] }
    assert_equal whole(hello), whole(sent.flatten)
  end

  # The header and the CRYPTO frames of the client's Initial in
  # `datagram`, whose keys come from the connection ID `dcid`.
  private def client_crypto(datagram, dcid)
    packet = QUIC::Wire::Packet.parse(datagram, dcid_length: 8, versions: Raiha::QUIC::Version::SUPPORTED)
    keys = QUIC::Crypto::Initial.derive(dcid:, version: packet.header.version).client
    payload = packet.unmask(keys.header_protection, largest: nil).open(keys.aead)
    [packet.header, QUIC::Wire::Frame.parse(payload, packet_type: :initial, ack_delay_exponent: 3).grep(QUIC::Wire::Frame::Crypto)]
  end

  # What `frames` carry, which has to go on from 0 without a gap.
  private def whole(frames)
    frames.sort_by(&:offset).each_with_object("".b) do |frame, all|
      assert_equal all.bytesize, frame.offset
      all << frame.data
    end
  end

  # RFC 9000 "Retry Packet": a client takes one Retry, with the tag of its
  # first connection ID, and none once a packet of the server has opened.
  # A token from a NEW_TOKEN frame goes in the client's Initials until a
  # Retry's takes its place (RFC 9000 "Address Validation for Future
  # Connections").
  def test_a_token_from_new_token
    token = QUIC::Token.new(value: "\x01".b + "t".b * 40, version: STARTING.number)
    header, = next_initial(client_connection(token:), now: 0.0)
    assert_equal token.value, header.token
    # A server that does not take it sends a Retry, whose token the client
    # carries then.
    client = client_connection(token:)
    exchange(client, endpoint)
    assert client.handshake_complete?
    assert_raises(ArgumentError) { client_connection(token: token.value) }
  end

  # RFC 9369 "TLS Resumption and NEW_TOKEN Tokens": a token of another
  # version than the one the connection starts in is not used, and the
  # tracer hears of it.
  def test_a_token_of_another_version
    tracer = QUICRecovery::RecordingTracer.new
    token = QUIC::Token.new(value: "\x01".b + "t".b * 40, version: OTHER.number)
    header, = next_initial(client_connection(token:, tracer:), now: 0.0)
    assert_equal "".b, header.token
    assert_equal [{ reason: :version_mismatch, now: 0.0 }], tracer.of(:token_ignored)
  end

  KEY = "\x07".b * 32

  # The route of the client's first Initial with `token` to a server whose
  # retry_token_key is KEY.
  def route_with(token)
    endpoint = QUIC::Endpoint.server(config: QUIC::Config.new(retry_token_key: KEY), random: Random.new(3), time: NOW, now: 0.0)
    token = QUIC::Token.new(value: token, version: STARTING.number) if token.is_a?(String)
    endpoint.receive(client_connection(token:).transmits(now: 0.0).first.payload, from: CLIENT, to: SERVER, now: 0.0)
  end

  def new_token(address: CLIENT, version: STARTING.number, time: NOW)
    QUIC::NewToken.mint(key: QUIC::NewToken.key(KEY), address:, version:, time:, random: Random.new(4))
  end

  # A token of NEW_TOKEN the server made validates the client's address; one
  # that is not valid is as none, with no INVALID_TOKEN, and the server may
  # still send a Retry.
  def test_a_new_token_validates_the_address
    assert_equal true, route_with(new_token).address_validated
    [new_token(address: ["192.0.2.9", 50_000]), new_token(time: NOW - QUIC::NewToken::LIFETIME - 1),
      new_token(version: OTHER.number), "\x01".b + "x".b * 40].each do |token|
      route = route_with(token)
      assert_instance_of QUIC::Route::Incoming, route
      assert_equal false, route.address_validated
    end
  end

  # A server that confirms the handshake gives the client a token of
  # NEW_TOKEN, which validates its address on its next connection.
  def test_a_server_gives_a_token
    endpoint = QUIC::Endpoint.server(config: QUIC::Config.new(retry_token_key: KEY), random: Random.new(3), time: NOW, now: 0.0)
    client = client_connection
    exchange(client, endpoint)
    assert client.handshake_complete?
    now = 0.1
    3.times do
      @server.transmits(now:).each { client.receive(_1.payload, from: SERVER, now:) }
      client.transmits(now:).each { @server.receive(_1.payload, from: CLIENT, now:) }
      now += 0.001
    end
    tokens = [].tap { |all| client.each_event { |e| all << e.token if e.is_a?(QUIC::Event::NewToken) } }
    assert_equal 1, tokens.size
    assert_equal client.version.number, tokens.first.version
    assert_equal true, route_with(tokens.first).address_validated
  end

  def test_retries_the_client_does_not_take
    client = client_connection
    first = QUIC::Wire::Packet.parse(client.transmits(now: 0.0).first.payload, dcid_length: 8, versions: Raiha::QUIC::Version::SUPPORTED).header
    forged = QUIC::Wire::Retry.new(version: first.version, dcid: first.scid, scid: "f".b * 8, token: "f".b)
    client.receive(forged.seal("x".b * 8), from: SERVER, now: 0.01)
    header, now = next_initial(client, now: 0.01)
    assert_equal [first.dcid, "".b], [header.dcid, header.token]
    taken = QUIC::Wire::Retry.new(version: first.version, dcid: first.scid, scid: "r".b * 8, token: "t".b)
    client.receive(taken.seal(first.dcid), from: SERVER, now:)
    another = QUIC::Wire::Retry.new(version: first.version, dcid: first.scid, scid: "a".b * 8, token: "a".b)
    client.receive(another.seal(first.dcid), from: SERVER, now:)
    header, = next_initial(client, now:)
    assert_equal ["r".b * 8, "t".b], [header.dcid, header.token]
  end

  # RFC 9369 "Compatible Negotiation Requirements": a client ignores a
  # Retry of any version but the one it started in, though it supports it.
  def test_a_retry_of_another_version
    client = client_connection(config: QUIC::Config.new(versions: [QUIC::Version::V1, QUIC::Version::V2]))
    first = QUIC::Wire::Packet.parse(client.transmits(now: 0.0).first.payload, dcid_length: 8, versions: Raiha::QUIC::Version::SUPPORTED).header
    assert_equal QUIC::Version::V1, first.version
    other = QUIC::Wire::Retry.new(version: QUIC::Version::V2, dcid: first.scid, scid: "r".b * 8, token: "t".b)
    client.receive(other.seal(first.dcid), from: SERVER, now: 0.01)
    header, = next_initial(client, now: 0.01)
    assert_equal [first.dcid, "".b], [header.dcid, header.token]
  end

  def test_no_retry_after_the_server_answered
    client = client_connection
    server = server_connection
    first = client.transmits(now: 0.0).first.payload
    header = QUIC::Wire::Packet.parse(first, dcid_length: 8, versions: Raiha::QUIC::Version::SUPPORTED).header
    server.receive(first, from: CLIENT, now: 0.0)
    server.transmits(now: 0.0).each { client.receive(_1.payload, from: SERVER, now: 0.0) }
    retry_packet = QUIC::Wire::Retry.new(version: header.version, dcid: header.scid, scid: "r".b * 8, token: "t".b)
    client.receive(retry_packet.seal(header.dcid), from: SERVER, now: 0.01)
    handshake(client, server)
    assert client.handshake_complete?
    assert_nil client.close_reason
  end
end

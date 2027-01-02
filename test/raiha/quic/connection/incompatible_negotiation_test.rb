require "test_helper"
require "support/quic_pair"
require "support/quic_recovery"

# RFC 9368 "Incompatible Version Negotiation": a client that a Version
# Negotiation packet turns away from its version starts again, in the
# same connection, in the first of its versions the server lists.
class RaihaQUICConnectionIncompatibleNegotiationTest < Minitest::Test
  include QUICPair
  include ClassicalClient

  V1 = QUIC::Version::V1
  V2 = QUIC::Version::V2

  def endpoint(**settings) = QUIC::Endpoint.server(config: QUIC::Config.new(**settings), random: Random.new(3), time: NOW, now: 0.0)

  # Passes datagrams between `client` and `endpoint`, which takes every
  # offer, until both have completed the handshake; gives the server's
  # connection and the client's events.
  def connect(client, endpoint, now: 0.0)
    connection = nil
    30.times do
      break if client.handshake_complete? && connection&.handshake_complete?
      client.transmits(now:).each do |transmit|
        case (route = endpoint.receive(transmit.payload, from: CLIENT, to: SERVER, now:))
        in QUIC::Route::Respond(transmit: answer) then client.receive(answer.payload, from: SERVER, now:)
        in QUIC::Route::Incoming(handle:)
          hello = endpoint.admit(handle, now:) or next
          tls_config = server_config
          connection = endpoint.accept(hello.handle, tls_config:, keyring: server_keyring(config: tls_config), now:)
        else route
        end
      end
      endpoint.each_transmit(now:) { client.receive(_1.payload, from: SERVER, now:) }
      now += 0.001
    end
    [connection, [].tap { |all| client.each_event { all << _1 } }]
  end

  def header_of(datagram) = QUIC::Wire::Packet.parse(datagram, dcid_length: 8, versions: QUIC::Version::SUPPORTED).header

  def negotiation(header, versions) = QUIC::Wire::VersionNegotiation.new(dcid: header.scid, scid: header.dcid, versions:).encode

  # A client of versions 2 and 1 reaches a server of version 1 alone by its
  # Version Negotiation, and starts again in version 1.
  def test_a_client_starts_again_in_a_version_the_server_takes
    client = client_connection(config: QUIC::Config.new(versions: [V2, V1]))
    server, events = connect(client, endpoint(versions: [V1]))
    assert client.handshake_complete?
    assert server.handshake_complete?
    assert_equal [V1, V1], [client.version, server.version]
    assert_empty events.grep(QUIC::Event::Closed)
  end

  # The new attempt goes to a new first Destination Connection ID from the
  # same Source Connection ID, in the version chosen, and offers again.
  def test_the_new_attempt
    tracer = QUICRecovery::RecordingTracer.new
    client = client_connection(config: QUIC::Config.new(versions: [V2, V1]), tracer:)
    first = header_of(client.transmits(now: 0.0).first.payload)
    assert_equal V2, first.version
    client.receive(negotiation(first, [V1.number, 0x1a2a_3a4a]), from: SERVER, now: 0.01)
    refute client.closed?
    again = header_of(client.transmits(now: 0.01).first.payload)
    assert_equal [:initial, V1, first.scid, "".b], [again.type, again.version, again.scid, again.token]
    refute_equal first.dcid, again.dcid
    assert_equal 8, again.dcid.bytesize
    assert_equal V1, client.version
    offers = tracer.of(:parameters_set).select { _1[:owner] == :local }.map { _1[:parameters].version_information }
    assert_equal [V2.number, V1.number], offers.map(&:chosen)
    # The tracer hears of each attempt and of the Version Negotiation.
    told = tracer.of(:version_information)
    assert_equal [V2.number, V1.number, V1.number], told.map { _1[:chosen_version] }
    assert_equal [V2.number, V1.number], told[1][:client_versions]
    assert_equal [V1.number, 0x1a2a_3a4a], told[1][:server_versions]
  end

  # RFC 9368 "Version Downgrade Prevention": once it reacted, the client
  # ignores any other Version Negotiation; and one that lists the version it
  # started in it ignores from the start.
  def test_version_negotiation_ignored
    client = client_connection(config: QUIC::Config.new(versions: [V2, V1]))
    first = header_of(client.transmits(now: 0.0).first.payload)
    client.receive(negotiation(first, [V2.number, V1.number]), from: SERVER, now: 0.01)
    assert_equal V2, client.version
    client.receive(negotiation(first, [V1.number]), from: SERVER, now: 0.01)
    again = header_of(client.transmits(now: 0.01).first.payload)
    client.receive(negotiation(again, [0x1a2a_3a4a]), from: SERVER, now: 0.02)
    refute client.closed?
    assert_equal V1, client.version
  end

  # A 0-RTT that went before the Version Negotiation is rolled back.
  def test_0rtt_before_a_version_negotiation
    ticket_config = server_config(ticket_key: "\x1a".b * 32, max_early_data_size: 1)
    first = client_connection(config: QUIC::Config.new(versions: [V2, V1]))
    server = server_connection(config: QUIC::Config.new(versions: [V2, V1]), tls_config: ticket_config,
      anti_replay: TLS::AntiReplay::Memory.new(now: NOW, warmup: false), app_early_data_context: "app".b)
    handshake(first, server)
    5.times do |i|
      server.transmits(now: 0.1 + i).each { first.receive(_1.payload, from: SERVER, now: 0.1 + i) }
      first.transmits(now: 0.1 + i).each { server.receive(_1.payload, from: CLIENT, now: 0.1 + i) }
    end
    session = [].tap { |all| first.each_event { all << _1 } }.grep(QUIC::Event::SessionTicket).first.session
    assert_equal V2.number, session.version
    client = client_connection(config: QUIC::Config.new(versions: [V2, V1]), session:, early_data: true, now: 10.0, time: NOW + 10)
    assert_equal :pending, client.zero_rtt_state
    stream = client.open_stream
    client.stream_write(stream, "early", fin: true)
    initial = header_of(client.transmits(now: 10.0).first.payload)
    client.receive(negotiation(initial, [V1.number]), from: SERVER, now: 10.01)
    assert_equal :rejected, client.zero_rtt_state
    assert_equal [:version_negotiation], [].tap { |all| client.each_event { all << _1 } }.grep(QUIC::Event::ZeroRttRejected).map(&:reason)
    types = client.transmits(now: 10.01).flat_map { header_of(_1.payload).then { |header| [header.type, header.version] } }
    assert_equal [:initial, V1], types.first(2)
    # The limits of the session went with it: no stream opens until the
    # new server's transport parameters come.
    client.acknowledge_zero_rtt_rejection
    assert_nil client.open_stream
  end

  # A client whose first Initial an attacker answered with a forged
  # Version Negotiation listing `versions`, connected then to `endpoint`.
  def forged(client, endpoint, versions)
    first = header_of(client.transmits(now: 0.0).first.payload)
    client.receive(negotiation(first, versions), from: SERVER, now: 0.0)
    connect(client, endpoint, now: 0.001)
    client.close_reason
  end

  def client_of(*versions) = client_connection(config: QUIC::Config.new(versions:))

  # RFC 9368 "Version Downgrade Prevention": a forged Version Negotiation
  # that turns a client of versions 2 and 1 to 1, with a server that has
  # both, ends with VERSION_NEGOTIATION_ERROR.
  def test_a_forged_version_negotiation
    error = forged(client_of(V2, V1), endpoint(versions: [V1, V2]), [V1.number])
    assert_equal QUIC::ErrorCode::VERSION_NEGOTIATION_ERROR, error&.code
    assert_match(/would have led to 0x6b3343cf, not 0x00000001/, error.reason)
  end

  # Without the version information the reaction needs.
  def test_no_available_versions_after_a_version_negotiation
    error = forged(client_of(V2, V1), endpoint(versions: [V1, V2], deployed_versions: []), [V1.number])
    assert_equal [QUIC::ErrorCode::VERSION_NEGOTIATION_ERROR, "no available versions after a Version Negotiation"], [error&.code, error&.reason]
  end

  # A Version Negotiation that a server of version 1 alone sent, with no
  # version information from it, is no downgrade (RFC 9368 "Special
  # Handling for QUIC Version 1").
  def test_a_server_of_version_1_alone
    silent = Class.new(QUIC::Config) { define_method(:transport_parameters) { |**options| super(**options).with(version_information: nil) } }
    client = client_of(V2, V1)
    endpoint = QUIC::Endpoint.server(config: silent.new(versions: [V1]), random: Random.new(3), time: NOW, now: 0.0)
    connect(client, endpoint)
    assert client.handshake_complete?
    assert_nil client.close_reason
    assert_equal V1, client.version
  end
end

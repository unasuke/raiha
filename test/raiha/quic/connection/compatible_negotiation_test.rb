require "test_helper"
require "support/quic_pair"
require "support/quic_recovery"

# RFC 9368 "Compatible Version Negotiation" at a server: an Endpoint
# chooses the version by the client's version information, and the
# connection answers the client's Initials of the original version in the
# version negotiated.
class RaihaQUICConnectionCompatibleNegotiationTest < Minitest::Test
  include QUICPair
  include ClassicalClient

  V1 = QUIC::Version::V1
  V2 = QUIC::Version::V2
  VI = QUIC::TransportParameters::VersionInformation

  # A client Config of version 1 whose transport parameters offer
  # `available` with the Chosen Version 1, otherwise than the connection
  # would.
  def offering(*available)
    Class.new(QUIC::Config) do
      define_method(:transport_parameters) { |**options| super(**options).with(version_information: VI.new(chosen: 1, available:)) }
    end.new(versions: [V1])
  end

  # The version a server Endpoint with `settings` chooses for `client`'s
  # offer.
  def negotiated(client, **settings)
    config = QUIC::Config.new(**settings)
    endpoint = QUIC::Endpoint.server(config:, random: Random.new(3), time: NOW, now: 0.0)
    route = endpoint.receive(client.transmits(now: 0.0).first.payload, from: CLIENT, to: SERVER, now: 0.0)
    endpoint.admit(route.handle, now: 0.0).handle.negotiate(config)
  end

  # The first of the server's versions fully deployed that the client
  # offered and is compatible with the client's.
  def test_an_endpoint_chooses_the_version
    assert_equal V2, negotiated(client_connection(config: offering(1, V2.number)), versions: [V2, V1])
    assert_equal V1, negotiated(client_connection(config: offering(1, V2.number)), versions: [V1, V2])
    assert_equal V1, negotiated(client_connection(config: offering(1)), versions: [V2, V1])
    assert_equal V1, negotiated(client_connection(config: offering(1, V2.number)), versions: [V2, V1], deployed_versions: [V1])
    assert_equal V1, negotiated(client_connection(config: offering(1, V2.number)), versions: [V2, V1], deployed_versions: [])
  end

  # A client of version 1 that says its Chosen Version is another than its
  # Initial's, or sends none, keeps the version it came in.
  def test_no_change_without_version_information_that_holds
    lying = Class.new(QUIC::Config) do
      define_method(:transport_parameters) do |**options|
        super(**options).with(version_information: VI.new(chosen: V2.number, available: [V2.number, 1]))
      end
    end.new(versions: [V1])
    silent = Class.new(QUIC::Config) { define_method(:transport_parameters) { |**options| super(**options).with(version_information: nil) } }
      .new(versions: [V1])
    assert_equal V1, negotiated(client_connection(config: lying), versions: [V2, V1])
    assert_equal V1, negotiated(client_connection(config: silent), versions: [V2, V1])
  end

  # RFC 9369 "Compatible Negotiation Requirements": every CRYPTO frame of
  # the server goes in the version negotiated, its Initials and Handshake
  # packets both; the client's Initial of version 1 opens.
  def test_the_server_answers_in_the_version_negotiated
    client = client_connection(config: offering(1, V2.number))
    server = server_connection(config: QUIC::Config.new(versions: [V2, V1]), original_version: V1, negotiated_version: V2)
    client.transmits(now: 0.0).each { server.receive(_1.payload, from: CLIENT, now: 0.0) }
    headers = server.transmits(now: 0.0).flat_map do |transmit|
      packets = []
      offset = 0
      while offset < transmit.payload.bytesize
        packet = QUIC::Wire::Packet.parse(transmit.payload, offset:, dcid_length: 8, versions: QUIC::Version::SUPPORTED)
        packets << packet.header
        offset = packet.end_offset
      end
      packets
    end
    assert_equal %i[initial handshake], headers.map(&:type).uniq
    assert_equal [V2], headers.map(&:version).uniq
  end

  # A server made without the versions takes the version of the client's
  # first Initial, though not the first it is configured with.
  def test_a_server_made_without_the_versions
    client = client_connection(config: QUIC::Config.new(versions: [V1]))
    server = server_connection(config: QUIC::Config.new(versions: [V2, V1]))
    handshake(client, server)
    assert client.handshake_complete?
    assert server.handshake_complete?
  end

  def test_misuse
    assert_raises(ArgumentError) { server_connection(original_version: V1) }
  end

  TICKET_KEY = "\x1a".b * 32

  # A handshake of `client` through a server Endpoint of `config`, which
  # takes every offer; gives the connection, the headers of the long header
  # packets each way, and the client's events.
  def connect(client, config:, now: 0.0, tls_config: server_config(ticket_key: TICKET_KEY, max_early_data_size: 1))
    endpoint = QUIC::Endpoint.server(config:, random: Random.new(3), time: NOW, now:)
    connection = nil
    sent = { client: [], server: [] }
    record = ->(side, payload) { sent[side].concat(long_headers(payload)) }
    30.times do
      break if client.handshake_confirmed? && connection&.handshake_confirmed?
      client.transmits(now:).each do |transmit|
        record.(:client, transmit.payload)
        case (route = endpoint.receive(transmit.payload, from: CLIENT, to: SERVER, now:))
        in QUIC::Route::Incoming(handle:)
          hello = endpoint.admit(handle, now:)
          connection = endpoint.accept(hello.handle, tls_config:, keyring: server_keyring(config: tls_config), now:,
            anti_replay: TLS::AntiReplay::Memory.new(now: NOW, warmup: false), app_early_data_context: "app".b) if hello
        else route
        end
      end
      endpoint.each_transmit(now:) do |transmit|
        record.(:server, transmit.payload)
        client.receive(transmit.payload, from: SERVER, now:)
      end
      now += 0.001
    end
    events = [].tap { |all| client.each_event { all << _1 } }
    [connection, sent, events]
  end

  def long_headers(datagram)
    headers = []
    offset = 0
    while offset < datagram.bytesize
      packet = QUIC::Wire::Packet.parse(datagram, offset:, dcid_length: 8, versions: QUIC::Version::SUPPORTED)
      break unless packet.is_a?(QUIC::Wire::Packet::Parsed)
      headers << packet.header if packet.header.is_a?(QUIC::Wire::LongHeader)
      offset = packet.end_offset
    end
    headers
  end

  # RFC 9369 "Compatible Negotiation Requirements": a client that starts
  # in version 1 and offers 2 is taken to 2 by a server that prefers it.
  # The client's Initials go in 2 once it learns it, and its 0-RTT would
  # stay in 1; the server's packets with CRYPTO frames are all in 2.
  def test_a_client_follows_the_server_to_version_2
    tracer = QUICRecovery::RecordingTracer.new
    client = client_connection(config: QUIC::Config.new(versions: [V1, V2]), tracer:)
    server, sent, events = connect(client, config: QUIC::Config.new(versions: [V2, V1]))
    assert client.handshake_confirmed?
    assert_equal [V1.number, V2.number], tracer.of(:version_information).map { _1[:chosen_version] }
    assert_nil client.close_reason
    assert_equal [V2, V2], [client.version, server.version]
    assert_equal V1, sent[:client].first.version
    assert_equal [V2], sent[:client].drop_while { _1.version == V1 }.map(&:version).uniq
    assert_equal [V2], sent[:server].select { _1.type == :handshake }.map(&:version).uniq
    assert_equal [V2], events.grep(QUIC::Event::SessionTicket).map { _1.session.version }.uniq.map { QUIC::Version.find(_1) }
  end

  # A client of version 1 alone stays in it, though the server prefers 2.
  def test_a_client_of_version_1_alone
    client = client_connection(config: QUIC::Config.new(versions: [V1]))
    server, sent, = connect(client, config: QUIC::Config.new(versions: [V2, V1]))
    assert client.handshake_confirmed?
    assert_equal [V1, V1], [client.version, server.version]
    assert_equal [V1], (sent[:client] + sent[:server]).map(&:version).uniq
  end

  # RFC 9368 "Interaction with 0-RTT": a ticket of version 1 resumes
  # nothing on a server that changes to 2; the 0-RTT goes in 1 and is
  # turned down, and the new tickets are of 2.
  def test_0rtt_of_version_1_when_the_server_changes_to_2
    first = client_connection(config: QUIC::Config.new(versions: [V1, V2]))
    _, _, events = connect(first, config: QUIC::Config.new(versions: [V1]))
    session = events.grep(QUIC::Event::SessionTicket).first.session
    assert_equal V1.number, session.version
    client = client_connection(config: QUIC::Config.new(versions: [V1, V2]), session:, early_data: true, now: 1.0, time: NOW + 1)
    assert_equal :pending, client.zero_rtt_state
    stream = client.open_stream
    client.stream_write(stream, "early", fin: true)
    _, sent, events = connect(client, config: QUIC::Config.new(versions: [V2, V1]), now: 1.0)
    assert_equal V2, client.version
    assert_equal :rejected, client.zero_rtt_state
    assert_equal [V1], sent[:client].select { _1.type == :zero_rtt }.map(&:version).uniq
    refute events.grep(QUIC::Event::Connected).first.handshake.resumed
    assert_equal [V2.number], events.grep(QUIC::Event::SessionTicket).map { _1.session.version }.uniq
  end
end

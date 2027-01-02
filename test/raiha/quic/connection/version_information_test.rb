require "test_helper"
require "support/quic_pair"
require "support/quic_recovery"

# RFC 9368 "Version Downgrade Prevention": each end sends its version
# information, and closes with VERSION_NEGOTIATION_ERROR on the peer's when
# it shows a downgrade.
class RaihaQUICConnectionVersionInformationTest < Minitest::Test
  include QUICPair
  include ClassicalClient

  # A Config of `config` whose transport parameters carry `information` in
  # place of the connection's, or what `change` makes of the connection's.
  def claiming(information = nil, change: nil, **config)
    Class.new(QUIC::Config) do
      define_method(:transport_parameters) do |**options|
        parameters = super(**options)
        parameters.with(version_information: change ? change.(parameters.version_information) : information)
      end
    end.new(**config)
  end

  # The supported version that is not `number`.
  def other_than(number) = QUIC::Version::SUPPORTED.map(&:number).find { _1 != number }

  def run_pair(client_config: QUIC::Config.new, server_config: QUIC::Config.new)
    client = client_connection(config: client_config)
    server = server_connection(config: server_config)
    handshake(client, server)
    [client, server]
  end

  def test_each_end_sends_its_version_information
    tracers = %i[client server].to_h { [_1, QUICRecovery::RecordingTracer.new] }
    client = client_connection(tracer: tracers[:client])
    server = server_connection(tracer: tracers[:server])
    handshake(client, server)
    assert client.handshake_confirmed?
    sent = tracers.transform_values { |tracer| tracer.of(:parameters_set).find { _1[:owner] == :local }[:parameters].version_information }
    # Each chooses the version in use, and offers the versions of its Config
    # and a reserved version last (RFC 9368 "Version Information").
    { client:, server: }.each do |side, connection|
      information = sent.fetch(side)
      assert_equal connection.version.number, information.chosen
      assert_equal QUIC::Config.new.versions.map(&:number), information.available[0...-1]
      assert_equal 0x0a0a_0a0a, information.available.last & 0x0f0f_0f0f
    end
  end

  # The client's Available Versions hold the version it says it chose, as
  # RFC 9368 requires, and the one its Initial came in.
  def test_the_client_chooses_another_version_than_its_initial
    choosing_another = lambda do |information|
      other = other_than(information.chosen)
      information.with(chosen: other, available: [other, information.chosen])
    end
    client, server = run_pair(client_config: claiming(change: choosing_another))
    assert_equal QUIC::ErrorCode::VERSION_NEGOTIATION_ERROR, server.close_reason&.code
    assert_equal format("the client's chosen version 0x%08x is not 0x%08x, the version its Initial came in", other_than(client.version.number),
      client.version.number), server.close_reason.reason
  end

  def test_the_server_chooses_another_version_than_the_one_in_use
    client, = run_pair(server_config: claiming(change: ->(information) { information.with(chosen: other_than(information.chosen)) }))
    assert_equal QUIC::ErrorCode::VERSION_NEGOTIATION_ERROR, client.close_reason&.code
    assert_equal format("the server's chosen version 0x%08x is not 0x%08x, the version in use", other_than(client.version.number),
      client.version.number), client.close_reason.reason
  end

  # RFC 9368 "Version Downgrade Prevention": a peer of version 1 alone may
  # send none.
  def test_a_version_1_peer_may_send_none
    v1 = [QUIC::Version::V1]
    client, server = run_pair(client_config: claiming(nil, versions: v1), server_config: claiming(nil, versions: v1))
    assert client.handshake_confirmed?
    assert server.handshake_confirmed?
  end

  # A server's Available Versions may be empty.
  def test_a_server_may_offer_no_version
    client, = run_pair(server_config: claiming(change: ->(information) { information.with(available: []) }))
    assert client.handshake_confirmed?
  end

  # RFC 9369 "Compatible Negotiation Requirements": a client that learned
  # the version drops a server's Initial of another, though it offered it.
  def test_a_packet_of_a_version_not_taken
    tracer = QUICRecovery::RecordingTracer.new
    client = client_connection(config: QUIC::Config.new(versions: [QUIC::Version::V1, QUIC::Version::V2]), tracer:)
    datagram = client.transmits(now: 0.0).first.payload
    first = QUIC::Wire::Packet.parse(datagram, dcid_length: 8, versions: QUIC::Version::SUPPORTED).header
    server = server_connection(source_connection_id: "s".b * 8)
    server.receive(datagram, from: CLIENT, now: 0.0)
    handshake(client, server)
    assert client.handshake_complete?
    assert_equal QUIC::Version::V1, client.version
    v2 = QUIC::Version::V2
    header = QUIC::Wire::LongHeader.new(type: :initial, version: v2, dcid: first.scid, scid: "s".b * 8, token: "".b)
    keys = QUIC::Crypto::Initial.derive(dcid: first.dcid, version: v2).server
    packet = QUIC::Wire::Packet.seal(header, packet_number: 9, packet_number_length: 2, payload: "\x01".b.ljust(1100, "\0".b), keys:)
    dropped = tracer.of(:packet_dropped).size
    client.receive(packet, from: SERVER, now: 1.0)
    assert_equal [:unsupported], tracer.of(:packet_dropped).drop(dropped).map { _1[:reason] }
  end
end

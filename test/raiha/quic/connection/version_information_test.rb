require "test_helper"
require "support/quic_pair"
require "support/quic_recovery"

# RFC 9368 "Version Downgrade Prevention": each end sends its version
# information, and closes with VERSION_NEGOTIATION_ERROR on the peer's when
# it shows a downgrade.
class RaihaQUICConnectionVersionInformationTest < Minitest::Test
  include QUICPair

  VI = QUIC::TransportParameters::VersionInformation
  V2_NUMBER = 0x6b33_43cf

  # A Config whose transport parameters carry `information` in place of the
  # connection's.
  def claiming(information)
    Class.new(QUIC::Config) do
      define_method(:transport_parameters) { |**options| super(**options).with(version_information: information) }
    end.new
  end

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
    # Each offers version 1 and a reserved version last (RFC 9368 "Version
    # Information").
    sent.each_value do |information|
      assert_equal [1, 1], [information.chosen, information.available.first]
      assert_equal [2, 0x0a0a_0a0a], [information.available.size, information.available.last & 0x0f0f_0f0f]
    end
  end

  def test_the_client_chooses_another_version_than_its_initial
    _client, server = run_pair(client_config: claiming(VI.new(chosen: V2_NUMBER, available: [V2_NUMBER, 1])))
    assert_equal QUIC::ErrorCode::VERSION_NEGOTIATION_ERROR, server.close_reason&.code
    assert_equal "the client's chosen version 0x6b3343cf is not 0x00000001, the version its Initial came in", server.close_reason.reason
  end

  def test_the_server_chooses_another_version_than_the_one_in_use
    client, = run_pair(server_config: claiming(VI.new(chosen: V2_NUMBER, available: [V2_NUMBER])))
    assert_equal QUIC::ErrorCode::VERSION_NEGOTIATION_ERROR, client.close_reason&.code
    assert_equal "the server's chosen version 0x6b3343cf is not 0x00000001, the version in use", client.close_reason.reason
  end

  # RFC 9368 "Version Downgrade Prevention": a peer of version 1 alone may
  # send none.
  def test_a_version_1_peer_may_send_none
    client, server = run_pair(client_config: claiming(nil), server_config: claiming(nil))
    assert client.handshake_confirmed?
    assert server.handshake_confirmed?
  end

  # A server's Available Versions may be empty.
  def test_a_server_may_offer_no_version
    client, = run_pair(server_config: claiming(VI.new(chosen: 1, available: [])))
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

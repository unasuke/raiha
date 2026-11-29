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
    assert_equal({ client: VI.new(chosen: 1, available: [1]), server: VI.new(chosen: 1, available: [1]) }, sent)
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
end

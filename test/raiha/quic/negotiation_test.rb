require "test_helper"
require "raiha/quic"

class RaihaQUICNegotiationTest < Minitest::Test
  QUIC = Raiha::QUIC
  V1 = QUIC::Version::V1
  VI = QUIC::TransportParameters::VersionInformation
  # A version this library does not have, which the checks take as any.
  OTHER = QUIC::Version.new(number: 0x6b33_43cf, initial_salt: "".b, label_prefix: "other", packet_types: V1.packet_types,
    retry_key: "".b, retry_nonce: "".b)

  def client = QUIC::Negotiation.client(versions: [V1], chosen: V1)

  def server(original: V1) = QUIC::Negotiation.server(versions: [V1], original:, negotiated: original)

  def assert_violation(reason, violation)
    assert_equal [QUIC::ErrorCode::VERSION_NEGOTIATION_ERROR, QUIC::CryptoStream::FRAME_TYPE, reason],
      [violation&.code, violation&.frame_type, violation&.message]
  end

  def test_what_each_end_sends
    assert_equal VI.new(chosen: 1, available: [1]), client.information
    assert_equal VI.new(chosen: 1, available: [1]), server.information
    assert_equal V1, client.current
    assert_nil client.negotiated
  end

  def test_a_server_checks_the_client_chose_its_initials_version
    assert_nil server.check(VI.new(chosen: 1, available: [1, 0x1a2a_3a4a]))
    assert_violation "the client's chosen version 0x6b3343cf is not 0x00000001, the version its Initial came in",
      server.check(VI.new(chosen: 0x6b33_43cf, available: [0x6b33_43cf]))
  end

  # RFC 9368 "Version Downgrade Prevention", and RFC 9369, which requires a
  # client of version 2 to send it.
  def test_a_server_takes_no_version_information_in_version_1_alone
    assert_nil server.check(nil)
    assert_violation "no version_information in version 0x6b3343cf", server(original: OTHER).check(nil)
  end

  def test_a_client_checks_the_server_chose_the_version_in_use
    assert_nil client.check(VI.new(chosen: 1, available: []))
    assert_nil client.check(nil)
    assert_violation "the server's chosen version 0x6b3343cf is not 0x00000001, the version in use",
      client.check(VI.new(chosen: 0x6b33_43cf, available: [0x6b33_43cf]))
  end

  def test_a_client_checks_the_server_chose_one_it_offered
    offered_other = client.with(available: [0x6b33_43cf])
    assert_violation "the server's chosen version 0x00000001 is none of those offered", offered_other.check(VI.new(chosen: 1, available: [1]))
  end

  def test_a_server_that_switched_sends_its_version_information
    switched = QUIC::Negotiation.client(versions: [V1, OTHER], chosen: V1).with(negotiated: OTHER)
    assert_equal OTHER, switched.current
    assert_violation "no version_information from a server that switched to 0x6b3343cf", switched.check(nil)
  end
end

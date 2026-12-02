require "test_helper"
require "raiha/quic"

class RaihaQUICNegotiationTest < Minitest::Test
  QUIC = Raiha::QUIC
  V1 = QUIC::Version::V1
  VI = QUIC::TransportParameters::VersionInformation
  # A version this library does not have, which the checks take as any.
  OTHER = QUIC::Version.new(number: 0x6b33_43cf, initial_salt: "".b, label_prefix: "other", packet_types: V1.packet_types,
    retry_key: "".b, retry_nonce: "".b)

  # A random source of fixed bytes.
  FIXED = Struct.new(:byte) { def bytes(length) = byte.chr.b * length }.new(0x5b)
  RESERVED = 0x5a5a_5a5a

  def client = QUIC::Negotiation.client(versions: [V1], chosen: V1, random: FIXED)

  def server(original: V1) = QUIC::Negotiation.server(versions: [V1], deployed: [V1], original:, negotiated: original, random: FIXED)

  def assert_violation(reason, violation)
    assert_equal [QUIC::ErrorCode::VERSION_NEGOTIATION_ERROR, QUIC::CryptoStream::FRAME_TYPE, reason],
      [violation&.code, violation&.frame_type, violation&.message]
  end

  def test_what_each_end_sends
    assert_equal VI.new(chosen: 1, available: [1, RESERVED]), client.information
    assert_equal VI.new(chosen: 1, available: [1, RESERVED]), server.information
    assert_equal V1, client.current
    assert_nil client.negotiated
  end

  # RFC 9368: a server's Available Versions are those fully deployed, and
  # empty, with no reserved version to hide it, when none is.
  def test_a_server_offers_the_versions_fully_deployed
    v2 = QUIC::Version::V2
    assert_equal [v2.number, V1.number, RESERVED],
      QUIC::Negotiation.server(versions: [v2, V1], deployed: [v2, V1], original: V1, negotiated: V1, random: FIXED).available
    assert_equal [], QUIC::Negotiation.server(versions: [v2, V1], deployed: [], original: V1, negotiated: V1, random: FIXED).available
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
    switched = QUIC::Negotiation.client(versions: [V1, OTHER], chosen: V1, random: FIXED).with(negotiated: OTHER)
    assert_equal OTHER, switched.current
    assert_violation "no version_information from a server that switched to 0x6b3343cf", switched.check(nil)
  end

  # RFC 9000 "Versions": 0x?a?a?a?a, whatever the bytes.
  def test_reserved_versions
    assert_equal RESERVED, QUIC::Version.reserved(FIXED)
    [0x00, 0xff, 0xa5].each do |byte|
      reserved = QUIC::Version.reserved(Struct.new(:byte) { def bytes(length) = byte.chr.b * length }.new(byte))
      assert_equal 0x0a0a_0a0a, reserved & 0x0f0f_0f0f
      assert_nil QUIC::Version.find(reserved)
    end
  end

  # RFC 9369 "Compatible Negotiation Requirements": the versions of the
  # long header packets each end takes.
  def test_the_versions_taken
    v2 = QUIC::Version::V2
    offering = QUIC::Negotiation.client(versions: [V1, v2], chosen: V1, random: FIXED).with(available: [1, v2.number, RESERVED])
    assert offering.accepts?(:initial, V1)
    assert offering.accepts?(:initial, v2)
    assert offering.accepts?(:handshake, v2)
    refute client.accepts?(:initial, v2), "not offered"
    refute offering.accepts?(:initial, OTHER.with(number: 0x1a2a_3a4a)), "not compatible"
    learned = offering.with(negotiated: v2)
    assert learned.accepts?(:initial, v2)
    refute learned.accepts?(:initial, V1)
    refute learned.accepts?(:handshake, V1)
    switched = QUIC::Negotiation.server(versions: [v2, V1], deployed: [v2, V1], original: V1, negotiated: v2, random: FIXED)
    assert switched.accepts?(:initial, V1)
    assert switched.accepts?(:initial, v2)
    assert switched.accepts?(:zero_rtt, V1)
    refute switched.accepts?(:zero_rtt, v2)
    assert switched.accepts?(:handshake, v2)
    refute switched.accepts?(:handshake, V1)
  end

  # A client of versions 2 and 1 that reacted to a Version Negotiation
  # packet and started again in `chosen`.
  def reacted(chosen = V1) = QUIC::Negotiation.client(versions: [QUIC::Version::V2, V1], chosen: QUIC::Version::V2, random: FIXED)
    .react(chosen, random: FIXED)

  def test_reacting_to_a_version_negotiation
    negotiation = reacted
    assert negotiation.reacted
    assert_equal [QUIC::Version::V2, V1, nil], [negotiation.original, negotiation.chosen, negotiation.negotiated]
    assert_equal [QUIC::Version::V2.number, 1, RESERVED], negotiation.available
  end

  # RFC 9368 "Version Downgrade Prevention", after a Version Negotiation.
  def test_a_client_that_reacted_checks_the_server_versions
    v2 = QUIC::Version::V2
    assert_nil reacted.check(VI.new(chosen: 1, available: [1]))
    assert_violation "no available versions after a Version Negotiation", reacted.check(VI.new(chosen: 1, available: []))
    assert_violation "a Version Negotiation of 0x00000001, 0x6b3343cf, 0x00000001 would have led to 0x6b3343cf, not 0x00000001",
      reacted.check(VI.new(chosen: 1, available: [1, v2.number]))
    # A reserved version in them leads nowhere.
    assert_nil reacted.check(VI.new(chosen: 1, available: [1, RESERVED]))
    assert_violation "no version_information after a Version Negotiation",
      QUIC::Negotiation.client(versions: [V1, v2], chosen: V1, random: FIXED).react(v2, random: FIXED).check(nil)
  end

  # RFC 9368 "Special Handling for QUIC Version 1": a server of version 1
  # alone sends no version information, which stands for version 1 offered
  # alone.
  def test_a_server_of_version_1_alone_after_a_version_negotiation
    assert_nil reacted.check(nil)
  end
end

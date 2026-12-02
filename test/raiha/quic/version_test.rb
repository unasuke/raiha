require "test_helper"
require "raiha/quic"

class RaihaQUICVersionTest < Minitest::Test
  Version = Raiha::QUIC::Version

  def hex(s) = [s].pack("H*")

  # RFC 9001 "Initial Secrets" and "Retry Packet Integrity"; RFC 9000
  # "Long Header Packets".
  def test_v1
    v1 = Version::V1
    assert_equal 1, v1.number
    assert_equal_bin hex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a"), v1.initial_salt
    assert_equal_bin hex("be0c690b9f66575a1d766b54e368c84e"), v1.retry_key
    assert_equal_bin hex("461599d35d632bf2239825bb"), v1.retry_nonce
    assert_equal %w[quic\ key quic\ iv quic\ hp quic\ ku], %w[key iv hp ku].map { |name| v1.label(name) }
    assert_equal [0, 1, 2, 3], Version::LONG_PACKET_TYPES.map { |type| v1.type_bits(type) }
    assert_equal Version::LONG_PACKET_TYPES, (0..3).map { |bits| v1.packet_type(bits) }
    assert Ractor.shareable?(v1)
  end

  # RFC 9369 "Version-Specific Constants".
  def test_v2
    v2 = Version::V2
    assert_equal 0x6b3343cf, v2.number
    assert_equal_bin hex("0dede3def700a6db819381be6e269dcbf9bd2ed9"), v2.initial_salt
    assert_equal_bin hex("8fb4b01b56ac48e260fbcbcead7ccc92"), v2.retry_key
    assert_equal_bin hex("d86969bc2d7c6d9990efb04a"), v2.retry_nonce
    assert_equal %w[quicv2\ key quicv2\ iv quicv2\ hp quicv2\ ku], %w[key iv hp ku].map { |name| v2.label(name) }
    assert_equal({ initial: 0b01, zero_rtt: 0b10, handshake: 0b11, retry: 0b00 }, Version::LONG_PACKET_TYPES.to_h { [_1, v2.type_bits(_1)] })
    assert Ractor.shareable?(v2)
  end

  def test_find
    assert_same Version::V1, Version.find(1)
    assert_same Version::V2, Version.find(0x6b3343cf)
    assert_nil Version.find(0x1a2a3a4a)
    assert_nil Version.find(0)
  end

  # RFC 9369 "Compatibility with QUIC Version 1": versions 1 and 2 are
  # compatible both ways; no version is taken as compatible with itself,
  # nor any other pair (RFC 9368 "Compatible Versions").
  def test_compatible_versions
    assert Version::V1.compatible_with?(Version::V2)
    assert Version::V2.compatible_with?(Version::V1)
    refute Version::V1.compatible_with?(Version::V1)
    refute Version::V2.compatible_with?(Version::V2)
    refute Version::V1.compatible_with?(Version::V1.with(number: 0x1a2a3a4a))
    assert Ractor.shareable?(Version::COMPATIBLE)
  end

  def test_misuse
    assert_raises(ArgumentError) { Version::V1.type_bits(:one_rtt) }
    assert_raises(ArgumentError) { Version::V1.packet_type(4) }
  end
end

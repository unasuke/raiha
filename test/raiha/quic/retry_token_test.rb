require "test_helper"
require "raiha/quic"

# RFC 9000 "Address Validation Using Retry Packets".
class RaihaQUICRetryTokenTest < Minitest::Test
  RetryToken = Raiha::QUIC::RetryToken

  KEY = ("k" * 32).b
  ADDRESS = ["192.0.2.1", 4433].freeze
  NOW = Time.at(1_800_000_000)

  def mint(odcid = "o".b * 8, key: KEY, version: 1, address: ADDRESS, time: NOW)
    RetryToken.mint(key:, original_destination_connection_id: odcid, version:, address:, time:)
  end

  # The ODCID of a token that verifies, nil otherwise.
  def verify(token, key: KEY, address: ADDRESS, time: NOW) = RetryToken.verify(token, key:, address:, time:)&.original_destination_connection_id

  def test_round_trip
    ["".b, "o".b * 8, "x".b * 20].each { |odcid| assert_equal odcid, verify(mint(odcid)) }
    assert_equal 0, mint.getbyte(0)
    assert_equal RetryToken::OVERHEAD + 8, mint.bytesize
  end

  # RFC 9369 "TLS Resumption and NEW_TOKEN Tokens": the token carries the
  # version of the Retry it came in, under the MAC.
  def test_the_version
    token = mint(version: 0x6b33_43cf)
    assert_equal RetryToken::Verified.new(original_destination_connection_id: "o".b * 8, version: 0x6b33_43cf),
      RetryToken.verify(token, key: KEY, address: ADDRESS, time: NOW)
    changed = token.dup.tap { _1.setbyte(12, _1.getbyte(12) ^ 1) }
    assert_nil verify(changed)
  end

  # Only from the same address, with the same key, before it expires.
  def test_bound_to_the_address_the_key_and_the_time
    token = mint
    assert_nil verify(token, address: ["192.0.2.1", 4434])
    assert_nil verify(token, address: ["192.0.2.2", 4433])
    assert_nil verify(token, key: ("j" * 32).b)
    assert_equal "o".b * 8, verify(token, time: NOW + RetryToken::LIFETIME)
    assert_nil verify(token, time: NOW + RetryToken::LIFETIME + 1)
  end

  def test_anything_else_is_nil
    token = mint
    assert_nil verify("".b)
    assert_nil verify(token.byteslice(0, RetryToken::OVERHEAD - 1))
    flipped = token.dup.tap { _1.setbyte(5, _1.getbyte(5) ^ 1) }
    assert_nil verify(flipped)
    # Another kind, with a MAC that matches it.
    other = "\x01".b + token.byteslice(1, token.bytesize - 33)
    other += Raiha::QUIC::Crypto::Mac.digest(KEY, other + "192.0.2.1\0".b + [4433].pack("n"))
    assert_nil verify(other)
  end

  # A length that does not match the bytes there, with a valid MAC.
  def test_a_wrong_length
    body = [0, NOW.to_i + 10, 1, 9].pack("CQ>NC") + "o".b * 8
    token = body + Raiha::QUIC::Crypto::Mac.digest(KEY, body + "192.0.2.1\0".b + [4433].pack("n"))
    assert_nil verify(token)
  end
end

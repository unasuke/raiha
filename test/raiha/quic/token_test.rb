require "test_helper"
require "raiha/quic"

class RaihaQUICTokenTest < Minitest::Test
  Token = Raiha::QUIC::Token

  def token = Token.new(value: "t".b * 40, version: 1)

  def test_a_value_of_its_version
    assert_equal ["t".b * 40, 1], [token.value, token.version]
    assert token.value.frozen?
    assert_equal Encoding::BINARY, Token.new(value: +"t", version: 1).value.encoding
    assert Ractor.shareable?(Ractor.make_shareable(token))
  end

  # An application keeps it as plain values.
  def test_to_h_and_back
    assert_equal({ value: "t".b * 40, version: 1 }, token.to_h)
    assert_equal token, Token.from_h(token.to_h)
  end

  def test_misuse
    [{ value: "".b, version: 1 }, { value: nil, version: 1 }, { value: "t", version: 0 }, { value: "t", version: 1 << 32 },
     { value: "t", version: "1" }].each do |fields|
      assert_raises(ArgumentError, fields.inspect) { Token.new(**fields) }
    end
    [nil, [], { value: "t" }, { version: 1 }, { value: 1, version: 1 }, { value: "t", version: nil }].each do |hash|
      assert_raises(ArgumentError, hash.inspect) { Token.from_h(hash) }
    end
    assert_equal "a token lacks version", assert_raises(ArgumentError) { Token.from_h({ value: "t" }) }.message
  end
end

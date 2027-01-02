require "test_helper"
require "raiha/tls"

class RaihaTLSHybridGroupTest < Minitest::Test
  TLS = Raiha::TLS
  HybridGroup = TLS::HybridGroup

  def group = HybridGroup.find(:X25519MLKEM768)

  # SecP256r1MLKEM768, which raiha does not have: ECDH comes first.
  def ecdh_first = HybridGroup.new(name: :SecP256r1MLKEM768, kem: :mlkem768, ecdh: :secp256r1, order: %i[ecdh kem])

  def test_find
    assert_equal :X25519MLKEM768, group.name
    assert_equal [:mlkem768, :x25519], [group.kem, group.ecdh]
    %i[x25519 secp256r1 secp384r1 SecP256r1MLKEM768].each { |name| assert_nil HybridGroup.find(name), name }
  end

  # RFC 10024 "Client Share" and "Server Share": 1184 and 32 bytes, and
  # 1088 and 32, ML-KEM first.
  def test_the_shares_of_x25519mlkem768
    client = ["k".b * 1184, "e".b * 32]
    server = ["c".b * 1088, "e".b * 32]
    assert_equal client, group.split_client_share(client.join)
    assert_equal server, group.split_server_share(server.join)
    assert_equal_bin client.join, group.join(kem: client.first, ecdh: client.last)
    assert_equal_bin "k".b * 32 + "e".b * 32, group.join(kem: "k".b * 32, ecdh: "e".b * 32)
  end

  # The same sections for SecP256r1MLKEM768: 65 bytes and then the same of
  # ML-KEM.
  def test_the_shares_of_a_group_with_ecdh_first
    client = ["k".b * 1184, "e".b * 65]
    assert_equal_bin client.reverse.join, ecdh_first.join(kem: client.first, ecdh: client.last)
    assert_equal client, ecdh_first.split_client_share(client.reverse.join)
    server = ["c".b * 1088, "e".b * 65]
    assert_equal server, ecdh_first.split_server_share(server.reverse.join)
  end

  def test_shares_of_another_length
    [0, 32, 1120, 1184, 1215, 1217].each { |length| assert_nil group.split_client_share("k".b * length), length }
    [0, 32, 1088, 1119, 1121, 1216].each { |length| assert_nil group.split_server_share("c".b * length), length }
  end

  # `join` gives a String of its own: the parts are cleared after it.
  def test_join_keeps_nothing_of_the_parts
    parts = { kem: "k".b * 32, ecdh: "e".b * 32 }
    joined = group.join(**parts)
    parts.each_value(&:clear)
    assert_equal_bin "k".b * 32 + "e".b * 32, joined
    refute joined.frozen?
  end

  def test_shareable
    assert Ractor.shareable?(HybridGroup::GROUPS)
  end
end

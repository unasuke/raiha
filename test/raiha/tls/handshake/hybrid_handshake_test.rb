require "test_helper"
require "support/tcp_pair"

# What a handshake makes of key shares of X25519MLKEM768 that are not as
# they should be (RFC 10024).
class RaihaTLSHybridHandshakeTest < Minitest::Test
  TLS = Raiha::TLS
  Pair = TLSPair
  Extension = TLS::Extension
  GROUPS = %i[X25519MLKEM768 x25519].freeze

  # A server's provider whose share is changed before it is sent.
  class ChangingKEM < TLS::KeyExchange::OpenSSL
    def initialize(&change) = @change = change

    def encapsulate(group, peer_public_bytes)
      share, secret = super
      [@change.call(share), secret]
    end
  end

  def setup
    skip "OpenSSL has no ML-KEM" unless TLS::Crypto::MLKEM.available?(:mlkem768)
  end

  def parse(bytes) = TLS::Handshake.parse(bytes, registry: Extension::Registry::BUILTIN)

  def failure(machine) = machine.each_event.grep(TLS::Event::Failed).first&.then { |f| [f.alert, f.reason] }

  # GREASE, then the key shares in the order of supported_groups.
  def test_the_order_of_the_key_shares
    config = Pair.client_config(groups: [*GROUPS, :secp256r1], key_share_groups: GROUPS.reverse)
    ch = parse(Pair.client(config:).outputs.first.bytes)
    grease, *groups = ch.extension(10).named_group_list
    assert_equal [0x11ec, 0x001d, 0x0017], groups
    assert_equal [grease, 0x11ec, 0x001d], ch.extension(51).client_shares.map(&:group)
    assert_equal [1, 1216, 32], ch.extension(51).client_shares.map { _1.key_exchange.bytesize }
  end

  def serve(&change)
    ch = parse(Pair.client(config: Pair.client_config(groups: GROUPS)).outputs.first.bytes)
    ch = ch.with(extensions: ch.extensions.map do |ext|
      next ext unless ext.extension_type == 51
      Extension::KeyShare::CH.new(client_shares: ext.client_shares.map { |s| (s.group == 0x11ec) ? s.with(key_exchange: change.call(s.key_exchange)) : s })
    end)
    failure(Pair.server(ch.encode, config: Pair.server_config(groups: GROUPS)))
  end

  def test_an_invalid_share_of_the_client
    invalid = [:illegal_parameter, :invalid_key_share]
    assert_nil serve { _1 }
    assert_equal invalid, serve { _1.byteslice(0, 1215) }
    assert_equal invalid, serve { _1 + "\x00".b }
    # X25519 would give an all-zero secret.
    assert_equal invalid, serve { _1.byteslice(0, 1184) + "\x00".b * 32 }
    # A coefficient of 4095, past q.
    assert_equal invalid, serve { "\xff\xff".b + _1.byteslice(2..) }
  end

  def client_given(&change)
    config = Pair.server_config(groups: GROUPS)
    keyring = Pair.server_keyring(config:, key_exchange: ChangingKEM.new(&change))
    client = Pair.client(config: Pair.client_config(groups: GROUPS))
    Pair.deliver(Pair.server(client.outputs.first.bytes, config:, keyring:).outputs.grep(TLS::Output::Message).first(1), client)
    failure(client)
  end

  def test_an_invalid_share_of_the_server
    invalid = [:illegal_parameter, :invalid_key_share]
    assert_equal invalid, client_given { _1.byteslice(0, 1119) }
    assert_equal invalid, client_given { _1 + "\x00".b }
    assert_equal invalid, client_given { _1.byteslice(0, 1088) + "\x00".b * 32 }
  end

  # ML-KEM does not say that a ciphertext of the right length is wrong, it
  # gives another secret: the client goes on and cannot open the server's
  # first protected record.
  def test_a_changed_ciphertext_ends_at_the_first_record
    config = Pair.server_config(groups: GROUPS)
    change = ->(share) { share.dup.tap { _1.setbyte(0, _1.getbyte(0) ^ 1) } }
    server = TCPPair.server(config:, keyring: Pair.server_keyring(config:, key_exchange: ChangingKEM.new(&change)))
    client = TCPPair.client(config: Pair.client_config(groups: GROUPS))
    server.receive(TCPPair.take(client), now: Pair::NOW)
    client.receive(TCPPair.take(server), now: Pair::NOW)
    assert client.failed?
    assert_includes TCPPair.events(client), TLS::Event::Failed.new(alert: :bad_record_mac, reason: :bad_record_mac)
  end
end

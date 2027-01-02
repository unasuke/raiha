require "test_helper"
require "support/tls_pair"

# The group a server takes, and when it asks for a key share by
# HelloRetryRequest: in the order of its `groups:`, a hybrid group being
# worth the round trip and any other not.
class RaihaTLSGroupSelectionTest < Minitest::Test
  TLS = Raiha::TLS
  Pair = TLSPair
  Extension = TLS::Extension
  SEED = "\x11".b * 32
  HYBRID = :X25519MLKEM768
  DIRECT = [:message, :initial, 2].freeze

  def needs_mlkem = TLS::Crypto::MLKEM.available?(:mlkem768) || skip("OpenSSL has no ML-KEM")

  # The group both sides end up with, and whether a HelloRetryRequest asked
  # for it.
  def negotiate(server:, client:, shares:)
    config = Pair.client_config(groups: client, key_share_groups: shares)
    pair = Pair.run(Pair.client(config:), { config: Pair.server_config(groups: server) })
    assert pair.client.complete? && pair.server.complete?
    assert_equal pair.client.group, pair.server.group
    hellos = Pair.shape(pair.server_outputs).count(DIRECT)
    assert_includes 1..2, hellos
    [pair.server.group, (hellos == 2) ? :retry : :direct]
  end

  def test_classical_groups
    both = %i[x25519 secp256r1]
    assert_equal [:x25519, :direct], negotiate(server: both, client: both, shares: both)
    # Not our first, but there is a share for it.
    assert_equal [:secp256r1, :direct], negotiate(server: both, client: both, shares: %i[secp256r1])
    assert_equal [:secp256r1, :retry], negotiate(server: %i[secp256r1], client: both, shares: %i[x25519])
    assert_equal [:secp256r1, :retry], negotiate(server: %i[secp256r1 secp384r1], client: %i[x25519 secp384r1 secp256r1], shares: %i[x25519])
  end

  def test_a_hybrid_group_with_a_share
    needs_mlkem
    both = [HYBRID, :x25519]
    assert_equal [HYBRID, :direct], negotiate(server: both, client: both, shares: both)
    assert_equal [HYBRID, :direct], negotiate(server: [:x25519, HYBRID], client: both, shares: [HYBRID])
    assert_equal [:x25519, :direct], negotiate(server: [:x25519, HYBRID], client: both, shares: both)
    assert_equal [:x25519, :direct], negotiate(server: %i[x25519], client: both, shares: both)
  end

  # A client that names the hybrid group without a share for it is asked for
  # one only by a server that prefers it to the group it has a share for.
  def test_a_hybrid_group_without_a_share
    needs_mlkem
    client = [HYBRID, :x25519, :secp256r1]
    assert_equal [HYBRID, :retry], negotiate(server: [HYBRID, :x25519], client:, shares: %i[x25519])
    assert_equal [:x25519, :direct], negotiate(server: [:x25519, HYBRID], client:, shares: %i[x25519])
    # Preferred to x25519, though not first.
    assert_equal [HYBRID, :retry], negotiate(server: [:secp256r1, HYBRID, :x25519], client:, shares: %i[x25519])
    assert_equal [:secp256r1, :direct], negotiate(server: [:secp256r1, HYBRID, :x25519], client:, shares: %i[secp256r1])
    # Not offered by the client.
    assert_equal [:x25519, :direct], negotiate(server: [HYBRID, :x25519], client: %i[x25519], shares: %i[x25519])
  end

  # An empty key_share asks the server to choose (RFC 9846 "Key Share").
  def test_no_share_at_all
    needs_mlkem
    groups = [HYBRID, :secp256r1, :x25519]
    ch = TLS::Handshake.parse(Pair.client(config: Pair.client_config(groups:)).outputs.first.bytes, registry: Extension::Registry::BUILTIN)
    ch = ch.with(extensions: ch.extensions.map { |ext| (ext.extension_type == 51) ? Extension::KeyShare::CH.new(client_shares: []) : ext })
    { groups => 0x11ec, %i[secp256r1 x25519] => 0x0017, %i[x25519 secp256r1] => 0x001d }.each do |server_groups, id|
      server = Pair.server(ch.encode, config: Pair.server_config(groups: server_groups))
      hrr = TLS::Handshake.parse(server.outputs.first.bytes, registry: Extension::Registry::BUILTIN)
      assert hrr.hello_retry_request?
      assert_equal id, hrr.extension(51).selected_group
    end
  end

  def events(machine) = machine.each_event.to_a

  # Asking for the hybrid group costs the client its 0-RTT, not its session.
  def test_0rtt_is_lost_and_the_session_is_not
    needs_mlkem
    client_config = Pair.client_config(groups: [HYBRID, :x25519], key_share_groups: %i[x25519])
    config = Pair.server_config(groups: [HYBRID, :x25519], ticket_key: SEED, max_early_data_size: 1024)
    first = Pair.run(Pair.client(config: client_config), { config: })
    Pair.deliver(first.server_outputs.select { |output| output.is_a?(TLS::Output::Message) && output.epoch == :application }, first.client)
    session = events(first.client).grep(TLS::Event::NewSessionTicket).first.session
    later = Pair::NOW + 60
    pair = Pair.run(Pair.client(config: client_config, session:, early_data: true, now: later), { config: }, now: later)
    assert_equal [HYBRID, HYBRID], [pair.client.group, pair.server.group]
    [pair.client, pair.server].each do |machine|
      all = events(machine)
      assert_equal [:hello_retry_request], all.grep(TLS::Event::EarlyDataRejected).map(&:reason)
      complete = all.grep(TLS::Event::HandshakeComplete).first
      assert complete.resumed
      refute complete.early_data_accepted
    end
  end

  # The groups in the server's EncryptedExtensions, or nil. The client,
  # which makes no use of them, completes either way.
  def encrypted_groups(server:, client:, shares:)
    config = Pair.client_config(groups: client, key_share_groups: shares)
    pair = Pair.run(Pair.client(config:), { config: Pair.server_config(groups: server) })
    assert pair.client.complete? && pair.server.complete?
    message = pair.server_outputs.grep(TLS::Output::Message).find { |output| output.bytes.getbyte(0) == 8 }
    TLS::Handshake.parse(message.bytes, registry: Extension::Registry::BUILTIN).extension(10)&.named_group_list
  end

  # RFC 9846 "Supported Groups": all the server's groups, when it prefers
  # one to the group in use.
  def test_supported_groups_in_encrypted_extensions
    both = %i[x25519 secp256r1]
    assert_nil encrypted_groups(server: both, client: both, shares: both)
    assert_nil encrypted_groups(server: %i[secp256r1 x25519], client: both, shares: both)
    assert_equal [0x001d, 0x0018, 0x0017], encrypted_groups(server: %i[x25519 secp384r1 secp256r1], client: both, shares: %i[secp256r1])
    # After a HelloRetryRequest as well, for our first group or another.
    assert_nil encrypted_groups(server: %i[secp256r1], client: both, shares: %i[x25519])
    assert_equal [0x0018, 0x0017], encrypted_groups(server: %i[secp384r1 secp256r1], client: both, shares: %i[x25519])
  end

  def test_supported_groups_with_a_hybrid_group
    needs_mlkem
    groups = [HYBRID, :x25519]
    assert_nil encrypted_groups(server: groups, client: groups, shares: groups)
    assert_nil encrypted_groups(server: groups, client: groups, shares: %i[x25519])
    assert_equal [0x11ec, 0x001d], encrypted_groups(server: groups, client: %i[x25519], shares: %i[x25519])
  end
end

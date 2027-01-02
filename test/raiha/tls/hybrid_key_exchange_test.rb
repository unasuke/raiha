require "test_helper"
require "raiha/tls"

# X25519MLKEM768 by the default key exchange provider (RFC 10024).
class RaihaTLSHybridKeyExchangeTest < Minitest::Test
  TLS = Raiha::TLS
  Crypto = TLS::Crypto
  Failure = TLS::KeyExchange::Failure
  GROUP = :X25519MLKEM768

  # Stands between the provider and OpenSSL for the thread of a test that
  # sets `Thread.current[:raiha_hybrid_probe]`: it keeps the shared secrets
  # of the parts, and has ML-KEM fail when `fails` is set. A prepended
  # module stays once the test is over.
  class Probe < Struct.new(:secrets, :mlkem_calls, :fails)
    def self.current = Thread.current[:raiha_hybrid_probe]

    def mlkem
      self.mlkem_calls += 1
      raise Crypto::MLKEM::Failure, "no random bytes" if fails
      yield
    end

    def keep(secret) = secret.tap { secrets << _1 if _1 }
  end

  module ProbedECDH
    def derive(...) = (probe = Probe.current) ? probe.keep(super) : super
  end

  module ProbedMLKEM
    def encapsulate(...) = (probe = Probe.current) ? probe.mlkem { super.tap { |_, secret| probe.keep(secret) } } : super
    def decapsulate(...) = (probe = Probe.current) ? probe.mlkem { probe.keep(super) } : super
  end

  Crypto::ECDH.singleton_class.prepend(ProbedECDH)
  Crypto::MLKEM.singleton_class.prepend(ProbedMLKEM)

  def setup
    skip "OpenSSL has no ML-KEM" unless Crypto::MLKEM.available?(:mlkem768)
    @provider = TLS::KeyExchange::OpenSSL.new
    @client = @provider.generate(GROUP)
  end

  def probed(fails: false)
    probe = Thread.current[:raiha_hybrid_probe] = Probe.new([], 0, fails)
    yield probe
  ensure
    Thread.current[:raiha_hybrid_probe] = nil
  end

  # A client share whose first coefficient of ML-KEM is q = 3329, which
  # FIPS 203 refuses.
  def invalid_mlkem(share) = [0x01, (share.getbyte(1) & 0xf0) | 0x0d].pack("C*") + share.byteslice(2..)

  def invalid_x25519(share) = share.byteslice(0...-32) + "\x00".b * 32

  def test_the_lengths
    share, secret = @provider.encapsulate(GROUP, @client.public_bytes)
    assert_equal [1216, 1120, 64], [@client.public_bytes, share, secret].map(&:bytesize)
    assert_equal_bin secret, @provider.decapsulate(@client, share)
    refute_equal @client.public_bytes, @provider.generate(GROUP).public_bytes
  end

  # OpenSSL has the group as one key of its own, made apart from raiha.
  def test_against_the_key_of_openssl
    share, secret = OpenSSL::PKey.new_raw_public_key("X25519MLKEM768", @client.public_bytes).encapsulate
    assert_equal_bin secret, @provider.decapsulate(@client, share)
    key = OpenSSL::PKey.generate_key("X25519MLKEM768")
    share, secret = @provider.encapsulate(GROUP, key.raw_public_key)
    assert_equal_bin secret, key.decapsulate(share)
  end

  def test_an_invalid_client_share
    share = @client.public_bytes
    [share.byteslice(0...-1), share + "\x00".b, "".b, invalid_x25519(share), invalid_mlkem(share), invalid_x25519(invalid_mlkem(share))].each do |invalid|
      assert_nil @provider.encapsulate(GROUP, invalid)
    end
  end

  def test_an_invalid_server_share
    share, = @provider.encapsulate(GROUP, @client.public_bytes)
    [share.byteslice(0...-1), share + "\x00".b, "".b, invalid_x25519(share)].each do |invalid|
      assert_nil @provider.decapsulate(@client, invalid)
    end
  end

  # An ML-KEM ciphertext changed on the way is not told apart: the secret
  # is another, and the handshake fails at the next record.
  def test_a_changed_ciphertext
    share, secret = @provider.encapsulate(GROUP, @client.public_bytes)
    share.setbyte(0, share.getbyte(0) ^ 1)
    other = @provider.decapsulate(@client, share)
    assert_equal 64, other.bytesize
    refute_equal secret.byteslice(0, 32), other.byteslice(0, 32)
    assert_equal_bin secret.byteslice(32, 32), other.byteslice(32, 32)
  end

  def test_a_failure_of_mlkem
    share, = @provider.encapsulate(GROUP, @client.public_bytes)
    probed(fails: true) do
      [-> { @provider.encapsulate(GROUP, @client.public_bytes) }, -> { @provider.decapsulate(@client, share) }].each do |call|
        assert_equal "no random bytes", assert_raises(Failure, &call).message
      end
    end
  end

  # An invalid X25519 key is the peer's fault, whatever ML-KEM would do: it
  # is not called.
  def test_x25519_comes_first
    share, = @provider.encapsulate(GROUP, @client.public_bytes)
    probed(fails: true) do |probe|
      assert_nil @provider.encapsulate(GROUP, invalid_x25519(@client.public_bytes))
      assert_nil @provider.decapsulate(@client, invalid_x25519(share))
      assert_equal 0, probe.mlkem_calls
    end
  end

  # The secrets of the parts are cleared, also when the other part fails.
  def test_the_secrets_of_the_parts_are_cleared
    probed do |probe|
      share, = @provider.encapsulate(GROUP, @client.public_bytes)
      @provider.decapsulate(@client, share)
      assert_equal 4, probe.secrets.size
      assert_nil @provider.encapsulate(GROUP, invalid_mlkem(@client.public_bytes))
      assert_equal 5, probe.secrets.size
      probe.fails = true
      assert_raises(Failure) { @provider.encapsulate(GROUP, @client.public_bytes) }
      assert_raises(Failure) { @provider.decapsulate(@client, share) }
      assert_equal [""] * 7, probe.secrets
    end
  end

  def test_inspect_hides_both_private_keys
    assert_includes @client.inspect, "private_key=[masked]"
    assert_match(/kem=\[masked\], ecdh=\[masked\]/, @client.private_key.inspect)
  end
end

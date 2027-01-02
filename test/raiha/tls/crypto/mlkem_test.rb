require "test_helper"
require "raiha/tls"

class RaihaTLSCryptoMLKEMTest < Minitest::Test
  MLKEM = Raiha::TLS::Crypto::MLKEM
  LENGTHS = MLKEM::PARAMETER_SETS.fetch(:mlkem768)

  private def needs_mlkem = (skip "OpenSSL has no ML-KEM" unless MLKEM.available?(:mlkem768))

  # The tests of ML-KEM are skipped where OpenSSL has none. CI has to have
  # it, so that they run somewhere.
  def test_ci_has_mlkem
    skip "only on GitHub Actions" unless ENV["GITHUB_ACTIONS"]
    assert MLKEM.available?(:mlkem768)
  end

  def test_both_sides_agree
    needs_mlkem
    key = MLKEM.generate(:mlkem768)
    public_bytes = MLKEM.public_bytes(key)
    ciphertext, secret = MLKEM.encapsulate(:mlkem768, public_bytes)
    assert_equal_bin secret, MLKEM.decapsulate(key, ciphertext)
    assert_equal [LENGTHS.public_key_length, LENGTHS.ciphertext_length, LENGTHS.shared_secret_length],
      [public_bytes, ciphertext, secret].map(&:bytesize)
    refute_equal [ciphertext, secret], MLKEM.encapsulate(:mlkem768, public_bytes)
  end

  def test_a_key_from_a_seed
    needs_mlkem
    seed = Random.new(1).bytes(64)
    key = MLKEM.generate(:mlkem768, seed:)
    again = MLKEM.generate(:mlkem768, seed:)
    assert_equal_bin MLKEM.public_bytes(key), MLKEM.public_bytes(again)
    ciphertext, secret = MLKEM.encapsulate(:mlkem768, MLKEM.public_bytes(key))
    assert_equal_bin secret, MLKEM.decapsulate(again, ciphertext)
    refute_equal MLKEM.public_bytes(key), MLKEM.public_bytes(MLKEM.generate(:mlkem768))
  end

  # FIPS 203 "Encapsulation key check": the length, and each of the 768
  # coefficients of 12 bits, which has to be below q = 3329.
  def test_invalid_encapsulation_keys
    needs_mlkem
    public_bytes = MLKEM.public_bytes(MLKEM.generate(:mlkem768))
    assert_nil MLKEM.encapsulate(:mlkem768, "".b)
    assert_nil MLKEM.encapsulate(:mlkem768, public_bytes.byteslice(0...-1))
    assert_nil MLKEM.encapsulate(:mlkem768, public_bytes + "\0".b)
    first_coefficient = ->(value) { [value & 0xff, (public_bytes.getbyte(1) & 0xf0) | (value >> 8)].pack("C*") + public_bytes.byteslice(2..) }
    refute_nil MLKEM.encapsulate(:mlkem768, first_coefficient.(3328))
    assert_nil MLKEM.encapsulate(:mlkem768, first_coefficient.(3329))
    last_coefficient = public_bytes.byteslice(0, 1151) + "\xff".b + public_bytes.byteslice(1152..)
    assert_nil MLKEM.encapsulate(:mlkem768, last_coefficient)
  end

  # FIPS 203 implicit rejection: a ciphertext changed on the way gives
  # another secret, the same each time, and no error.
  def test_a_ciphertext_not_made_for_the_key
    needs_mlkem
    key = MLKEM.generate(:mlkem768)
    ciphertext, secret = MLKEM.encapsulate(:mlkem768, MLKEM.public_bytes(key))
    ciphertext.setbyte(0, ciphertext.getbyte(0) ^ 1)
    rejected = MLKEM.decapsulate(key, ciphertext)
    assert_equal LENGTHS.shared_secret_length, rejected.bytesize
    refute_equal secret, rejected
    assert_equal_bin rejected, MLKEM.decapsulate(key, ciphertext)
  end

  # What is not for the peer's value raises Failure. OpenSSL refuses a
  # ciphertext of another length, which stands for a failure of its own in
  # decapsulate; in encapsulate, a key that fails once it has been read.
  def test_failures
    needs_mlkem
    key = MLKEM.generate(:mlkem768)
    error = assert_raises(MLKEM::Failure) { MLKEM.decapsulate(key, "\0".b * (LENGTHS.ciphertext_length - 1)) }
    assert_match(/decapsulate/, error.message)
    # A prepended module stays once the test is over, so it counts only for
    # the thread of this test.
    OpenSSL::PKey::PKey.prepend(Module.new do
      def encapsulate
        raise OpenSSL::PKey::PKeyError, "no random bytes" if Thread.current[:raiha_encapsulate_fails]
        super
      end
    end)
    Thread.current[:raiha_encapsulate_fails] = true
    error = assert_raises(MLKEM::Failure) { MLKEM.encapsulate(:mlkem768, MLKEM.public_bytes(key)) }
    assert_equal "no random bytes", error.message
  ensure
    Thread.current[:raiha_encapsulate_fails] = nil
  end

  # An OpenSSL without the algorithm, or a gem without `encapsulate`, makes
  # a parameter set unavailable, and raises nothing.
  def test_unavailable
    unknown = LENGTHS.with(openssl_name: "ML-KEM-0")
    assert_equal false, MLKEM.send(:supported?, unknown)
    assert_includes [true, false], MLKEM.available?(:mlkem768)
  end

  def test_unsupported_parameter_set
    [-> { MLKEM.available?(:mlkem512) }, -> { MLKEM.generate(:mlkem512) }, -> { MLKEM.encapsulate(:mlkem512, "".b) }].each do |call|
      error = assert_raises(ArgumentError, &call)
      assert_equal "unsupported parameter set: :mlkem512", error.message
    end
  end
end

# frozen_string_literal: true

module Raiha::TLS::Test
  # A key exchange provider that uses one fixed private key per group, so
  # that tests can reproduce the key shares of RFC 8448. It reuses key
  # shares, which RFC 9846 forbids: never use it outside tests.
  #
  # The key of a hybrid group is `{ kem: seed, ecdh: private_key }`, the 64
  # bytes an ML-KEM key is made from and the ECDH private key. It fixes what
  # a client sends; a server's share is new each time, as OpenSSL takes no
  # randomness for `encapsulate`.
  class FixedKEM
    def initialize(private_keys)
      @private_keys = private_keys.dup.freeze
      @provider = Raiha::TLS::KeyExchange::OpenSSL.new
    end

    def supported_groups = @private_keys.keys

    def generate(group)
      fixed = @private_keys.fetch(group) { raise ArgumentError, "no fixed key for #{group.inspect}" }
      return generate_hybrid(Raiha::TLS::HybridGroup::GROUPS.fetch(group), fixed) unless fixed.is_a?(String)
      key = Raiha::TLS::Crypto::ECDH.private_key(group, fixed)
      public_bytes = Raiha::TLS::Crypto::ECDH.public_bytes(group, key).freeze
      Raiha::TLS::KeyExchange::KeyPair.new(group:, public_bytes:, private_key: key)
    end

    def encapsulate(group, peer_public_bytes)
      return @provider.encapsulate(group, peer_public_bytes) if Raiha::TLS::HybridGroup.find(group)
      key_pair = generate(group)
      shared_secret = decapsulate(key_pair, peer_public_bytes) or return nil
      [key_pair.public_bytes, shared_secret]
    end

    def decapsulate(key_pair, ciphertext) = @provider.decapsulate(key_pair, ciphertext)

    private def generate_hybrid(hybrid, fixed)
      key = Raiha::TLS::KeyExchange::HybridKey.new(kem: Raiha::TLS::Crypto::MLKEM.generate(hybrid.kem, seed: fixed.fetch(:kem)),
        ecdh: Raiha::TLS::Crypto::ECDH.private_key(hybrid.ecdh, fixed.fetch(:ecdh)))
      public_bytes = hybrid.join(kem: Raiha::TLS::Crypto::MLKEM.public_bytes(key.kem),
        ecdh: Raiha::TLS::Crypto::ECDH.public_bytes(hybrid.ecdh, key.ecdh)).freeze
      Raiha::TLS::KeyExchange::KeyPair.new(group: hybrid.name, public_bytes:, private_key: key)
    end
  end
end

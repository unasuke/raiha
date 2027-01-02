# frozen_string_literal: true

require_relative "crypto"

module Raiha::TLS
  # A hybrid group of RFC 9954: the key exchange is ML-KEM and ECDH at once,
  # and holds as long as either of them does. `kem` names a parameter set of
  # Crypto::MLKEM and `ecdh` a group of Crypto::ECDH. What goes on the wire,
  # and the shared secret, is the two parts one after the other in `order`.
  class HybridGroup < Data.define(:name, :kem, :ecdh, :order)
    # RFC 10024. Its other two groups put ECDH first.
    GROUPS = {
      X25519MLKEM768: new(name: :X25519MLKEM768, kem: :mlkem768, ecdh: :x25519, order: %i[kem ecdh].freeze),
    }.freeze #: Hash[Symbol, HybridGroup]

    # The hybrid group `name`, or nil for a group that is not one.
    def self.find(name) = GROUPS[name]

    # Two public keys, a ciphertext and a public key, or two shared secrets
    # as one new String.
    def join(kem:, ecdh:) = (order.first == :kem ? [kem, ecdh] : [ecdh, kem]).join

    # The client's ML-KEM encapsulation key and its ECDH public key, or nil
    # when `bytes` are not as long as the two are together.
    def split_client_share(bytes) = split(bytes, parameter_set.public_key_length)

    # The server's ML-KEM ciphertext and its ECDH public key, or nil as
    # above.
    def split_server_share(bytes) = split(bytes, parameter_set.ciphertext_length)

    private def parameter_set = Crypto::MLKEM::PARAMETER_SETS.fetch(kem)

    private def split(bytes, kem_length)
      ecdh_length = Crypto::ECDH.public_length(ecdh)
      return nil unless bytes.bytesize == kem_length + ecdh_length
      if order.first == :kem
        [bytes.byteslice(0, kem_length), bytes.byteslice(kem_length, ecdh_length)] #: [String, String]
      else
        [bytes.byteslice(ecdh_length, kem_length), bytes.byteslice(0, ecdh_length)] #: [String, String]
      end
    end
  end
end

# frozen_string_literal: true

require_relative "crypto"
require_relative "hybrid_group"
require_relative "masked_inspect"

module Raiha::TLS
  # Key exchange in the shape of a KEM, since that is what RFC 9846 now
  # describes and what the post-quantum hybrids are: the client sends a
  # public key, the server encapsulates to it and returns a ciphertext. For
  # ECDH the server's "ciphertext" is its own fresh public key, and for a
  # hybrid group it is the ciphertext of ML-KEM together with that key.
  #
  # A provider answers `supported_groups`, `generate(group)`,
  # `encapsulate(group, peer_public_bytes)` and `decapsulate(key_pair,
  # ciphertext)`. It must generate a fresh key pair for every connection:
  # RFC 9846 forbids reusing a key share, although a peer that does so must
  # still be accepted, as RFC 8446 allowed it. `encapsulate` and
  # `decapsulate` return nil for bytes from the peer that are not a valid key
  # of the group; the state machine answers with illegal_parameter. They raise
  # Failure when they cannot go on for a reason that is not the peer's; the
  # state machine answers with internal_error, as RFC 10024 asks of a
  # decapsulation that fails.
  module KeyExchange
    # A key exchange that failed on our side. Its message goes to the tracer
    # of the handshake, so it has no key, secret or ciphertext in it.
    class Failure < StandardError; end

    class KeyPair < Data.define(:group, :public_bytes, :private_key)
      include MaskedInspect

      def masked_members = %i[private_key]
    end

    # The private keys of a hybrid group: one of ML-KEM, one of ECDH.
    class HybridKey < Data.define(:kem, :ecdh)
      include MaskedInspect

      def masked_members = %i[kem ecdh]
    end

    # The default provider, on OpenSSL through Crypto::MLKEM and
    # Crypto::ECDH: the hybrid groups first, where OpenSSL has ML-KEM, then
    # X25519, P-256 and P-384.
    class OpenSSL
      HYBRID_GROUPS = HybridGroup::GROUPS.select { |_, hybrid| Crypto::MLKEM.available?(hybrid.kem) }.freeze #: Hash[Symbol, HybridGroup]
      GROUPS = [*HYBRID_GROUPS.keys, *Crypto::ECDH.groups].freeze #: Array[Symbol]
      private_constant :HYBRID_GROUPS

      def supported_groups = GROUPS

      def generate(group)
        check_group(group)
        hybrid = HYBRID_GROUPS[group] or return generate_ecdh(group)
        key = HybridKey.new(kem: Crypto::MLKEM.generate(hybrid.kem), ecdh: Crypto::ECDH.generate(hybrid.ecdh))
        public_bytes = hybrid.join(kem: Crypto::MLKEM.public_bytes(key.kem), ecdh: Crypto::ECDH.public_bytes(hybrid.ecdh, key.ecdh))
        KeyPair.new(group:, public_bytes: public_bytes.freeze, private_key: key)
      end

      def encapsulate(group, peer_public_bytes)
        check_group(group)
        hybrid = HYBRID_GROUPS[group] or return encapsulate_ecdh(group, peer_public_bytes)
        encapsulate_hybrid(hybrid, peer_public_bytes)
      end

      def decapsulate(key_pair, ciphertext)
        case (key = key_pair.private_key)
        when HybridKey then decapsulate_hybrid(HYBRID_GROUPS.fetch(key_pair.group), key, ciphertext)
        else ecdh_secret(key_pair.group, key, ciphertext)
        end
      end

      private def generate_ecdh(group)
        key = Crypto::ECDH.generate(group)
        KeyPair.new(group:, public_bytes: Crypto::ECDH.public_bytes(group, key).freeze, private_key: key)
      end

      # A fresh key pair of our own, whose public key is the ciphertext, and
      # the shared secret; nil when the peer's key is invalid.
      private def encapsulate_ecdh(group, peer_public_bytes)
        key_pair = generate_ecdh(group)
        shared_secret = decapsulate(key_pair, peer_public_bytes) or return nil
        [key_pair.public_bytes, shared_secret]
      end

      # Both parts have to be valid. ECDH goes first: with an invalid key of
      # the peer's there, ML-KEM is not called, so it cannot turn what is the
      # peer's fault into a Failure of ours. The secrets of the parts do not
      # outlive the call.
      private def encapsulate_hybrid(hybrid, peer_public_bytes)
        kem_public, ecdh_public = hybrid.split_client_share(peer_public_bytes)
        return nil unless kem_public && ecdh_public
        ecdh_share, ecdh_part = encapsulate_ecdh(hybrid.ecdh, ecdh_public)
        return nil unless ecdh_share && ecdh_part
        ciphertext, kem_part = own_failure { Crypto::MLKEM.encapsulate(hybrid.kem, kem_public) }
        return nil unless ciphertext && kem_part
        [hybrid.join(kem: ciphertext, ecdh: ecdh_share), hybrid.join(kem: kem_part, ecdh: ecdh_part)] #: [String, String]
      ensure
        ecdh_part&.clear
        kem_part&.clear
      end

      # In the same order, for the same reason.
      private def decapsulate_hybrid(hybrid, key, share)
        ciphertext, ecdh_public = hybrid.split_server_share(share)
        return nil unless ciphertext && ecdh_public
        ecdh_part = ecdh_secret(hybrid.ecdh, key.ecdh, ecdh_public) or return nil
        kem_part = own_failure { Crypto::MLKEM.decapsulate(key.kem, ciphertext) }
        hybrid.join(kem: kem_part, ecdh: ecdh_part)
      ensure
        ecdh_part&.clear
        kem_part&.clear
      end

      private def own_failure
        yield
      rescue Crypto::MLKEM::Failure => failure
        raise Failure, failure.message
      end

      # The ECDH shared secret, or nil when the peer's key is invalid or the
      # secret is all zeros, as RFC 9846 "Elliptic Curve Diffie-Hellman" has
      # both sides check for X25519.
      private def ecdh_secret(group, private_key, peer_public_bytes)
        shared_secret = Crypto::ECDH.derive(group, private_key, peer_public_bytes)
        return nil if shared_secret.nil? || shared_secret.each_byte.all?(&:zero?)
        shared_secret
      end

      private def check_group(group)
        raise ArgumentError, "unsupported group: #{group.inspect}" unless GROUPS.include?(group)
      end
    end
  end
end

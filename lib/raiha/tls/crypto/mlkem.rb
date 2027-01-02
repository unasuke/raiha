# frozen_string_literal: true

module Raiha::TLS
  module Crypto
    # ML-KEM (FIPS 203), a key encapsulation mechanism, with keys and
    # ciphertexts as they appear in key_share. It needs OpenSSL 3.5 and
    # version 4.1 of the openssl gem; `available?` tells whether both are
    # there.
    module MLKEM
      # A parameter set: what OpenSSL calls it, and its lengths in bytes
      # (FIPS 203 "Parameter Sets").
      class ParameterSet < Data.define(:openssl_name, :public_key_length, :ciphertext_length, :shared_secret_length); end

      PARAMETER_SETS = {
        mlkem768: ParameterSet.new(openssl_name: "ML-KEM-768", public_key_length: 1184, ciphertext_length: 1088, shared_secret_length: 32),
      }.freeze #: Hash[Symbol, ParameterSet]

      # OpenSSL failed for a reason of its own, such as its random number
      # generator, and not for what the peer sent.
      class Failure < StandardError; end

      # Whether OpenSSL has what `parameter_set` takes. An OpenSSL without
      # ML-KEM is no error: TLS goes on with the other groups.
      private_class_method def self.supported?(parameter_set)
        return false unless OpenSSL::PKey::PKey.method_defined?(:encapsulate)
        OpenSSL::PKey.generate_key(parameter_set.openssl_name)
        true
      rescue OpenSSL::PKey::PKeyError
        false
      end

      AVAILABLE = PARAMETER_SETS.transform_values { |parameter_set| supported?(parameter_set) }.freeze #: Hash[Symbol, bool]
      private_constant :AVAILABLE

      # Whether the parameter set `name` can be used here, as found out once
      # when this file is loaded.
      def self.available?(name) = AVAILABLE.fetch(name) { unsupported!(name) }

      # A decapsulation key. Only fixed test keys need `seed`, the 64 bytes
      # of d and z the key is made from.
      def self.generate(name, seed: nil)
        openssl_name = parameter_set(name).openssl_name
        seed ? OpenSSL::PKey.generate_key(openssl_name, { "hexseed" => seed.unpack1("H*") }) : OpenSSL::PKey.generate_key(openssl_name)
      end

      # The encapsulation key of the decapsulation key `key`.
      def self.public_bytes(key) = key.raw_public_key

      # A ciphertext for the peer's encapsulation key and the shared secret
      # in it, or nil when the key fails the checks of FIPS 203
      # "Encapsulation key check", its length and its coefficients, which
      # OpenSSL makes as it reads the key. Once it has read the key, a
      # failure is its own, and raises Failure.
      def self.encapsulate(name, peer_public_bytes)
        openssl_name = parameter_set(name).openssl_name
        key = begin
          OpenSSL::PKey.new_raw_public_key(openssl_name, peer_public_bytes)
        rescue OpenSSL::PKey::PKeyError
          return nil
        end
        key.encapsulate
      rescue OpenSSL::PKey::PKeyError => error
        raise Failure, error.message
      end

      # The shared secret in `ciphertext`, whose length the caller has
      # checked. A ciphertext that was not made for `key` gives a secret the
      # peer does not have, not an error (FIPS 203 implicit rejection), and
      # nothing here tells it from one that was.
      def self.decapsulate(key, ciphertext)
        key.decapsulate(ciphertext)
      rescue OpenSSL::PKey::PKeyError => error
        raise Failure, error.message
      end

      private_class_method def self.parameter_set(name) = PARAMETER_SETS.fetch(name) { unsupported!(name) }

      private_class_method def self.unsupported!(name) = raise(ArgumentError, "unsupported parameter set: #{name.inspect}")
    end
  end
end

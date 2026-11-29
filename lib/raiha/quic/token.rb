# frozen_string_literal: true

module Raiha::QUIC
  # A token a server gave in a NEW_TOKEN frame (RFC 9000 "Address
  # Validation for Future Connections"), and the number of the version of
  # the connection it came on, which it belongs to (RFC 9369 "TLS Resumption
  # and NEW_TOKEN Tokens"): a later connection carries it in its Initials
  # only in that version. The application keeps it where it likes, `to_h`
  # and `from_h` turning it into plain values and back.
  class Token < Data.define(:value, :version)
    def initialize(value:, version:)
      raise ArgumentError, "a token's value is a String of one byte or more" unless value.is_a?(String) && !value.empty?
      raise ArgumentError, "a token's version is a version number" unless version.is_a?(Integer) && version.between?(1, 0xffff_ffff)
      super(value: value.b.freeze, version:) # steep:ignore
    end

    def self.from_h(hash)
      raise ArgumentError, "a token is a Hash" unless hash.is_a?(Hash)
      value = hash.fetch(:value)
      raise ArgumentError, "value must be a String" unless value.is_a?(String)
      version = hash.fetch(:version)
      raise ArgumentError, "version must be an Integer" unless version.is_a?(Integer)
      new(value:, version:)
    rescue KeyError => e
      raise ArgumentError, "a token lacks #{e.key}"
    end
  end
end

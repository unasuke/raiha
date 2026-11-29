# frozen_string_literal: true

module Raiha::QUIC
  # The token of a Retry packet (RFC 9000 "Address Validation Using Retry
  # Packets"). It comes back on the client's next Initial and shows the
  # server, which keeps nothing in between, that the client receives at the
  # address it sends from, what the client's first Destination Connection
  # ID was, and the version the Retry went in, which the token belongs to
  # (RFC 9369 "TLS Resumption and NEW_TOKEN Tokens"):
  #
  #   kind (0, a Retry token) || expiry (8 bytes, seconds since the epoch)
  #   || version (4) || ODCID length (1) || ODCID || MAC (32)
  #
  # The MAC is HMAC-SHA256 under the Endpoint's retry_token_key over all
  # before it and the client's address, which the token does not carry. The
  # kind tells it from the tokens of NEW_TOKEN frames, which the server must
  # be able to (RFC 9000 "Address Validation for Future Connections"); it
  # lives `LIFETIME` seconds of the wall clock, which every worker shares.
  module RetryToken
    KIND = 0
    LIFETIME = 10
    EXPIRY_LENGTH = 8
    VERSION_LENGTH = 4
    # kind, expiry, version, the ODCID's length and the MAC.
    OVERHEAD = 1 + EXPIRY_LENGTH + VERSION_LENGTH + 1 + Crypto::Mac::LENGTH

    # What a token tells: the client's first Destination Connection ID and
    # the number of the version the Retry went in.
    class Verified < Data.define(:original_destination_connection_id, :version)
    end

    # A token for `address` of the Retry in the version numbered `version`.
    def self.mint(key:, original_destination_connection_id:, version:, address:, time:)
      odcid = original_destination_connection_id
      body = [KIND, time.to_i + LIFETIME, version, odcid.bytesize].pack("CQ>NC") + odcid
      body + Crypto::Mac.digest(key, body + bound(address))
    end

    # What a token made for `address` that has not expired tells, a
    # Verified; nil for any other.
    def self.verify(token, key:, address:, time:)
      return nil if token.bytesize < OVERHEAD || token.getbyte(0) != KIND
      body = token.byteslice(0, token.bytesize - Crypto::Mac::LENGTH) #: String
      mac = token.byteslice(body.bytesize, Crypto::Mac::LENGTH) #: String
      return nil unless Crypto::Mac.same?(mac, Crypto::Mac.digest(key, body + bound(address)))
      expiry, version, odcid_length = body.unpack("Q>NC", offset: 1) #: [Integer, Integer, Integer]
      return nil if time.to_i > expiry || body.bytesize != OVERHEAD - Crypto::Mac::LENGTH + odcid_length
      odcid = body.byteslice(OVERHEAD - Crypto::Mac::LENGTH, odcid_length) #: String
      Verified.new(original_destination_connection_id: odcid, version:)
    end

    private_class_method def self.bound(address) = "#{address.fetch(0)}\0".b + [address.fetch(1)].pack("n")
  end
end

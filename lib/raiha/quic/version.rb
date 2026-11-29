# frozen_string_literal: true

module Raiha::QUIC
  # What changes between QUIC versions, in one value, so that no other code
  # writes a version's literals: the version number, the salt of the Initial
  # secrets, the prefix of the key derivation labels, the long header packet
  # types, and the key and nonce of the Retry integrity tag. RFC 9369 (QUIC
  # version 2) changes every one of them, the packet type bits included.
  class Version < Data.define(:number, :initial_salt, :label_prefix, :packet_types, :retry_key, :retry_nonce)
    LONG_PACKET_TYPES = %i[initial zero_rtt handshake retry].freeze

    # The packet protection label `name` ("key", "iv", "hp", "ku").
    def label(name) = "#{label_prefix} #{name}"

    # The two type bits of a long header packet of `type`.
    def type_bits(type) = packet_types.fetch(type) { raise ArgumentError, "no long header packet type #{type.inspect}" }

    # The packet type the two `bits` stand for.
    def packet_type(bits) = packet_types.key(bits) || raise(ArgumentError, "type bits are 0..3, not #{bits.inspect}")

    # RFC 9000 and RFC 9001 ("Initial Secrets", "Retry Packet Integrity").
    V1 = Ractor.make_shareable(new(
      number: 0x0000_0001,
      initial_salt: ["38762cf7f55934b34d179ae6a4c80cadccbb7f0a"].pack("H*"),
      label_prefix: "quic",
      packet_types: { initial: 0b00, zero_rtt: 0b01, handshake: 0b10, retry: 0b11 },
      retry_key: ["be0c690b9f66575a1d766b54e368c84e"].pack("H*"),
      retry_nonce: ["461599d35d632bf2239825bb"].pack("H*")
    ))

    # RFC 9369 "Version-Specific Constants".
    V2 = Ractor.make_shareable(new(
      number: 0x6b33_43cf,
      initial_salt: ["0dede3def700a6db819381be6e269dcbf9bd2ed9"].pack("H*"),
      label_prefix: "quicv2",
      packet_types: { initial: 0b01, zero_rtt: 0b10, handshake: 0b11, retry: 0b00 },
      retry_key: ["8fb4b01b56ac48e260fbcbcead7ccc92"].pack("H*"),
      retry_nonce: ["d86969bc2d7c6d9990efb04a"].pack("H*")
    ))

    SUPPORTED = [V1, V2].freeze

    # The pairs of version numbers a connection may change between by
    # compatible version negotiation (RFC 9368 "Compatible Versions"), in
    # both directions: versions 1 and 2 (RFC 9369 "Compatibility with QUIC
    # Version 1"). No other pair is to be taken as compatible.
    COMPATIBLE = Ractor.make_shareable([[V1.number, V2.number]].to_set { |pair| pair.sort })

    # The supported Version numbered `number`, or nil.
    def self.find(number) = SUPPORTED.find { |version| version.number == number }

    # A reserved version, 0x?a?a?a?a, from `random` (RFC 9000 "Versions"),
    # which RFC 9368 lets a Version Negotiation packet and Available
    # Versions carry to exercise the peer's negotiation. It is never one to
    # use: `find` has none of them.
    def self.reserved(random) = (random.bytes(4).unpack1("N") & 0xf0f0_f0f0) | 0x0a0a_0a0a

    # Whether a connection of this version may change to `other` by
    # compatible version negotiation. A version is not taken as compatible
    # with itself: whoever asks tells the two apart.
    def compatible_with?(other) = COMPATIBLE.include?([number, other.number].sort)
  end
end

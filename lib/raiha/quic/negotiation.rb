# frozen_string_literal: true

module Raiha::QUIC
  # Where the negotiation of a connection's version stands (RFC 9368), as a
  # value the connection replaces as it changes. `versions` are those the
  # endpoint is configured with, in its order of preference. `original` is
  # the Original Version: a client's first attempt, or the version of the
  # client's Initial at a server. `chosen` is the version the attempt
  # started in, and `negotiated` the Negotiated Version once known, nil
  # until a client learns it. `available` are the numbers of the Available
  # Versions this end sends, reserved ones among them. `reacted` is whether
  # a client reacted to a Version Negotiation packet. Each end's Available
  # Versions end with a reserved version from `random`, but for a server's
  # with none fully deployed: an empty list tells a client that reacted to
  # a Version Negotiation packet of a downgrade (RFC 9368 "Version
  # Downgrade Prevention"), and a reserved version would hide it.
  class Negotiation < Data.define(:role, :versions, :original, :chosen, :negotiated, :available, :reacted)
    # A client's first attempt, in `chosen`. It offers `chosen` and the
    # versions of `versions` compatible with it, in the order of `versions`
    # (RFC 9368 "Version Information").
    def self.client(versions:, chosen:, random:)
      offered = versions.select { |version| version == chosen || chosen.compatible_with?(version) }
      available = [*offered.map(&:number), Version.reserved(random)].freeze
      new(role: :client, versions:, original: chosen, chosen:, negotiated: nil, available:, reacted: false)
    end

    # A server's connection, which the client started in `original` and the
    # server chose `negotiated` for. Its Available Versions are those fully
    # `deployed`.
    def self.server(versions:, deployed:, original:, negotiated:, random:)
      available = deployed.map(&:number)
      available << Version.reserved(random) unless deployed.empty?
      new(role: :server, versions:, original:, chosen: original, negotiated:, available: available.freeze, reacted: false)
    end

    # The version in use.
    def current = negotiated || chosen

    # The versions a client may get the server's Initials in, whose Initial
    # keys it makes before the server's first opens: the one it started in,
    # then those it offered compatible with it. A server's are the client's
    # version and the one it chose.
    def initial_versions
      return [original, current].uniq if role == :server
      [chosen, *versions.select { |version| available.include?(version.number) && chosen.compatible_with?(version) }]
    end

    # A client learns the version negotiated: the server's first Initial
    # that opens in another version than the one it started in, or one in
    # that version that carries a CRYPTO frame (RFC 9369 "Compatible
    # Negotiation Requirements").
    def learn(version) = with(negotiated: version)

    # A client reacts to a Version Negotiation packet with a new attempt in
    # `version` (RFC 9368 "Incompatible Version Negotiation"), offering
    # again; the Original Version stays that of the first attempt.
    def react(version, random:) = Negotiation.client(versions:, chosen: version, random:).with(original:, reacted: true)

    # The version information this end sends: a client's Chosen Version is
    # the one its attempt started in, a server's the Negotiated Version.
    def information
      TransportParameters::VersionInformation.new(chosen: role == :client ? chosen.number : current.number, available:)
    end

    # Whether a long header packet of `type` (:initial, :zero_rtt or
    # :handshake) in `version` from the peer is one to take (RFC 9369
    # "Compatible Negotiation Requirements"). A server takes Initials in the
    # client's version and the one it chose, 0-RTT in the client's alone,
    # and Handshake packets in the one it chose. A client takes, until it
    # knows the version, those of the version it started in or of one it
    # offered that is compatible with it, and then only of that version.
    def accepts?(type, version)
      if role == :server
        case type
        when :initial then version == original || version == negotiated
        when :zero_rtt then version == original
        else version == negotiated
        end
      elsif (known = negotiated)
        version == known
      else
        version == chosen || (available.include?(version.number) && chosen.compatible_with?(version))
      end
    end

    # A Violation of VERSION_NEGOTIATION_ERROR when the peer's version
    # information `information` (nil when it sent none) shows a downgrade
    # (RFC 9368 "Version Downgrade Prevention"), nil when it does not.
    def check(information)
      reason = role == :server ? server_check(information) : client_check(information)
      Violation.new(reason, code: ErrorCode::VERSION_NEGOTIATION_ERROR, frame_type: CryptoStream::FRAME_TYPE) if reason
    end

    # A server closes when the client's Chosen Version is not the version
    # its Initial came in. A client that sends none may be one of version 1
    # alone; one of another version breaks RFC 9369, which requires it.
    private def server_check(information)
      if information.nil?
        format("no version_information in version 0x%08x", original.number) unless original == Version::V1
      elsif information.chosen != original.number
        format("the client's chosen version 0x%08x is not 0x%08x, the version its Initial came in", information.chosen, original.number)
      end
    end

    # A client closes when the server's Chosen Version is not the version in
    # use, or not one it offered. A server that switched versions supports
    # RFC 9368, and one that sends no version information did not.
    #
    # After it reacted to a Version Negotiation packet, it closes on none,
    # but that a server of version 1 alone sends none, which stands for
    # version 1 offered alone (RFC 9368 "Special Handling for QUIC Version
    # 1"), and on Available Versions that would not have led it to the
    # version it started again in, had a Version Negotiation packet listed
    # them and the version negotiated, none at all among them (RFC 9368
    # "Version Downgrade Prevention").
    private def client_check(information)
      if information.nil?
        return "no version_information after a Version Negotiation" if reacted && chosen != Version::V1
        return format("no version_information from a server that switched to 0x%08x", current.number) if !reacted && current != chosen
        return nil unless reacted
        information = TransportParameters::VersionInformation.new(chosen: Version::V1.number, available: [Version::V1.number])
      end
      if information.chosen != current.number
        format("the server's chosen version 0x%08x is not 0x%08x, the version in use", information.chosen, current.number)
      elsif !available.include?(information.chosen)
        format("the server's chosen version 0x%08x is none of those offered", information.chosen)
      elsif reacted
        downgrade(information.available)
      end
    end

    # Why the server's Available Versions show a downgrade to a client that
    # reacted to a Version Negotiation packet, nil when they do not.
    private def downgrade(server_versions)
      return "no available versions after a Version Negotiation" if server_versions.empty?
      listed = [*server_versions, current.number]
      selected = versions.find { |version| listed.include?(version.number) }
      return nil if selected.nil? || selected == chosen
      format("a Version Negotiation of %s would have led to 0x%08x, not 0x%08x",
        listed.map { |number| format("0x%08x", number) }.join(", "), selected.number, chosen.number)
    end
  end
end

# frozen_string_literal: true

module Raiha::QUIC
  # One QUIC connection, sans-IO: it is
  # given datagrams with `receive` and the time with `handle_timeout`, and
  # hands back the datagrams to send with `each_transmit` and what happened
  # with `each_event`. It never reads a clock; `now:` is the monotonic
  # clock in Float seconds, and TLS's wall clock is `time:`, given once when
  # the connection is made, moved on by the monotonic clock since.
  #
  # A connection knows only itself: an Endpoint finds it by connection ID.
  class Connection
    # The encryption levels, in the order their packets go in a datagram.
    LEVELS = %i[initial zero_rtt handshake one_rtt].freeze
    # The packet number space of each level.
    SPACES = { initial: :initial, zero_rtt: :application_data, handshake: :handshake, one_rtt: :application_data }.freeze
    # The spaces a PTO may probe.
    PROBED_SPACES = SPACES.values.uniq.freeze
    # RFC 9000 "Datagram Size": a datagram with an Initial packet in it
    # from a client, or with an ack-eliciting one from a server, is padded
    # to this.
    MIN_INITIAL_DATAGRAM = 1200
    # The length of a client's first Destination Connection ID (RFC 9000
    # "Negotiating Connection IDs": 8 bytes at least).
    INITIAL_DCID_LENGTH = 8
    # The ACK Delay exponent before the peer's is known, and for the ACK
    # frames of Initial and Handshake packets.
    DEFAULT_ACK_DELAY_EXPONENT = 3
    # Bytes a long header adds to its connection IDs and token, with a
    # 2-byte Length and a 4-byte packet number at most, and the AEAD tag.
    LONG_HEADER_OVERHEAD = 1 + 4 + 1 + 1 + 2 + 4 + 16
    SHORT_HEADER_OVERHEAD = 1 + 4 + 16

    # RFC 9000 "Immediate Close": the closing and draining states last three
    # PTOs.
    CLOSE_PTOS = 3
    # The longest reason phrase a CONNECTION_CLOSE frame carries.
    MAX_REASON_LENGTH = 256
    # The levels a CONNECTION_CLOSE frame goes in.
    CLOSE_LEVELS = %i[initial handshake one_rtt].freeze

    # How many PTOs a connection ID the peer retired still leads to the
    # connection.
    RETIRED_PTOS = 3
    # RFC 9000 "Failed Path Validation": a path not validated in three
    # times the larger of the current PTO and the new path's fails.
    VALIDATION_PTOS = 3
    # The most paths besides the one in use a connection keeps, being
    # validated or validated (CVE-2026-12707).
    MAX_VALIDATING_PATHS = 3
    # The bytes of unpredictable data a PATH_CHALLENGE carries.
    CHALLENGE_LENGTH = 8
    # The least a probe of a path takes, which a path with less left of its
    # amplification limit cannot send: no timer waits for it.
    MIN_PROBE = 64
    # The largest datagram a path is searched up to, by the family of its
    # peer's address: 1500 bytes of Ethernet less the IP and UDP headers.
    MAX_MTU_PROBE = { ipv4: 1472, ipv6: 1452 }.freeze
    # How many times a server sends its Initial flight again at once on a
    # ClientHello that comes again (RFC 9002 "Speeding up Handshake
    # Completion"): once is enough for one loss, and twice for a burst.
    SEND_AGAIN_AT_ONCE = 2

    # The most events the application may leave untaken: past it, the peer
    # makes the connection hold what nobody takes, and it closes with
    # INTERNAL_ERROR. DATAGRAMs received past their own limit are dropped
    # before they get here.
    MAX_EVENTS = 4096
    # Event::SessionTicket held until taken (session_ticket).
    MAX_HELD_TICKETS = 8
    # The levels of the packets kept until their keys come (KeptPackets).
    KEPT_LEVELS = %i[handshake one_rtt].freeze
    # The limits 0-RTT may have used, which a server that took it must not
    # lower (RFC 9000 "Values of Transport Parameters for 0-RTT"), nor
    # max_datagram_frame_size (RFC 9221). They come with EncryptedExtensions,
    # after which 0-RTT still pending was taken (check_zero_rtt_limits).
    ZERO_RTT_LIMITS = %i[
      active_connection_id_limit initial_max_data initial_max_stream_data_bidi_local initial_max_stream_data_bidi_remote
      initial_max_stream_data_uni initial_max_streams_bidi initial_max_streams_uni max_datagram_frame_size
    ].freeze


    # A packet put together, not yet protected.
    Pending = Data.define(:level, :header, :packet_number, :packet_number_length, :frames, :duties)

    # A packet of only an ACK in the Initial space an Endpoint sent the
    # client before the connection was made: its header and number, its
    # payload before protection, its size, and when it went.
    EarlyAck = Data.define(:header, :packet_number, :payload, :bytes, :time)

    attr_reader :role, :path

    # A client connection to `remote` ([host, port]), with its first
    # Initial packet waiting to be sent. `tls_config` has the QUIC profile.
    # The connection's Source Connection ID is `source_connection_id`, which
    # an Endpoint routes by, or one of its own. `token` is a QUIC::Token a
    # server gave in a NEW_TOKEN frame, which the Initials carry until a
    # Retry's takes its place (RFC 9000 "Address Validation for Future
    # Connections"), when it is of the version the connection starts in;
    # the tracer hears of one that is not.
    # `session` is a QUIC::Session to resume, offered if TLS still may. The
    # connection starts in the session's version when `config` has it, and
    # in the first of `config.versions` otherwise, without the session,
    # which is of another version (RFC 9369 "TLS Resumption and NEW_TOKEN
    # Tokens"); the tracer hears of it. With `early_data: true` the client
    # sends 0-RTT on the session when TLS can: what streams and DATAGRAM
    # frames carry before the handshake completes goes in 0-RTT packets, to
    # the limits the session remembers (`zero_rtt_state`). An Endpoint's
    # `issuer` makes the connection IDs it issues once the handshake is
    # confirmed; with none, it issues none. Its `peers` learn the address
    # of each path the connection has, for a stateless reset to find it.
    def self.client(config:, tls_config:, keyring:, server_name:, remote:, time:, now:, tracer: nil, keylog: nil, source_connection_id: nil,
      token: nil, session: nil, early_data: false, issuer: nil, peers: nil)
      raise ArgumentError, "token must be a QUIC::Token" unless token.nil? || token.is_a?(Token)
      raise ArgumentError, "session must be a QUIC::Session" unless session.nil? || session.is_a?(Session)
      raise ArgumentError, "early_data must be true or false" unless early_data == true || early_data == false
      version = config.versions.find { |candidate| candidate.number == session&.version }
      if session && version.nil?
        tracer.session_ignored(reason: :version_mismatch, now:) if tracer
        session = nil
      end
      version ||= config.versions.fetch(0)
      if token && token.version != version.number
        tracer.token_ignored(reason: :version_mismatch, now:) if tracer
        token = nil
      end
      zero_rtt = early_data && !session.nil?
      first = version
      new(role: :client, config:, now:, time:, remote:, tracer:, random: keyring.random, version:, source_connection_id:, token: token&.value,
        session:, issuer:, peers:) do |connection, parameters, attempt|
        # An attempt after Version Negotiation is in another version than
        # the session's, and resumes nothing.
        resumed = session if attempt == first
        TLSBinding.client(connection:, config: tls_config, keyring:, server_name:, transport_parameters: parameters, time:, tracer:, keylog:,
          session: resumed&.tls, early_data: zero_rtt && !resumed.nil?)
      end
    end

    # A server connection, which takes the client's first Initial packet as
    # it comes and starts TLS then, when the client's first Destination
    # Connection ID, which its transport parameters carry, is known.
    #
    # An Endpoint that has taken the offer of the connection gives what it
    # learned: the ClientHello its Acceptor read (`client_hello`), and after
    # a Retry the client's first Destination Connection ID and the Retry's
    # Source Connection ID, which the transport parameters name, and that
    # the client's address is validated. It also chooses the connection's
    # Source Connection ID, and gives its `stateless_reset_token`, which the
    # transport parameters carry (RFC 9000 "Stateless Reset"). Its
    # `early_acks` (EarlyAck) are the packets it acknowledged the client's
    # Initials with, which the connection takes as its own: its Initial
    # packet numbers follow theirs, an ACK of them is of packets it sent,
    # their bytes count toward the amplification limit, `stats` counts them,
    # and `tracer` is told of them first.
    #
    # The client's Initials came in `original_version`, and the Endpoint
    # chose `negotiated_version` for the connection by compatible version
    # negotiation (RFC 9368): the server's Initials, from the first that
    # carries CRYPTO frames, and its Handshake and 1-RTT packets go in it.
    # Without them, both are the version of the first Initial that opens.
    # Its tickets are bound to the version negotiated, so that a ticket of
    # another opens on none of it (RFC 9369 "TLS Resumption and NEW_TOKEN
    # Tokens").
    # `anti_replay` is the record of the 0-RTT taken, which a TLS Config that
    # takes 0-RTT needs, and `app_early_data_context` what of the application
    # 0-RTT is taken only if the same of (TLSBinding.server). `issuer` and
    # `peers` are as of a client. The Endpoint's `tokens` seal a NEW_TOKEN
    # token for a new address of the client the connection validates.
    def self.server(config:, tls_config:, keyring:, time:, now:, tracer: nil, keylog: nil, client_hello: nil,
      original_destination_connection_id: nil, retry_source_connection_id: nil, address_validated: false, source_connection_id: nil,
      stateless_reset_token: nil, new_token: nil, anti_replay: nil, app_early_data_context: "".b, issuer: nil, peers: nil, tokens: nil,
      early_acks: [], original_version: nil, negotiated_version: nil)
      raise ArgumentError, "app_early_data_context must be a String" unless app_early_data_context.is_a?(String)
      raise ArgumentError, "original_version and negotiated_version go together" if original_version.nil? != negotiated_version.nil?
      new(role: :server, config:, now:, time:, remote: nil, tracer:, random: keyring.random, version: original_version, negotiated_version:,
        original_destination_connection_id:,
        retry_source_connection_id:, address_validated:, source_connection_id:, stateless_reset_token:, new_token:,
        issuer:, peers:, tokens:, early_acks:) do |connection, parameters, version|
        TLSBinding.server(connection:, config: tls_config, keyring:, transport_parameters: parameters, time:, client_hello:, tracer:, keylog:,
          version:, anti_replay:, app_early_data_context:)
      end
    end

    private_class_method :new

    def initialize(role:, config:, now:, time:, remote:, tracer:, random:, version:, negotiated_version: nil, original_destination_connection_id: nil,
      retry_source_connection_id: nil, address_validated: role == :client, source_connection_id: nil, stateless_reset_token: nil, token: nil,
      new_token: nil, session: nil, issuer: nil, peers: nil, tokens: nil, early_acks: [], &start)
      @role = role
      @config = config
      @random = random
      # A server made without the versions takes those of the first Initial
      # that opens (accept_first_initial).
      @versions_given = !version.nil?
      chosen = version || config.versions.fetch(0)
      @negotiation = role == :client ? Negotiation.client(versions: config.versions, chosen:, random:) :
        server_negotiation(chosen, negotiated_version || chosen)
      @created_at = now
      @time = time
      @tracer = tracer
      # They went before the connection was made, so before all else that
      # the tracer is told.
      early_acks.each { |ack| trace_early_ack(ack) }
      @path = Path.new(config:, remote:, validated: address_validated, tracer:)
      @recovery = Recovery.new(role:, config:, path: @path, random:, now:, tracer:)
      # What Stats counts: the packets and their bytes each way, and when
      # the handshake completed.
      @packets_sent = 0
      @bytes_sent = 0
      @packets_received = 0
      @bytes_received = 0
      @handshake_completed_at = nil #: Float?
      early_acks.each { |ack| take_early_ack(ack) }
      # The paths besides the one in use, being validated or validated, the
      # oldest first, and the one last validated, which the connection goes
      # back to when a new one fails; the first is, by the handshake.
      @validating = [] #: Array[Path]
      @last_validated = @path
      # The path a client validates to the server's preferred address, once
      # it has started to.
      @preferred_path = nil #: Path?
      # The path the 1-RTT packet that is no probe with the largest number
      # so far came on, which a server moves to at its preferred address
      # once it has validated the path, and the largest number received
      # when it moved.
      @newest_path = nil #: Path?
      @moved_after = nil #: Integer?
      @events = [] #: Array[Event::t]
      @streams = Streams.new(role:, config:, events: @events, now:, tracer:)
      @datagrams = Datagrams.new(config:, events: @events)
      @kept = KeptPackets.new
      @protection = PacketProtection.new(role:) { |phase| keys_updated(phase) }
      @source_connection_id = source_connection_id || random.bytes(config.connection_id_length).b
      # The Destination Connection ID of the last 1-RTT packet that came on
      # the path in use, at first the one the handshake's packets came to: a
      # packet from a new address with the same one is a NAT rebinding most
      # likely, the first 1-RTT packet as well.
      @received_dcid = @source_connection_id #: String
      @issued = IssuedConnectionIDs.new(@source_connection_id, issuer:, connection: self)
      @peers = peers
      @stateless_reset_token = stateless_reset_token
      @peer_parameters = nil #: TransportParameters?
      @handshake_complete = false
      @handshake_confirmed = false
      @handshake_done_due = false
      # The Source Connection ID of the peer's first Initial packet; a long
      # header packet with another is dropped (RFC 9000 "Negotiating
      # Connection IDs").
      @peer_source_connection_id = nil #: String?
      # :open, :closing, :draining or :closed (RFC 9000 "Connection
      # Termination").
      @state = :open
      @close_error = nil #: ConnectionError?
      @close_deadline = nil #: Float?
      @close_frame_due = false
      @closing_datagrams = 0
      @idle_deadline = nil #: Float?
      @eliciting_since_received = false
      @now = now
      # Whether the amplification limit of the path, while the client's
      # address is not validated, has stopped a server.
      @amplification_limited = false
      # Whether a packet that is no probe is to go, after a PATH_CHALLENGE
      # on the path in use (RFC 9000 "Off-Path Packet Forwarding").
      @non_probing_due = false
      # How many datagrams that elicit an ACK PTOs still ask for, and the
      # spaces they probe.
      @probe_datagrams = 0
      @probed_spaces = [] #: Array[space]
      @sent_again_at_once = 0
      restart_idle(now)
      @start_binding = start
      @binding = nil #: TLSBinding?
      # A client's first Destination Connection ID, and the Source
      # Connection ID of a Retry, which the server's transport parameters
      # must name.
      @original_destination_connection_id = original_destination_connection_id
      @retry_source_connection_id = retry_source_connection_id
      # The token a client's Initials carry, from a NEW_TOKEN or a Retry.
      @token = token&.b || Wire::EMPTY
      # The token a server gives in a NEW_TOKEN frame once it confirms the
      # handshake, and whether the frame is to go (again, if lost).
      @new_token = new_token
      @new_token_due = false
      @tokens = tokens
      # A client's session to resume, and how its 0-RTT goes: :disabled,
      # :pending while 0-RTT packets go, then :accepted or :rejected.
      @session = session
      @zero_rtt_state = :disabled #: :disabled | :pending | :accepted | :rejected
      # The streams a server received data of in 0-RTT packets.
      @early_data_streams = Set.new #: Set[Integer]
      @zero_rtt_rejection_unacknowledged = false
      # The connection IDs the peer issued, from its transport parameters
      # on.
      @peer_ids = nil #: PeerConnectionIDs?
      @destination_connection_id = "".b
      start_attempt(now) if role == :client
    end

    # The version the connection is in: the one it started in until a
    # client learns the one the server chose (RFC 9368).
    def version = @negotiation.current

    # Whether TLS has completed the handshake on this end.
    def handshake_complete? = @handshake_complete

    # Whether the handshake is confirmed (RFC 9001 "Handshake Confirmed"): on
    # a server once it is complete, on a client once HANDSHAKE_DONE comes.
    def handshake_confirmed? = @handshake_confirmed

    # Whether the peer's address on the path in use is validated (RFC 9000
    # "Address Validation"), past which no amplification limit holds; a
    # server's is once a token shows it, or a Handshake packet comes.
    def address_validated? = @path.validated?

    def closing? = @state == :closing

    def draining? = @state == :draining

    # Whether the connection is over, its closing or draining period past.
    def closed? = @state == :closed

    # Why the connection closed, nil while it is open.
    def close_reason = @close_error

    # What the connection has done so far.
    def stats
      rtt = @path.rtt
      completed = @handshake_completed_at
      Stats.new(rtt: rtt.smoothed_rtt, rtt_var: rtt.rttvar, min_rtt: rtt.min_rtt, congestion_window: @path.congestion.window,
        bytes_in_flight: @path.bytes_in_flight, packets_sent: @packets_sent, packets_received: @packets_received,
        packets_lost: @recovery.packets_lost, packets_spuriously_lost: @recovery.packets_spuriously_lost, bytes_sent: @bytes_sent,
        bytes_received: @bytes_received, path_mtu: @path.max_datagram_size, handshake_duration: completed && completed - @created_at,
        receive_window: @streams.window.size, send_buffer_bytes: @streams.buffered, blocked_sent: @streams.blocked_sent,
        blocked_received: @streams.blocked_received)
    end

    # Up to `max_bytes` received on `stream_id`, read by the application:
    # "" when nothing is there yet, nil once the stream has ended, as
    # IO#read gives. What is read goes back to the peer as credit.
    def stream_read(stream_id, max_bytes)
      zero_rtt_settled!(stream_id)
      @streams.read(stream_id, max_bytes)
    end

    # The streams a read would give something on.
    def readable_streams = @streams.readable.each

    # Opens a stream going `direction`, :bidi or :uni: its ID, or nil when
    # the peer allows no more yet.
    def open_stream(direction: :bidi)
      raise ArgumentError, "a stream goes :bidi or :uni, not #{direction.inspect}" unless %i[bidi uni].include?(direction)
      open!
      zero_rtt_settled!
      @streams.open(direction, now: @now)
    end

    # Writes `data` to `stream_id`, as much of it as the stream's credit,
    # the connection's and the send buffer leave room for, and ends the
    # stream with `fin` when all of it is taken: how many bytes were taken.
    # Less than all of it, and Event::StreamWritable tells when the stream
    # can take more.
    def stream_write(stream_id, data, fin: false)
      open!
      zero_rtt_settled!(stream_id)
      @streams.write(stream_id, data, fin:, now: @now)
    end

    # Queues `data` to go in a DATAGRAM frame, never sent again, by
    # `expires_at` on the monotonic clock if given, before those of a higher
    # `urgency` (0 to 7, as RFC 9218 counts it): whether it was queued. Not
    # when the peer does not take DATAGRAM frames, `data` is over
    # `datagram_max_size`, or too many wait.
    def datagram_send(data, expires_at: nil, urgency: 3)
      open!
      raise ArgumentError, "urgency is 0 to 7, not #{urgency.inspect}" unless urgency.is_a?(Integer) && urgency.between?(0, 7)
      @datagrams.send(data, expires_at:, urgency:, max_size: datagram_max_size)
    end

    # The most data a DATAGRAM frame can carry now: the peer's
    # max_datagram_frame_size, its max_udp_payload_size and the path's
    # datagram size each less what goes around it. nil while the peer has
    # not taken DATAGRAM frames, which may be for good.
    def datagram_max_size
      peer = @peer_parameters || zero_rtt_parameters or return nil
      frame = peer.max_datagram_frame_size
      return nil if frame.zero?
      packet = [@path.max_datagram_size, peer.max_udp_payload_size].min - SHORT_HEADER_OVERHEAD - @destination_connection_id.bytesize
      size = [frame, packet].min
      size - 1 - Wire::Varint.size(size)
    end

    # How many bytes a write to `stream_id` would take now.
    def stream_writable_bytes(stream_id)
      zero_rtt_settled!(stream_id)
      @streams.writable_bytes(stream_id)
    end

    # Abandons sending on `stream_id`: RESET_STREAM goes with
    # `error_code`, and what was written and not acknowledged goes nowhere.
    def stream_reset(stream_id, error_code:)
      open!
      zero_rtt_settled!(stream_id)
      @streams.reset(stream_id, error_code)
    end

    # Stops reading `stream_id`: STOP_SENDING asks the peer with
    # `error_code` to stop sending, and what comes is let go.
    def stream_stop_sending(stream_id, error_code:)
      open!
      zero_rtt_settled!(stream_id)
      @streams.stop_sending(stream_id, error_code)
    end

    # Sends `stream_id` with `urgency` (0 to 7, as RFC 9218 counts it) and
    # as `incremental` or not: the streams of a lower urgency go first, and
    # of one urgency, the incremental streams take turns with the one not
    # incremental of the lowest ID. A stream given none is of urgency 3 and
    # incremental.
    def stream_priority(stream_id, urgency:, incremental:)
      open!
      zero_rtt_settled!(stream_id)
      raise ArgumentError, "urgency is 0 to 7, not #{urgency.inspect}" unless urgency.is_a?(Integer) && urgency.between?(0, 7)
      raise ArgumentError, "incremental is true or false, not #{incremental.inspect}" unless incremental == true || incremental == false
      @streams.prioritize(stream_id, urgency:, incremental:)
    end

    # The streams a write would take something on.
    def writable_streams = @streams.writable.each

    # Closes the connection with `error_code`, an application's unless
    # `application` is false: a CONNECTION_CLOSE frame goes out, and the
    # connection stays closing, answering what comes with it again, for
    # three PTOs (RFC 9000 "Immediate Close"). `each_transmit` and
    # `handle_timeout` still have work until `closed?`.
    def close(error_code: ErrorCode::NO_ERROR, reason: "", application: true, now:)
      @now = now
      return unless @state == :open
      enter_closing(ConnectionError.new(code: error_code, frame_type: application ? nil : 0, reason:, application:), now)
    end

    def next_event
      event = @events.shift
      @datagrams.taken(event) if event
      event
    end

    def each_event
      while (event = next_event)
        yield event
      end
    end

    # Takes a datagram that came from `from` with the ECN codepoint `ecn`.
    # The packets coalesced in it are handled one after another; nothing
    # the peer sends raises. While
    # closing, a datagram is answered with the CONNECTION_CLOSE frame again,
    # the first, second, fourth and so on; while draining, nothing.
    def receive(datagram, from:, to: nil, ecn: :not_ect, now:)
      @now = now
      case @state
      when :open then nil
      when :closing
        @closing_datagrams += 1
        @close_frame_due = true if (@closing_datagrams & (@closing_datagrams - 1)).zero?
        return
      else return
      end
      @path.learn(local: to, remote: from) if @role == :client
      path = path_of(to, from)
      # RFC 9000 "Connection Migration": nothing comes from a new address
      # before the handshake is confirmed, and a client takes nothing from
      # a server address it did not migrate to; it is dropped, and no path
      # is made for it.
      return dropped(:rejected, datagram.bytesize, now) unless path || (@role == :server && @handshake_confirmed)
      count_received(datagram, path, now) if path
      processed = false
      offset = 0
      while offset < datagram.bytesize
        packet = parse_packet(datagram, offset, now) or break
        processed = true if receive_packet(packet, from:, to:, ecn:, now:, path:)
        open_kept(now) unless @kept.empty?
        offset = packet.end_offset
        break unless @state == :open
      end
      take_stateless_reset(datagram, from:, now:) unless processed
      if @state == :open && @events.size > MAX_EVENTS
        raise Violation.new("more than #{MAX_EVENTS} events not taken", code: ErrorCode::INTERNAL_ERROR)
      end
    rescue Violation => error
      # What a packet that opened breaks closes the connection; only an
      # authenticated peer gets here, or one past the integrity limit (250
      # "Errors").
      close_for(error, now)
    end

    # RFC 9000 "Detecting a Stateless Reset": whether `datagram`, none of
    # whose packets this connection could take, ends in a stateless reset
    # token the peer gave of an ID this end sends with on a path to `from`,
    # the address it came from, the path to go back to's too; the
    # connection then drains on it, sending nothing more. Each token is
    # compared in constant time.
    def take_stateless_reset(datagram, from:, now:)
      paths = [@path, *@validating, @last_validated].compact.uniq.select { |path| path.remote == from }
      ids = paths.filter_map { |path| path.equal?(@path) ? @destination_connection_id : path.destination_connection_id }
      return false unless @state == :open && StatelessReset.match?(datagram, @peer_ids&.reset_tokens(ids) || [])
      enter_draining(ConnectionError.new(code: ErrorCode::NO_ERROR, frame_type: 0, reason: "stateless reset", application: false), now)
      true
    end

    # Each datagram there is to send now, on the path it goes on. With the
    # Config's max_transmit_size, those that follow the first on the same
    # path and are as large, the last of them possibly shorter, go with it
    # in one Transmit, as many as fit and Transmit::MAX_SEGMENTS at most
    # (GSO); seeing whether the next one fits builds it, and one that does
    # not starts the next Transmit. A datagram to go alone goes in a
    # Transmit of its own.
    def each_transmit(now:)
      @now = now
      limit = @config.max_transmit_size
      unless limit
        while (sent = next_datagram(now))
          datagram, path = sent
          yield transmit(datagram, path, nil)
        end
        return
      end
      sent = next_datagram(now)
      while sent
        payload, path, alone = sent
        size = payload.bytesize
        count = 1
        sent = next_datagram(now)
        while !alone && sent && !sent[2] && sent[1].equal?(path) && count < Transmit::MAX_SEGMENTS && sent[0].bytesize <= size &&
            payload.bytesize + sent[0].bytesize <= limit
          payload = payload.b if count == 1
          payload << sent[0]
          count += 1
          last = sent[0].bytesize < size
          sent = next_datagram(now)
          break if last
        end
        yield transmit(payload, path, count > 1 ? size : nil)
      end
    end

    def transmits(now:)
      transmits = [] #: Array[Transmit]
      each_transmit(now:) { |transmit| transmits << transmit }
      transmits
    end

    # When something is to be done next: a timer of loss recovery, the
    # idle timeout, the end of the previous 1-RTT keys or when pacing lets
    # what it held back go while open, the end of closing or draining after.
    def next_timeout
      case @state
      when :open
        # A server at its amplification limit cannot send an ACK either, so
        # an ACK's deadline would only come round again and again.
        [@amplification_limited ? @recovery.loss_detection_timer : @recovery.next_timeout, @idle_deadline,
          @protection.next_timeout, @path.pacing_release_at, @issued.next_timeout, *validation_timeouts].compact.min
      when :closing, :draining then @close_deadline
      end
    end

    def handle_timeout(now:)
      @now = now
      case @state
      when :open
        idle = @idle_deadline
        return time_out_idly if idle && now >= idle
        @protection.handle_timeout(now:)
        @issued.handle_timeout(now)
        @validating.select { |path| path.validation_failed?(now) }.each do |path|
          trace_migration(:probing_abandoned, path, now)
          abandon_path(path)
        end
        fall_back(now) if @path.validation_failed?(now)
        return unless @state == :open
        outcome = @recovery.on_timeout(now:)
        Recovery::Duty.dispatch(outcome, to: self)
        probe(outcome.probe) if outcome.probe
      when :closing, :draining
        deadline = @close_deadline
        @state = :closed if deadline && now >= deadline
      end
    end

    # TLSBinding::_Connection

    def install_keys(level, direction, secret:, suite:)
      @protection.install(level, direction, secret:, suite:)
      @recovery.handshake_keys_installed! if level == :handshake
      start_zero_rtt if level == :zero_rtt && direction == :write
    end

    # The server took no 0-RTT (RFC 9001 "Accepting and Rejecting 0-RTT"):
    # no more 0-RTT packets go, and none that went is sent again. The
    # streams this client opened are gone and their IDs start over, the
    # DATAGRAMs waiting are dropped, and Event::ZeroRttRejected says so;
    # until the application acknowledges it, its streams and open_stream
    # raise Error::ZeroRttRejected, so that an old ID cannot name a new
    # stream. What to send again is the application's.
    def zero_rtt_rejected(reason)
      return unless @zero_rtt_state == :pending
      @recovery.on_zero_rtt_rejected(now: @now)
      roll_back_zero_rtt(reason)
    end

    # 0-RTT went for nothing, for `reason`: the streams this client opened
    # are gone and their IDs start over, the DATAGRAMs waiting are dropped,
    # and Event::ZeroRttRejected says so.
    private def roll_back_zero_rtt(reason)
      @zero_rtt_state = :rejected
      @streams.roll_back_own_streams
      @datagrams.drop_queued
      @protection.discard(:zero_rtt)
      @zero_rtt_rejection_unacknowledged = true
      @events << Event::ZeroRttRejected.new(reason:)
    end

    # The application knows its 0-RTT was rejected (Event::ZeroRttRejected),
    # and opens streams again from here.
    def acknowledge_zero_rtt_rejection
      @zero_rtt_rejection_unacknowledged = false
      nil
    end

    # Whether a STREAM frame of `stream_id` came in a 0-RTT packet, which
    # may be a replay of another connection's (RFC 9846 "Replay Attacks on
    # 0-RTT"); it stays true, and is always false at a client and at a
    # server that took no 0-RTT. An application keeps it apart from
    # whether the handshake has completed, after which 0-RTT data on this
    # connection is no replay (RFC 8470 "Using Early Data in HTTP").
    def stream_early_data?(stream_id) = @early_data_streams.include?(stream_id)

    # How a client's 0-RTT goes: :disabled when it sends none, :pending
    # while it sends 0-RTT packets, :accepted or :rejected once the server
    # says.
    def zero_rtt_state = @zero_rtt_state

    # The peer's transport parameters: their connection IDs must be the ones
    # its Initial packets used, and its max_ack_delay and max_idle_timeout
    # count from now on.
    def peer_transport_parameters(data)
      parameters = TransportParameters.decode(data, sender: @role == :client ? :server : :client)
      authenticate_connection_ids(parameters)
      if @tracer && @role == :server
        @tracer.version_information(server_versions: @config.versions.map(&:number), # steep:ignore
          client_versions: parameters.version_information&.available, chosen_version: @negotiation.current.number, now: @now)
      end
      violation = @negotiation.check(parameters.version_information) and raise violation
      check_zero_rtt_limits(parameters)
      @peer_ids = PeerConnectionIDs.new(@destination_connection_id, stateless_reset_token: parameters.stateless_reset_token,
        limit: @config.active_connection_id_limit, preferred_address: parameters.preferred_address)
      @tracer.parameters_set(owner: :remote, parameters:, now: @now) if @tracer # steep:ignore
      @peer_parameters = parameters
      @streams.peer_parameters = parameters
      @recovery.peer_max_ack_delay = parameters.max_ack_delay
      restart_idle(@now)
    end

    # A server confirms the handshake as it completes, and tells the client
    # with HANDSHAKE_DONE.
    def handshake_completed(event)
      @zero_rtt_state = event.early_data_accepted ? :accepted : :rejected if @zero_rtt_state == :pending
      @handshake_complete = true
      @handshake_completed_at = @now
      @events << Event::Connected.new(handshake: event)
      return unless @role == :server
      @handshake_done_due = true
      @new_token_due = !@new_token.nil?
      confirm(@now)
    end

    # TLS failed and has forgotten its secrets: the connection closes with
    # `code`, a transport error of the CRYPTO frame.
    def tls_failed(code, reason)
      return unless @state == :open
      enter_closing(ConnectionError.new(code:, frame_type: CryptoStream::FRAME_TYPE, reason: reason.to_s, application: false), @now)
    end

    def tls_event(event) = @events << Event::TLSEvent.new(event:)

    # A ticket becomes a QUIC::Session with the server's transport
    # parameters that 0-RTT may use. The newest MAX_HELD_TICKETS are held
    # until taken: one more drops the oldest, so that a server sending
    # tickets without end cannot make a client keep them all.
    def session_ticket(tls_session)
      parameters = @peer_parameters or raise "a ticket comes after the server's transport parameters"
      held = @events.select { |event| event.is_a?(Event::SessionTicket) }
      if held.size >= MAX_HELD_TICKETS
        @events.delete(held.fetch(0))
        @tracer.tls_trace(Raiha::TLS::Trace::TicketIgnored.new(reason: :too_many_tickets)) if @tracer.respond_to?(:tls_trace) # steep:ignore
      end
      @events << Event::SessionTicket.new(session: Session.new(tls: tls_session, transport_parameters: parameters.remembered,
        alpn: tls_session.alpn, version: @negotiation.current.number))
    end

    # Recovery::Duty::_Owner

    def crypto_data_acked(duty) = binding.crypto_acked(duty)

    def crypto_data_lost(duty) = binding.crypto_lost(duty)

    def ack_frame_acked(duty) = @recovery.ack_frame_acknowledged(duty.space, largest: duty.largest)

    def stream_data_acked(duty) = @streams.stream_data_acked(duty)

    def stream_data_lost(duty) = @streams.stream_data_lost(duty)

    def reset_stream_acked(duty) = @streams.reset_stream_acked(duty)

    def reset_stream_lost(duty) = @streams.reset_stream_lost(duty)

    def stop_sending_lost(duty) = @streams.stop_sending_lost(duty)

    def max_data_lost(duty) = @streams.max_data_lost(duty)

    def max_stream_data_lost(duty) = @streams.max_stream_data_lost(duty)

    def data_blocked_lost(duty) = @streams.data_blocked_lost(duty)

    def stream_data_blocked_lost(duty) = @streams.stream_data_blocked_lost(duty)

    def streams_blocked_lost(duty) = @streams.streams_blocked_lost(duty)

    def max_streams_lost(duty) = @streams.max_streams_lost(duty)

    def retire_connection_id_acked(duty) = @peer_ids&.retire_acked(duty)

    def retire_connection_id_lost(duty) = @peer_ids&.retire_lost(duty)

    # A NEW_CONNECTION_ID frame lost goes again.
    def new_connection_id_lost(duty) = @issued.lost(duty)

    # An ID this end issued is acknowledged: the peer has one to send with
    # on a new path, and a client moves to the server's preferred address.
    def new_connection_id_acked(_duty) = move_to_preferred_address(@now)

    def new_token_lost(duty)
      @new_token_due = true if @state == :open && @new_token
    end
    # RFC 9000 "Retransmission of Information": HANDSHAKE_DONE goes again
    # until it is acknowledged.
    def handshake_done_lost
      @handshake_done_due = true if @state == :open
    end

    # The session's remembered transport parameters while 0-RTT goes, the
    # limits until the server's come.
    private def zero_rtt_parameters = (@session&.transport_parameters if @zero_rtt_state == :pending)

    # Until the application acknowledges a rejected 0-RTT, nothing may name a
    # stream this client opened, nor open one.
    private def check_zero_rtt_limits(parameters)
      remembered = zero_rtt_parameters or return
      lowered = ZERO_RTT_LIMITS.select { |name| parameters.public_send(name) < remembered.public_send(name) }
      return if lowered.empty?
      raise Violation.new("#{lowered.join(" and ")} lower than 0-RTT used", code: ErrorCode::PROTOCOL_VIOLATION,
        frame_type: CryptoStream::FRAME_TYPE)
    end

    private def zero_rtt_settled!(stream_id = nil)
      return unless @zero_rtt_rejection_unacknowledged
      return if stream_id && stream_id & Streams::SERVER_INITIATED != 0
      raise Error::ZeroRttRejected, "0-RTT was rejected; call acknowledge_zero_rtt_rejection first"
    end

    private def start_zero_rtt
      @zero_rtt_state = :pending
      parameters = zero_rtt_parameters
      @streams.peer_parameters = parameters if parameters && @peer_parameters.nil?
    end


    # A connection closing or closed takes no more from the application.
    private def open!
      raise Error::StateError, "the connection is #{@state}" unless @state == :open
    end

    private def binding = @binding || raise(Error::StateError, "no Initial packet has come from the client yet")

    # The 1-RTT keys changed to those of key phase `phase`.
    private def keys_updated(phase)
      @events << Event::KeyUpdated.new(phase:)
      @tracer.key_updated(level: :one_rtt, now: @now) if @tracer # steep:ignore
    end

    # The packet at `offset` in `datagram`, nil when there is none to take.
    # A header that does not read is dropped with the rest of the datagram
    # and nothing else: before its protection is off, anyone could have sent
    # it. So is a packet of a version not supported. A Retry or a Version
    # Negotiation packet, which fill the datagram, a client may take.
    private def parse_packet(datagram, offset, now)
      packet = Wire::Packet.parse(datagram, offset:, dcid_length: @source_connection_id.bytesize, versions: @config.versions)
      case packet
      when Wire::Packet::Parsed then packet
      when Wire::Retry then take_retry(packet, datagram.bytesize - offset, now)
      when Wire::VersionNegotiation then take_version_negotiation(packet, datagram.bytesize - offset, now)
      else dropped(:unsupported, datagram.bytesize - offset, now)
      end
    rescue Wire::Malformed
      dropped(:invalid, datagram.bytesize - offset, now)
    end

    # RFC 9000 "Handling Version Negotiation Packets": a client takes a
    # Version Negotiation before it has taken any other packet, one that
    # echoes its connection IDs, as the server's has to (RFC 9000 "Version
    # Negotiation Packet"). RFC 9368 "Version Downgrade Prevention" has it
    # ignore one that lists the version it first started in, and any after
    # it reacted to one. It starts a new attempt in the first of its versions
    # the packet lists (RFC 9368 "Incompatible Version Negotiation"), or
    # abandons the connection, sending nothing, when it lists none. Any
    # other is dropped. Nil, as the packet fills the datagram.
    private def take_version_negotiation(packet, length, now)
      unless @role == :client && @peer_source_connection_id.nil? && @retry_source_connection_id.nil? && !@negotiation.reacted &&
          packet.dcid == @source_connection_id && packet.scid == @original_destination_connection_id &&
          !packet.versions.include?(@negotiation.original.number)
        return dropped(:general, length, now)
      end
      version = @config.versions.find { |candidate| packet.versions.include?(candidate.number) }
      if @tracer
        @tracer.version_information(client_versions: @config.versions.map(&:number), server_versions: packet.versions, # steep:ignore
          chosen_version: version&.number, now:)
      end
      return start_over_after_version_negotiation(version, now) if version
      reason = "the server takes none of the versions offered, but #{packet.versions.map { |version| format("0x%08x", version) }.join(", ")}"
      error = ConnectionError.new(code: ErrorCode::CONNECTION_REFUSED, frame_type: 0, reason:, application: false)
      @state = :closed
      @close_error = error
      @binding&.discard
      @events << Event::Closed.new(error:, by_peer: true)
      nil
    end

    # A new attempt in `version`, in the same connection (RFC 9368
    # "Connections and Version Negotiation"): what the first attempt sent
    # is thrown away, 0-RTT rolled back, and TLS starts again with a new
    # ClientHello, which negotiates ALPN again (RFC 9368 "Application-Layer
    # Protocol Considerations"), to a new first Destination Connection ID
    # under new keys. Neither the session nor the token goes, as they are
    # of the first attempt's version (RFC 9369 "TLS Resumption and
    # NEW_TOKEN Tokens"). The Source Connection ID stays, which the
    # Endpoint finds the connection by. Nil, as the packet fills the
    # datagram.
    private def start_over_after_version_negotiation(version, now)
      roll_back_zero_rtt(:version_negotiation) if @zero_rtt_state == :pending
      @recovery.start_over(now:)
      @path.test_ecn_again
      @binding&.discard
      @negotiation = @negotiation.react(version, random: @random)
      @protection = PacketProtection.new(role: @role) { |phase| keys_updated(phase) }
      @kept = KeptPackets.new
      @probe_datagrams = 0
      @probed_spaces = []
      @token = Wire::EMPTY
      @session = nil
      restart_idle(now)
      start_attempt(now)
      nil
    end

    # RFC 9000 "Retry Packet": a client takes one Retry, to its connection
    # ID, before any packet of the server has opened, with the tag of its
    # first Destination Connection ID and a Source Connection ID other than
    # that. Its Initials go from then on to that connection ID with the
    # Retry's token, under the Initial keys of it, and what they carried
    # goes again (RFC 9002 "Handling Retry"); the transport parameters of
    # the server must name the Retry's Source Connection ID. The Retry is of
    # the version the attempt started in; one of another is ignored (RFC
    # 9369 "Compatible Negotiation Requirements"). Nil, as the Retry fills
    # the datagram.
    private def take_retry(packet, length, now)
      odcid = @original_destination_connection_id
      unless @role == :client && packet.version == @negotiation.chosen && @retry_source_connection_id.nil? &&
          @peer_source_connection_id.nil? && odcid &&
          packet.dcid == @source_connection_id && packet.scid != @destination_connection_id && packet.authentic?(odcid)
        return dropped(:general, length, now)
      end
      @retry_source_connection_id = packet.scid
      use_peer_connection_id(packet.scid, now)
      @token = packet.token
      @protection.install_initial(packet.scid, versions: @negotiation.initial_versions)
      Recovery::Duty.dispatch(@recovery.on_retry(now:), to: self)
      nil
    end

    # Tells the tracer that `length` bytes of packets were dropped for
    # `reason`, a trigger of qlog `packet_dropped`.
    private def dropped(reason, length, now)
      @tracer.packet_dropped(reason:, raw_length: length, now:) if @tracer # steep:ignore
      nil
    end

    # An Endpoint's packet of only an ACK, which went before the connection,
    # is one the connection sent, but not as ECT(0): the Endpoint marks
    # nothing it sends.
    private def take_early_ack(ack)
      number = @recovery.next_packet_number(:initial)
      raise ArgumentError, "early ACK #{ack.packet_number} is not packet #{number}" unless ack.packet_number == number
      @recovery.on_packet_sent(packet_type: :initial, packet_number: number, sent_bytes: ack.bytes, ack_eliciting: false, in_flight: false,
        duties: [], now: ack.time, ecn: :not_ect)
      @path.datagram_sent(ack.bytes)
      @packets_sent += 1
      @bytes_sent += ack.bytes
    end

    # Tells the tracer of an Endpoint's packet of only an ACK, as sent when
    # it went.
    private def trace_early_ack(ack)
      return unless @tracer
      frames = Wire::Frame.parse(ack.payload, packet_type: :initial, ack_delay_exponent: DEFAULT_ACK_DELAY_EXPONENT) if @tracer.trace_frames? # steep:ignore
      @tracer.packet_sent(header: Tracer::PacketHeader.of(ack.header, ack.packet_number), frames:, raw_length: ack.bytes, now: ack.time) # steep:ignore
    end

    # Keeps a Handshake or 1-RTT packet whose keys have not come yet, as
    # RFC 9001 "Receiving Out-of-Order Protected Packets" asks: a client's
    # that came before the server's Initial, or a server's 1-RTT that came
    # before the client's Finished, whose keys come only once the handshake
    # is complete (RFC 9001 "Receiving 1-RTT Packets Before the Handshake
    # Completes"). Past what KeptPackets keeps, and of a level whose keys
    # are gone or none, it is dropped.
    private def keep(packet, level, length, from:, to:, ecn:, now:)
      kept = KEPT_LEVELS.include?(level) && !@protection.discarded?(level) &&
        @kept.keep(packet.datagram.byteslice(packet.offset, length) || "".b, level:, from:, to:, ecn:, received_at: now)
      dropped(:key_unavailable, length, now) unless kept
      nil
    end

    # Opens the packets kept whose keys have come, in the order they came,
    # each on the path it came on, as at once (receive); those of a level
    # whose keys are gone are dropped. One opened may bring the keys of
    # another.
    private def open_kept(now)
      while @state == :open
        ready = @kept.take { |level| @protection.can_read?(level) || @protection.discarded?(level) }
        break if ready.empty?
        ready.each do |kept|
          break unless @state == :open
          next dropped(:key_unavailable, kept.bytes.bytesize, now) if @protection.discarded?(kept.level)
          packet = parse_packet(kept.bytes, 0, now) or next
          path = path_of(kept.to, kept.from)
          next dropped(:rejected, kept.bytes.bytesize, now) unless path || (@role == :server && @handshake_confirmed)
          receive_packet(packet, from: kept.from, to: kept.to, ecn: kept.ecn, now:, path:, received_at: kept.received_at)
        end
      end
    end

    # `path` is the one `from` and `to` name, nil when the connection does
    # not know it. A packet whose keys have not come is kept until they do
    # (keep); `received_at` is when one kept came.
    private def receive_packet(packet, from:, to:, ecn:, now:, path:, received_at: now)
      header = packet.header
      level = header.type
      length = packet.end_offset - packet.offset
      if header.is_a?(Wire::LongHeader) && (id = @peer_source_connection_id) && header.scid != id
        return dropped(:connection_unknown, length, now)
      end
      # RFC 9369 "Compatible Negotiation Requirements": a packet of a
      # version this end does not take now is dropped.
      unless !header.is_a?(Wire::LongHeader) || @negotiation.accepts?(header.type, header.version) || (@binding.nil? && !@versions_given)
        return dropped(:unsupported, length, now)
      end
      # RFC 9000 "Datagram Size": a server drops an Initial packet in a
      # datagram under 1200 bytes.
      return dropped(:invalid, length, now) if @role == :server && level == :initial && packet.datagram.bytesize < MIN_INITIAL_DATAGRAM
      first = @role == :server && @binding.nil?
      version = header.is_a?(Wire::LongHeader) ? header.version : nil
      keys = (first ? first_initial_keys(header) : @protection.read_keys(level, version:)) or return keep(packet, level, length, from:, to:, ecn:, now:)
      unmasked = packet.unmask(keys.header_protection, largest: @recovery.largest_received(level))
      payload = (first ? unmasked.open(keys.aead) : @protection.open(level, unmasked, now:, pto: @path.rtt.pto_period))
      return dropped(:decryption_failure, length, now) unless payload
      # RFC 9000 "Migration to a Preferred Address": a server moved there
      # drops what comes to another address newer than the move, and takes
      # what is older, late on the way.
      moved = @moved_after
      return dropped(:rejected, length, now) if moved && level == :one_rtt && unmasked.packet_number > moved && !preferred_local?(to)
      accept_first_initial(header, from, to) if first && header.is_a?(Wire::LongHeader)
      frames = Wire::Frame.parse(payload, packet_type: level, ack_delay_exponent: peer_ack_delay_exponent(level))
      learn_version(header, frames) if @role == :client && level == :initial
      largest = @recovery.largest_received(level)
      processed = @recovery.on_packet_received(packet_type: level, packet_number: unmasked.packet_number, ecn:,
        ack_eliciting: frames.any?(&:ack_eliciting?), now:, received_at:)
      return dropped(:duplicate, length, now) unless processed
      if @tracer
        @tracer.packet_received(header: Tracer::PacketHeader.of(unmasked.header, unmasked.packet_number), # steep:ignore
          frames: @tracer.trace_frames? ? frames : nil, raw_length: length, now:) # steep:ignore
      end
      # RFC 9000 "Idle Timeout": a packet received and processed, which a
      # duplicate is not.
      restart_idle(now)
      @packets_received += 1
      @bytes_received += length
      @eliciting_since_received = false
      adopt_peer_connection_id(header, now) if @role == :client && header.is_a?(Wire::LongHeader) && level == :initial
      dcid = unmasked.header.dcid
      if probing_frames?(frames)
        path ||= probed_path(to, from, packet.datagram.bytesize, now)
      elsif level == :one_rtt && (largest.nil? || unmasked.packet_number > largest)
        path = migrate(path, to, from, dcid, packet.datagram.bytesize, now) || path unless path.equal?(@path)
        @newest_path = path
      end
      # A packet from an address no path has, late or with no ID to answer
      # with, is taken with no path: a challenge in it goes unanswered,
      # rather than answered on another path (RFC 9000 "Path Validation").
      if level == :one_rtt && path.equal?(@path)
        before = @received_dcid
        @received_dcid = dcid
        @tracer.connection_id_updated(owner: :local, old: before, new: dcid, now:) if @tracer && before && before != dcid # steep:ignore
      end
      frames.each { |frame| receive_frame(level, frame, now, dcid, path) }
      if @role == :server && level == :handshake
        validate_address(now)
        discard_level(:initial, now)
      end
      true
    end

    # RFC 9000 "Authenticating Connection IDs": the connection IDs the peer
    # names in its transport parameters are those of the Initial packets,
    # and a Retry's when there was one, or the connection fails with
    # TRANSPORT_PARAMETER_ERROR.
    private def authenticate_connection_ids(parameters)
      wrong = [] #: Array[Symbol]
      wrong << :initial_source_connection_id unless parameters.initial_source_connection_id == @peer_source_connection_id
      if @role == :client
        wrong << :original_destination_connection_id unless parameters.original_destination_connection_id == @original_destination_connection_id
        wrong << :retry_source_connection_id unless parameters.retry_source_connection_id == @retry_source_connection_id
      end
      return if wrong.empty?
      raise Violation.new("#{wrong.join(" and ")} not as the packets had it", code: ErrorCode::TRANSPORT_PARAMETER_ERROR,
        frame_type: CryptoStream::FRAME_TYPE)
    end

    # The keys a client's first Initial is sealed with, from its own
    # Destination Connection ID; nil for any other packet.
    private def first_initial_keys(header)
      return nil unless header.is_a?(Wire::LongHeader) && header.type == :initial
      Crypto::Initial.derive(dcid: header.dcid, version: header.version).client
    end

    private def server_negotiation(original, negotiated)
      Negotiation.server(versions: @config.versions, deployed: @config.deployed, original:, negotiated:, random: @random)
    end

    # The peer's ID this end sends with from now on: the tracer hears when
    # it changes (qlog `connection_id_updated`).
    private def use_peer_connection_id(connection_id, now)
      before = @destination_connection_id
      @destination_connection_id = connection_id
      return if before == connection_id
      @tracer.connection_id_updated(owner: :remote, old: before, new: connection_id, now:) if @tracer # steep:ignore
    end

    # The server learns from the client's first Initial, once it has opened,
    # its connection ID, address and the Destination Connection ID its
    # Initial keys come from, and the addresses of the path. Until then
    # anyone could have sent it.
    private def accept_first_initial(header, from, to)
      @path.learn(local: to, remote: from)
      @destination_connection_id = header.scid
      @peer_source_connection_id = header.scid
      @negotiation = server_negotiation(header.version, header.version) unless @versions_given
      negotiation = @negotiation
      # RFC 9369 "Compatible Negotiation Requirements": the client's Initials
      # keep coming in its version until it learns the server's, which every
      # CRYPTO frame of the server goes in. The Handshake keys, which TLS
      # gives as it starts, take the labels of the server's.
      @protection.install_initial(header.dcid, versions: negotiation.initial_versions)
      @protection.negotiate(negotiation.current)
      @original_destination_connection_id ||= header.dcid
      parameters = @config.transport_parameters(initial_source_connection_id: @source_connection_id,
        original_destination_connection_id: @original_destination_connection_id, retry_source_connection_id: @retry_source_connection_id,
        stateless_reset_token: @stateless_reset_token, preferred_address: @issued.preferred_address(@config.preferred_address),
        version_information: @negotiation.information)
      @tracer.parameters_set(owner: :local, parameters:, now: @now) if @tracer # steep:ignore
      @binding = @start_binding.call(self, parameters, negotiation.current)
    end

    # A client's attempt to connect in the version its negotiation is in: a
    # first Destination Connection ID of its own, the Initial keys from it,
    # and TLS started with the transport parameters.
    private def start_attempt(now)
      @destination_connection_id = @random.bytes(INITIAL_DCID_LENGTH).b
      @original_destination_connection_id = @destination_connection_id
      @protection.install_initial(@destination_connection_id, versions: @negotiation.initial_versions)
      parameters = @config.transport_parameters(initial_source_connection_id: @source_connection_id,
        version_information: @negotiation.information)
      if @tracer
        @tracer.version_information(client_versions: @negotiation.available, chosen_version: @negotiation.chosen.number, now:) # steep:ignore
        @tracer.parameters_set(owner: :local, parameters:, now:) # steep:ignore
      end
      @binding = @start_binding.call(self, parameters, @negotiation.chosen)
    end

    # RFC 9369 "Compatible Negotiation Requirements": a client learns the
    # version from the server's first Initial that opens in another version
    # than the one it started in, or from one in that version with a CRYPTO
    # frame, before it takes the frames; it sends its Initials in that
    # version from then on, and the keys TLS gives take its labels.
    private def learn_version(header, frames)
      return if @negotiation.negotiated || !header.is_a?(Wire::LongHeader)
      version = header.version
      return if version == @negotiation.chosen && frames.none?(Wire::Frame::Crypto)
      @negotiation = @negotiation.learn(version)
      @protection.negotiate(version)
      return unless @tracer && version != @negotiation.chosen
      @tracer.version_information(client_versions: @negotiation.available, chosen_version: version.number, now: @now) # steep:ignore
    end

    # A client takes the Source Connection ID of the server's first Initial
    # packet as the Destination Connection ID of its own, and only that one
    # (RFC 9000 "Negotiating Connection IDs").
    private def adopt_peer_connection_id(header, now)
      return if @peer_source_connection_id
      use_peer_connection_id(header.scid, now)
      @peer_source_connection_id = header.scid
    end

    private def receive_frame(level, frame, now, dcid, path)
      return unless @state == :open
      case frame
      when Wire::Frame::Crypto
        again = binding.receive_crypto(level, frame, time: tls_time(now))
        send_again_at_once if again && level == :initial && @role == :server
      when Wire::Frame::Ack
        Recovery::Duty.dispatch(@recovery.on_ack_received(packet_type: level, ack: frame, now:), to: self)
        @protection.acknowledged(frame.largest) if level == :one_rtt
      when Wire::Frame::ConnectionClose
        enter_draining(ConnectionError.new(code: frame.code, frame_type: frame.frame_type, reason: frame.reason, application: frame.application), now)
      when Wire::Frame::HandshakeDone
        raise Violation.new("HANDSHAKE_DONE from a client", frame_type: 0x1e) if @role == :server
        confirm(now)
      # Only a server sends NEW_TOKEN (RFC 9000 "NEW_TOKEN Frames"); a
      # client passes the token on for a later connection.
      when Wire::Frame::NewToken
        raise Violation.new("NEW_TOKEN from a client", frame_type: 0x07) if @role == :server
        @events << Event::NewToken.new(token: Token.new(value: frame.token, version: @negotiation.current.number))
      when Wire::Frame::Stream
        @streams.receive_stream(frame, now:)
        @early_data_streams << frame.stream_id if level == :zero_rtt
      when Wire::Frame::MaxData then @streams.receive_max_data(frame, now:)
      when Wire::Frame::MaxStreamData then @streams.receive_max_stream_data(frame, now:)
      when Wire::Frame::MaxStreams then @streams.receive_max_streams(frame)
      when Wire::Frame::DataBlocked then @streams.receive_data_blocked(frame)
      when Wire::Frame::StreamDataBlocked then @streams.receive_stream_data_blocked(frame, now:)
      when Wire::Frame::ResetStream then @streams.receive_reset_stream(frame, now:)
      when Wire::Frame::StopSending then @streams.receive_stop_sending(frame, now:)
      when Wire::Frame::StreamsBlocked then @streams.receive_streams_blocked(frame)
      when Wire::Frame::Datagram then @datagrams.receive(frame)
      when Wire::Frame::NewConnectionID
        ids = @peer_ids or raise Violation.new("NEW_CONNECTION_ID before the transport parameters", frame_type: PeerConnectionIDs::FRAME_TYPE)
        ids.receive(frame)
        use_peer_connection_id(ids.current, now)
        reassign_connection_ids(ids)
      when Wire::Frame::RetireConnectionID then @issued.retire(frame, dcid:, forget_at: now + RETIRED_PTOS * @path.rtt.pto_period)
      when Wire::Frame::PathChallenge
        # A challenge on a path the connection takes no probe on goes
        # unanswered.
        if path
          path.challenged(frame.data)
          @non_probing_due = true if path.equal?(@path)
        end
      when Wire::Frame::PathResponse
        answered = [@path, *@validating].find { |each| each.responded(frame.data, now:) }
        if answered.equal?(@path)
          # The path is the one to go back to once its validation is over,
          # the full datagram answered too, not when the answer to a short
          # one validates its address.
          unless @path.validating?
            trace_migration(:migration_complete, @path, now)
            previous = @last_validated
            remember_validated(@path)
            give_new_token(now) unless previous&.remote&.first == @path.remote&.first
          end
          lift_amplification_limit(now)
        elsif answered && !answered.validating?
          trace_migration(:probing_successful, answered, now)
          if answered.equal?(@preferred_path)
            switch_to(answered, now, revalidate: false)
          elsif answered.equal?(@newest_path) && preferred_local?(answered.local)
            move_to_own_preferred_address(answered, now)
          end
        end
      end
    end

    # RFC 9001 "Discarding Handshake Keys": once the handshake is
    # confirmed, the Handshake keys go, and loss recovery counts Application
    # Data.
    private def confirm(now)
      return if @handshake_confirmed
      @handshake_confirmed = true
      @recovery.handshake_confirmed!(now:)
      @protection.handshake_confirmed!
      discard_level(:handshake, now)
      peer = @peer_parameters
      @issued.issue(peer.active_connection_id_limit) if peer
      # A server sends to zero-length IDs on any path, with none to wait for.
      move_to_preferred_address(now) if @source_connection_id.empty?
    end

    # RFC 9000 "Immediate Close": what was being sent stops, and only the
    # CONNECTION_CLOSE frame goes, as soon as it can.
    private def enter_closing(error, now)
      @state = :closing
      @close_error = error
      @close_deadline = now + CLOSE_PTOS * @path.rtt.pto_period
      @close_frame_due = true
      @binding&.discard
      @events << Event::Closed.new(error:, by_peer: false)
    end

    private def close_for(violation, now)
      error = ConnectionError.new(code: violation.code, frame_type: violation.frame_type || 0, reason: violation.message, application: false)
      enter_closing(error, now)
    end

    # The peer closed: nothing more is sent, and what comes is dropped for
    # three PTOs (RFC 9000 "Draining Connection State").
    private def enter_draining(error, now)
      @state = :draining
      @close_error = error
      @close_deadline = now + CLOSE_PTOS * @path.rtt.pto_period
      @binding&.discard
      @events << Event::Closed.new(error:, by_peer: true)
    end

    # RFC 9000 "Idle Timeout": the connection ends at once, with nothing
    # sent.
    private def time_out_idly = close_silently("idle timeout")

    # The connection ends at once for `reason`, with nothing sent.
    private def close_silently(reason)
      error = ConnectionError.new(code: ErrorCode::NO_ERROR, frame_type: 0, reason:, application: false)
      @state = :closed
      @close_error = error
      @binding&.discard
      @events << Event::Closed.new(error:, by_peer: false)
    end

    # The idle timeout starts again from `now`: the smaller of the two ends'
    # max_idle_timeout, 0 being none, and three PTOs at least.
    private def restart_idle(now)
      timeouts = [@config.max_idle_timeout, @peer_parameters&.max_idle_timeout].compact.reject(&:zero?)
      timeout = timeouts.min
      @idle_deadline = timeout && now + [timeout, CLOSE_PTOS * @path.rtt.pto_period].max
    end

    # The next datagram to send, as [datagram, its path, whether it goes
    # alone], nil when there is nothing. What elicits an ACK goes only
    # while the congestion window has room for a datagram more and pacing
    # lets it go, or a probe is due, which waits on neither (RFC 9002
    # "Probe Timeout"); a datagram of ACKs alone waits on nothing (RFC 9002
    # "Pacing"). The 1-RTT keys change first when a key update is due, before
    # a probe of a path too; when they cannot and are at their
    # confidentiality limit, the connection closes. While closing, only the
    # CONNECTION_CLOSE frame, when due. When nothing goes, the path hears
    # why.
    private def next_datagram(now)
      unless @state == :open
        closing = closing_datagram(now) or return nil
        return [closing, @path, false]
      end
      begin
        @protection.update_keys_if_due
      rescue Violation => error
        close_for(error, now)
        closing = closing_datagram(now) or return nil
        return [closing, @path, false]
      end
      probe = probing_datagram(now) || mtu_probe_datagram(now) and return probe
      limit = @path.max_datagram_size
      budget = amplification_budget(now)
      limit = [limit, budget].min if budget
      return stopped(:amplification, now) if limit < MIN_INITIAL_DATAGRAM
      fits = @path.bytes_in_flight + limit <= @path.window
      paced = fits && @path.paced?(limit, now)
      eliciting = paced || @probe_datagrams.positive?
      pending = [] #: Array[Pending]
      used = 0
      LEVELS.each do |level|
        next unless @protection.can_write?(level)
        # 0-RTT only until the server says, and never once 1-RTT can go.
        next if level == :zero_rtt && (@zero_rtt_state != :pending || @protection.can_write?(:one_rtt))
        header = header_for(level)
        room = limit - used - overhead(header)
        frames, duties = frames_for(level, room, eliciting, now)
        next if frames.empty?
        packet_number = @recovery.next_packet_number(level)
        length = @recovery.packet_number_length(level, packet_number)
        pending << Pending.new(level:, header:, packet_number:, packet_number_length: length, frames:, duties:)
        used += overhead(header) + Wire::Frame.encode(frames, ack_delay_exponent: own_ack_delay_exponent(level)).bytesize
      end
      return stopped(eliciting ? :drained : (fits ? :pacing : :congestion), now) if pending.empty?
      datagram = seal(pending, now)
      @probe_datagrams -= 1 if @probe_datagrams.positive? && pending.any? { |packet| packet.frames.any?(&:ack_eliciting?) }
      @path.datagram_sent(datagram.bytesize)
      discard_level(:initial, now) if @role == :client && pending.any? { |packet| packet.level == :handshake }
      [datagram, @path, false]
    end

    # Sending stops for `reason`: the path keeps whether the congestion
    # window went unused, which loss recovery tells the congestion
    # controller (RFC 9002 "Underutilizing the Congestion Window"), and
    # hears whether stream data or DATAGRAMs wait, for its rate meter. With
    # the window too full for a datagram more, what is left waits on it.
    private def stopped(reason, now)
      waiting = !@streams.urgency.nil? || !@datagrams.urgency(now:).nil?
      @path.transmission_stopped(reason, waiting:, next_packet_number: @recovery.upcoming_packet_number(:one_rtt))
      nil
    end

    # How many bytes a server may still send on the path before the
    # client's address is validated, nil once it is. Under a datagram's
    # worth, it stops, and loss recovery sets no timer meanwhile (RFC 9002
    # "Handling Anti-Amplification Limits").
    private def amplification_budget(now)
      budget = @path.amplification_budget or return nil
      if budget < MIN_INITIAL_DATAGRAM && !@amplification_limited
        @amplification_limited = true
        @recovery.amplification_limited(true, now:)
      end
      budget
    end

    private def count_received(datagram, path, now)
      path.datagram_received(datagram.bytesize)
      return unless path.equal?(@path) && @amplification_limited
      budget = @path.amplification_budget
      return if budget && budget < MIN_INITIAL_DATAGRAM
      @amplification_limited = false
      @recovery.amplification_limited(false, now:)
    end

    # A Handshake packet from the client proves its address.
    private def validate_address(now)
      return if @path.validated?
      @path.validate
      lift_amplification_limit(now)
    end

    # The path in use has its address validated: what its amplification
    # limit stopped goes again, and loss recovery sets its timer again.
    private def lift_amplification_limit(now)
      return unless @amplification_limited
      @amplification_limited = false
      @recovery.amplification_limited(false, now:)
    end

    # RFC 9002 "Speeding up Handshake Completion": a client whose Initial
    # carries CRYPTO data again has not had all of the server's Initial
    # packets, or takes its RTT for shorter than it is. What the server's
    # oldest Initial and Handshake packets in flight carry goes again
    # without waiting for the PTO, coalesced, their records left as a
    # probe's are; SEND_AGAIN_AT_ONCE times a connection at most, so that
    # the two ends do not answer each other for ever. It is no probe: it
    # waits on the congestion window and pacing as anything that elicits an
    # ACK, and the amplification limit holds as ever. The ClientHellos of
    # one PTO of the client, which come together, count once: CRYPTO data
    # of Initial waiting to go takes the others, so that the times left go
    # to later rounds a loss in a burst does not reach.
    private def send_again_at_once
      return if @sent_again_at_once >= SEND_AGAIN_AT_ONCE || !@recovery.oldest_ack_eliciting(:initial)
      return if binding.crypto_pending?(:initial)
      @sent_again_at_once += 1
      fill_probe(:initial)
      fill_probe(:handshake)
    end

    # A PTO asks for `probe.packets` datagrams that elicit an ACK, each with
    # a packet of `probe.space` and those of the other spaces with
    # ack-eliciting packets in flight that fit (RFC 9002 "Sending Probe
    # Packets"): a server's Initial and Handshake probes go together, as the
    # client may have the keys of only one, and a loss of a burst takes no
    # one space's probes alone. What does not fit goes in no more datagrams
    # past the congestion window.
    private def probe(probe)
      @probed_spaces.clear unless @probe_datagrams.positive?
      PROBED_SPACES.each do |space|
        next unless space == probe.space || @recovery.oldest_ack_eliciting(space)
        @probed_spaces << space unless @probed_spaces.include?(space)
      end
      @probe_datagrams += probe.packets
    end

    private def probing?(space) = @probe_datagrams.positive? && @probed_spaces.include?(space)

    # A probe of `level`, or what a server sends again at once, carries what
    # is new when there is some, else the duties of the oldest packet in
    # flight that has any again, its record left as it is, else (a probe) a
    # PING (loss recovery's design, "Probes").
    private def fill_probe(level)
      return if binding.crypto_pending?(level) || (level == :one_rtt && @handshake_done_due)
      oldest = @recovery.oldest_to_send_again(SPACES.fetch(level)) or return
      Recovery::Duty.dispatch(Recovery::Outcome.new(acked: Recovery::Outcome::NO_PACKETS, lost: [oldest], probe: nil), to: self)
    end

    # RFC 9001 "Discarding Unused Keys": the keys of `level`, its CRYPTO
    # stream and what was sent in it go, once. A client's Initial keys go when
    # it first sends a Handshake packet, a server's when it first processes
    # one.
    private def discard_level(level, now)
      return if @protection.discarded?(level)
      @probed_spaces.delete(SPACES.fetch(level))
      @protection.discard(level)
      binding.discard_level(level)
      @recovery.discard_space(level, now:)
    end

    # The CONNECTION_CLOSE frame in a packet of each level there are keys to
    # write, since the peer may not have all of them yet (RFC 9000 "Immediate
    # Close during the Handshake").
    private def closing_datagram(now)
      return nil unless @state == :closing && @close_frame_due
      budget = amplification_budget(now)
      return nil if budget && budget < MIN_INITIAL_DATAGRAM
      @close_frame_due = false
      pending = CLOSE_LEVELS.filter_map do |level|
        next unless @protection.can_write?(level)
        packet_number = @recovery.next_packet_number(level)
        Pending.new(level:, header: header_for(level), packet_number:, packet_number_length: @recovery.packet_number_length(level, packet_number),
          frames: [close_frame(level)], duties: [])
      end
      return nil if pending.empty?
      datagram = seal(pending, now)
      @path.datagram_sent(datagram.bytesize)
      datagram
    end

    # An application's error closes with APPLICATION_ERROR and no reason in
    # Initial and Handshake packets, where only a transport error may go.
    private def close_frame(level)
      error = @close_error or raise Error::StateError, "the connection is not closing"
      reason = error.reason.b.byteslice(0, MAX_REASON_LENGTH) #: String
      if error.application && level != :one_rtt
        Wire::Frame::ConnectionClose.new(code: ErrorCode::APPLICATION_ERROR, frame_type: 0, reason: "".b, application: false)
      else
        Wire::Frame::ConnectionClose.new(code: error.code, frame_type: error.application ? nil : error.frame_type || 0, reason:,
          application: error.application)
      end
    end

    # The frames of `level` that fit in `room` bytes, and their duties: an
    # ACK when one is owed and the packet goes anyway, or is due, then, when
    # frames that elicit an ACK may go, HANDSHAKE_DONE and CRYPTO, credit,
    # RESET_STREAM and STOP_SENDING, RETIRE_CONNECTION_ID, BLOCKED frames,
    # DATAGRAM frames and stream data in order of urgency, and a PING for a
    # probe with nothing else. A 1-RTT packet that would carry an ACK alone carries a PING too
    # once a round trip, so that the peer acknowledges the ACKs and what they
    # acknowledge can be let go (RFC 9000 "Limiting Ranges by Tracking ACK
    # Frames"); the ranges of Initial and Handshake go with their keys.
    private def frames_for(level, room, eliciting, now)
      frames = [] #: Array[Wire::Frame::t]
      duties = [] #: Array[Recovery::Duty::t]
      space = SPACES.fetch(level)
      # RFC 9000 "Frames and Frame Types": no ACK in a 0-RTT packet.
      ack = @recovery.ack_frame(space, now:) if level != :zero_rtt && (@recovery.ack_owed?(space) || @recovery.ack_due?(space, now:))
      application = level == :one_rtt || level == :zero_rtt
      room -= Wire::Frame.encode([ack], ack_delay_exponent: own_ack_delay_exponent(level)).bytesize if ack
      fill_probe(level) if probing?(space)
      if eliciting && level == :one_rtt && @handshake_done_due && room.positive?
        @handshake_done_due = false
        frames << Wire::Frame::HandshakeDone.new
        duties << Recovery::Duty::HandshakeDone.new
        room -= 1
      end
      new_token = @new_token
      if eliciting && level == :one_rtt && @new_token_due && new_token
        frame = Wire::Frame::NewToken.new(token: new_token)
        size = Wire::Frame.encode([frame], ack_delay_exponent: 0).bytesize
        if size <= room
          @new_token_due = false
          frames << frame
          duties << Recovery::Duty::NewToken.new
          room -= size
        end
      end
      while eliciting && room.positive? && (frame, duty = binding.next_crypto_frame(level, room))
        frames << frame
        duties << duty
        room -= Wire::Frame.encode([frame], ack_delay_exponent: 0).bytesize
      end
      while eliciting && application && (credit, credit_duty = @streams.next_credit(room, now:, rtt: rtt_sample))
        frames << credit
        duties << credit_duty
        room -= Wire::Frame.encode([credit], ack_delay_exponent: 0).bytesize
      end
      while eliciting && application && (abandon, abandon_duty = @streams.next_abandon(room))
        frames << abandon
        duties << abandon_duty
        room -= Wire::Frame.encode([abandon], ack_delay_exponent: 0).bytesize
      end
      while eliciting && level == :one_rtt && (retire, retire_duty = @peer_ids&.next_frame(room))
        frames << retire
        duties << retire_duty
        room -= Wire::Frame.encode([retire], ack_delay_exponent: 0).bytesize
      end
      while eliciting && level == :one_rtt && (issued, issued_duty = @issued.next_frame(room))
        frames << issued
        duties << issued_duty
        room -= Wire::Frame.encode([issued], ack_delay_exponent: 0).bytesize
      end
      while eliciting && application && (blocked, blocked_duty = @streams.next_blocked(room))
        frames << blocked
        duties << blocked_duty
        room -= Wire::Frame.encode([blocked], ack_delay_exponent: 0).bytesize
      end
      while eliciting && application && room.positive? && (data, data_duty = next_application_frame(room, now))
        frames << data
        duties << data_duty if data_duty
        room -= Wire::Frame.encode([data], ack_delay_exponent: 0).bytesize
      end
      if probing?(space) && frames.none?(&:ack_eliciting?) && room.positive?
        frames << Wire::Frame::Ping.new
        room -= 1
      end
      if eliciting && level == :one_rtt && @non_probing_due && room.positive?
        @non_probing_due = false
        unless frames.any? { |frame| frame.ack_eliciting? && !frame.is_a?(Wire::Frame::NewConnectionID) }
          frames << Wire::Frame::Ping.new
          room -= 1
        end
      end
      if ack && eliciting && level == :one_rtt && frames.none?(&:ack_eliciting?) && room.positive? &&
          @recovery.ack_due?(space, now:) && @recovery.ping_with_ack?(space, now:)
        frames << Wire::Frame::Ping.new
        room -= 1
      end
      if ack && (frames.any? || @recovery.ack_due?(space, now:))
        frames.unshift(ack)
        duties.unshift(Recovery::Duty::Ack.new(space:, largest: ack.largest))
        @recovery.on_ack_sent(space, now:)
      end
      [frames, duties]
    end

    # The next DATAGRAM frame or STREAM frame in no more than `room` bytes,
    # and the duty of a STREAM frame. A DATAGRAM goes before the streams of
    # its urgency and those less urgent, as RFC 9218 counts urgency; what
    # goes second takes the room the first does not fit in.
    private def next_application_frame(room, now)
      urgency = @streams.urgency
      datagram_urgency = @datagrams.urgency(now:)
      if datagram_urgency && (urgency.nil? || datagram_urgency <= urgency)
        next_datagram_frame(room, now) || @streams.next_stream_frame(room)
      else
        @streams.next_stream_frame(room) || next_datagram_frame(room, now)
      end
    end

    private def next_datagram_frame(room, now)
      frame = @datagrams.next_frame(room, now:) or return nil
      [frame, nil]
    end

    # A datagram of a path's probes alone (loss recovery's design,
    # "Probes"): the PATH_RESPONSE to a PATH_CHALLENGE waiting for its
    # answer, and a PATH_CHALLENGE of the path's validation when one is
    # due, the paths in turn, the one in use first and the one to go back
    # to last, on the path the challenge came on (RFC 9000 "Path
    # Validation"); a path besides the one in use with no ID of its own
    # sends nothing. Padded to
    # MIN_INITIAL_DATAGRAM bytes when the path's amplification limit lets
    # it, else as small as it is, so that what is left of the limit takes
    # the challenges after (RFC 9000 "Path Validation"), it waits on
    # neither the congestion window nor pacing, and counts nothing in
    # flight. Lost, it does not go again: the peer sends a new challenge,
    # and the validation its next.
    private def probing_datagram(now)
      return nil unless @protection.can_write?(:one_rtt)
      [@path, *@validating, @last_validated].compact.uniq.each do |path|
        current = path.equal?(@path)
        next unless current || path.destination_connection_id
        response = path.challenge
        data = @random.bytes(CHALLENGE_LENGTH).b if path.challenge_due?(now)
        frames = [] #: Array[Wire::Frame::t]
        frames << Wire::Frame::PathResponse.new(data: response) if response
        frames << Wire::Frame::PathChallenge.new(data:) if data
        next if frames.empty?
        header = Wire::ShortHeader.new(dcid: (current ? nil : path.destination_connection_id) || @destination_connection_id,
          key_phase: @protection.key_phase_bit)
        budget = current ? amplification_budget(now) : path.amplification_budget
        next if budget && budget < overhead(header) + Wire::Frame.encode(frames, ack_delay_exponent: 0).bytesize
        path.answered if response
        packet_number = @recovery.next_packet_number(:one_rtt)
        pending = Pending.new(level: :one_rtt, header:, packet_number:,
          packet_number_length: @recovery.packet_number_length(:one_rtt, packet_number), frames:, duties: [])
        target = budget.nil? || budget >= MIN_INITIAL_DATAGRAM ? MIN_INITIAL_DATAGRAM : 0
        datagram = seal([pending], now, target:, probing: true, path:)
        path.challenge_sent(data, full_size: datagram.bytesize >= MIN_INITIAL_DATAGRAM, now:) if data
        path.datagram_sent(datagram.bytesize)
        return [datagram, path, false]
      end
      nil
    end

    # RFC 8899 "Datagram Packetization Layer Path MTU Discovery": once the
    # handshake is confirmed and the path in use is validated, the path is
    # searched for the largest datagram it carries, up to MAX_MTU_PROBE of
    # its family and the peer's max_udp_payload_size, unless the Config
    # says no (enable_pmtud). A probe due goes when the congestion window
    # has room for it and pacing lets it go, after any probe of loss
    # recovery: a 1-RTT packet of PING and PADDING alone, which fills a
    # datagram of the size and goes alone, so that a datagram too large
    # takes nothing else with it. It counts in flight, and its loss tells
    # the congestion controller nothing.
    private def mtu_probe_datagram(now)
      path = @path
      peer = @peer_parameters
      remote = path.remote
      return nil unless @config.enable_pmtud && @handshake_confirmed && @probe_datagrams.zero? && peer && remote
      return nil unless path.validated? && !path.validating?
      path.search_mtu(up_to: [MAX_MTU_PROBE.fetch(remote[0].include?(":") ? :ipv6 : :ipv4), peer.max_udp_payload_size].min)
      size = path.mtu_probe_size or return nil
      return nil unless path.bytes_in_flight + size <= path.window && path.paced?(size, now)
      packet_number = @recovery.next_packet_number(:one_rtt)
      pending = Pending.new(level: :one_rtt, header: header_for(:one_rtt), packet_number:,
        packet_number_length: @recovery.packet_number_length(:one_rtt, packet_number), frames: [Wire::Frame::Ping.new], duties: [])
      datagram = seal([pending], now, target: size, mtu_probe: true)
      path.mtu_probe_sent(size)
      path.datagram_sent(datagram.bytesize)
      [datagram, path, true]
    end

    # A Transmit of `payload` on `path`: a server's from the address the
    # path came to, a client's from where the OS chooses, which may change
    # under the connection.
    private def transmit(payload, path, segment_size)
      destination = path.remote or raise Error::StateError, "no packet has come from the client yet"
      Transmit.new(payload:, destination:, source: (path.local if @role == :server), ecn: path.ecn, segment_size:)
    end

    # The path `local` and `remote` name of those the connection keeps;
    # nil when it keeps none. An address not known on either side matches
    # any, and a server knows nothing of the path before the client's
    # first Initial. A client goes by the server's address alone: its own
    # is the OS's to choose, which may change it, and a server answers
    # where the client's packets come from.
    private def path_of(local, remote)
      return @path if @path.remote.nil?
      [@path, *@validating, @last_validated].compact.find do |path|
        path.remote == remote && (@role == :client || local.nil? || path.local.nil? || path.local == local)
      end
    end

    # Whether all of `frames` are probing frames (RFC 9000 "Probing a New
    # Path").
    private def probing_frames?(frames)
      frames.all? do |frame|
        frame.is_a?(Wire::Frame::PathChallenge) || frame.is_a?(Wire::Frame::PathResponse) ||
          frame.is_a?(Wire::Frame::NewConnectionID) || frame.is_a?(Wire::Frame::Padding)
      end
    end

    # A path for a probe from `remote` to `local` that the connection does
    # not know, which `bytes` came on. Once the handshake is confirmed, it
    # sends with an ID of the peer's no path sends with, and is validated
    # at once: a probe is answered with a probe (RFC 9000 "Probing a New
    # Path"). Past MAX_VALIDATING_PATHS, the oldest goes (CVE-2026-12707).
    # nil before the handshake is confirmed, or with no ID to send with,
    # when the probe goes unanswered.
    private def probed_path(local, remote, bytes, now)
      return nil unless @handshake_confirmed
      connection_id = @peer_ids&.claim or return nil
      path = Path.new(config: @config, local:, remote:, destination_connection_id: connection_id, tracer: @tracer)
      path.datagram_received(bytes)
      start_validation(path, now)
      trace_migration(:probing_started, path, now)
      @peers&.add(self, remote)
      @validating << path
      make_room
      path
    end

    # RFC 9000 "Responding to Connection Migration": a server's sending
    # moves at once to the path a packet that is no probe came on, from an
    # address no path has or from a path besides the one in use, when its
    # packet number is the largest of its space so far, and the path is
    # validated unless it is. With the Destination Connection ID the peer
    # used before, a NAT rebinding most likely, a new path goes on with the
    # peer's ID in use (RFC 9000 "Privacy Implications of Connection
    # Migration"), but only when there is an ID no path sent with for the
    # path left to be validated again with: RFC 9000 "Off-Path Packet
    # Forwarding" has the path left validated, and the ID in use may not go
    # to two addresses, so without one there is no move. With another
    # Destination Connection ID, or to a preferred address, where the move
    # waits while both paths send, the new path takes an ID no path sent
    # with, and without one there is no path.
    #
    # To the server's preferred address, the sending moves only once the
    # server has validated the path itself, here or when the validation
    # ends, as an attacker could start the move otherwise (RFC 9000
    # "Migration to a Preferred Address"); it is under way already. The
    # path the packet came on; nil when there is none.
    private def migrate(path, local, remote, dcid, bytes, now)
      return nil unless @role == :server && @handshake_confirmed
      unless path
        connection_id = nil #: String?
        if dcid == @received_dcid && !preferred_local?(local)
          return give_up_an_id(now) unless @peer_ids&.spare?
        else
          connection_id = (@peer_ids&.claim or return nil)
        end
        path = Path.new(config: @config, local:, remote:, destination_connection_id: connection_id, tracer: @tracer)
        path.datagram_received(bytes)
        path.take_over(@path) if port_only?(local, remote)
        @peers&.add(self, remote)
      end
      if !preferred_local?(local)
        switch_to(path, now)
      elsif path.validated? && !path.validating? && !path.validation_owed?
        move_to_own_preferred_address(path, now)
      elsif !@validating.include?(path)
        start_validation(path, now)
        trace_migration(:probing_started, path, now)
        @validating << path
        make_room
      end
      path
    end

    # A server moves to `path`, at its preferred address. With the client
    # at the address the path in use goes to, from now on it drops what
    # comes to another address numbered past what it has received (RFC 9000
    # "Migration to a Preferred Address"). With the client at another
    # address, the client seems to have moved too: the path left is
    # validated again, as RFC 9000 "Off-Path Packet Forwarding" asks, and
    # what comes there is taken, so that a newer packet on it takes the
    # connection back from an attacker forwarding copies of packets.
    private def move_to_own_preferred_address(path, now)
      client_moved = path.remote != @path.remote
      @moved_after = client_moved ? nil : @recovery.largest_received(:one_rtt)
      switch_to(path, now, revalidate: client_moved)
    end

    # Whether `local` is one of a server's preferred addresses.
    private def preferred_local?(local) = @config.preferred_address&.value?(local) || false

    # RFC 9000 "Migration to a Preferred Address": a client, once the
    # handshake is confirmed and the server has an ID of the client's to
    # answer with, validates a path to the server's preferred address that
    # PreferredAddress#choose gives, with an ID of the server's no path
    # sent with, the preferred address's own first; it does once. The path
    # is the client's own making, to an address authenticated transport
    # parameters gave, and has no amplification limit. Only probes go on
    # it until it is validated, when the connection moves to it; failed,
    # the connection stays where it is.
    private def move_to_preferred_address(now)
      return unless @role == :client && @handshake_confirmed && @preferred_path.nil?
      preferred = @peer_parameters&.preferred_address or return
      server = @path.remote or return
      remote = preferred.choose(families: @config.address_families, server:) or return
      connection_id = @peer_ids&.claim or return
      path = Path.new(config: @config, remote:, validated: true, destination_connection_id: connection_id, tracer: @tracer)
      start_validation(path, now)
      trace_migration(:probing_started, path, now)
      @peers&.add(self, remote)
      @validating << path
      @preferred_path = path
    end

    # RFC 9000 "Responding to Connection Migration": a server that validated
    # a new address of the client, another IP address than the path to go
    # back to before, gives it a token for that address, which goes until
    # acknowledged; a port has nothing to do with the token.
    private def give_new_token(now)
      tokens = @tokens or return
      remote = @path.remote or return
      @new_token = tokens.mint(remote, version: @negotiation.current.number, now:)
      @new_token_due = true
    end

    # Whether `local` and `remote` differ from the path in use in the
    # peer's port alone, when the new path takes over what the path in use
    # learned (Path#take_over).
    private def port_only?(local, remote)
      current = @path.remote or return false
      current[0] == remote[0] && current[1] != remote[1] && (local.nil? || @path.local.nil? || @path.local == local)
    end

    # The connection sends on `path` from now on, and the path left stays
    # the one last validated when it was. A path with an ID of its own
    # sends with it, and the path left keeps the ID in use before; else
    # the path left takes an ID no path sent with, if there is one. When
    # the peer moved (`revalidate`), the path left is validated again with
    # its ID, as RFC 9000 "Off-Path Packet Forwarding" asks, so that a
    # path an attacker forwarded packets to does not keep the connection;
    # with no ID, it is not.
    private def switch_to(path, now, revalidate: true)
      @validating.delete(path)
      start_validation(path, now) unless path.validating? || (path.validated? && !path.validation_owed?)
      left = @path
      previous = @last_validated
      @last_validated = left if left.validated? && !left.validating?
      connection_id = path.destination_connection_id
      if connection_id && connection_id != @destination_connection_id
        @peer_ids&.switch(connection_id)
        left.send_with(@destination_connection_id)
        use_peer_connection_id(connection_id, now)
      elsif revalidate
        left.send_with(@peer_ids&.claim)
      end
      lift_amplification_limit(now)
      @path = path
      @recovery.switch_path(path, now:)
      trace_migration(:migration_started, path, now)
      trace_migration(:migration_complete, path, now) unless path.validating?
      if revalidate && left.destination_connection_id
        start_validation(left, now)
        trace_migration(:probing_started, left, now)
        @validating << left
        make_room
      end
      # What goes is decided once the move is over: the path moved to may
      # be the one to go back to before.
      [left, previous].uniq.each { |each| abandon_path(each) if each && !kept?(each) }
    end

    # `path` is the one to go back to; the one before goes unless the
    # connection keeps it otherwise.
    private def remember_validated(path)
      previous = @last_validated
      @last_validated = path
      abandon_path(previous) if previous && !kept?(previous)
    end

    # Whether the connection keeps `path`: the one in use, one besides it,
    # or the one to go back to. A path it does not keep goes through
    # abandon_path, so that its ID is retired and its address forgotten.
    private def kept?(path) = path.equal?(@path) || path.equal?(@last_validated) || @validating.include?(path)

    # RFC 9000 "Responding to Connection Migration": the path in use failed
    # its validation, and the connection goes back to the path last
    # validated; with none, it closes at once with nothing sent, as an
    # idle one does.
    private def fall_back(now)
      failed = @path
      trace_migration(:migration_abandoned, failed, now)
      last = @last_validated
      return close_silently("no validated path") if last.nil? || last.equal?(failed)
      switch_to(last, now, revalidate: false)
    end

    # How the paths stand (qlog `migration_state_updated`): `state` is
    # :probing_started, :probing_successful or :probing_abandoned for a
    # path besides the one in use, and :migration_started,
    # :migration_complete or :migration_abandoned for one the connection
    # moved to.
    private def trace_migration(state, path, now)
      @tracer.migration_state_updated(state:, local: path.local, remote: path.remote, now:) if @tracer # steep:ignore
    end

    # Validation of `path` starts at `now`: a challenge each PTO of the
    # path, twice as late each time, until three times the larger of the
    # current path's PTO and that of a path of the initial RTT (RFC 9000
    # "Failed Path Validation"), however short an RTT the path took over.
    private def start_validation(path, now)
      initial = Recovery::RttEstimator.new.pto_period + (@peer_parameters&.max_ack_delay || 0.0)
      path.start_validation(now:, interval: path_pto(path), deadline: now + VALIDATION_PTOS * [path_pto(@path), initial].max)
    end

    # The paths besides the one in use whose ID Retire Prior To retired
    # send with an ID no path sent with, or go when there is none.
    private def reassign_connection_ids(ids)
      [*@validating, @last_validated].compact.uniq.each do |path|
        connection_id = path.destination_connection_id
        next if path.equal?(@path) || connection_id.nil? || ids.claimed?(connection_id)
        ids.release(connection_id)
        fresh = ids.claim
        fresh ? path.send_with(fresh) : abandon_path(path)
      end
    end

    # Past MAX_VALIDATING_PATHS, the oldest path besides the one in use
    # goes, or, when it is the path last validated, stops being validated
    # again and stays, with its ID, to go back to: it is kept apart from
    # the paths being validated, so that probes from new addresses cannot
    # leave a connection nothing to go back to. Its validation stops, so
    # that its deadline does not fail it once it is gone back to, and is
    # owed: gone back to, it is validated anew (RFC 9000 "Off-Path Packet
    # Forwarding").
    private def make_room
      while @validating.size > MAX_VALIDATING_PATHS
        oldest = @validating.fetch(0)
        next abandon_path(oldest) unless oldest.equal?(@last_validated)
        @validating.delete(oldest)
        oldest.stop_validation
      end
    end

    # A path besides the one in use goes, and the peer's ID it sent with
    # is retired.
    private def abandon_path(path)
      @validating.delete(path)
      @last_validated = nil if path.equal?(@last_validated)
      path.abandon
      remote = path.remote
      kept = [@path, *@validating, @last_validated].compact.any? { |each| each.remote == remote }
      @peers&.remove(self, remote) if remote && !kept
      connection_id = path.destination_connection_id
      @peer_ids&.release(connection_id) if connection_id
    end

    # With no ID for the path left on a rebinding, the oldest path left that
    # is validated again, not the one to go back to, goes, and its ID is
    # retired: the peer issues another for it, and the move can be made at
    # a packet after that comes. Paths left by rebindings faster than their
    # validations end would hold every ID otherwise. Gives nil, as there is
    # no path to move to now.
    private def give_up_an_id(now)
      oldest = @validating.find { |path| !path.equal?(@last_validated) && path.destination_connection_id }
      if oldest
        trace_migration(:probing_abandoned, oldest, now)
        abandon_path(oldest)
      end
      nil
    end

    # RFC 9002 "Computing PTO" for `path`, with the peer's max_ack_delay of
    # Application Data.
    private def path_pto(path) = path.rtt.pto_period + (@peer_parameters&.max_ack_delay || 0.0)

    # When the validations of the paths want something next. A path with
    # too little of its amplification limit left for a probe waits for no
    # challenge, only for its deadline.
    private def validation_timeouts
      [@path, *@validating].filter_map do |path|
        budget = path.amplification_budget
        budget && budget < MIN_PROBE ? path.validation_deadline : path.validation_timeout
      end
    end

    # Protects the packets of a datagram and records them as sent. The
    # last is padded to make the datagram `target` bytes; unless told, that
    # is MIN_INITIAL_DATAGRAM when it carries a client's Initial, or a
    # server's that elicits an ACK. Every packet is padded so that header
    # protection has its sample. A `probing` datagram counts nothing in
    # flight; one that is an `mtu_probe` is recorded as one.
    private def seal(pending, now, target: nil, probing: false, mtu_probe: false, path: @path)
      target ||= pending.any? { |packet| padded_initial?(packet) } ? MIN_INITIAL_DATAGRAM : 0
      payloads = pending.map do |packet|
        payload = Wire::Frame.encode(packet.frames, ack_delay_exponent: own_ack_delay_exponent(packet.level))
        short = Wire::Packet::SAMPLE_OFFSET - packet.packet_number_length - payload.bytesize
        short.positive? ? payload + "\0".b * short : payload
      end
      size = pending.each_with_index.sum { |packet, index| sealed_size(packet, payloads.fetch(index).bytesize) }
      payloads[-1] = padded(pending.fetch(-1), payloads.fetch(-1), target - size) if target > size
      pending.each_with_index.map { |packet, index| protect(packet, payloads.fetch(index), now, probing:, mtu_probe:, path:) }.join
    end

    # RFC 9000 "Datagram Size": every Initial of a client, and those of a
    # server that elicit an ACK, go in datagrams of 1200 bytes at least.
    private def padded_initial?(packet)
      packet.level == :initial && (@role == :client || packet.frames.any?(&:ack_eliciting?))
    end

    # `payload` with `missing` bytes of PADDING, less what the Length field
    # grows by.
    private def padded(packet, payload, missing)
      grown = sealed_size(packet, payload.bytesize + missing) - sealed_size(packet, payload.bytesize) - missing
      payload + "\0".b * (missing - grown)
    end

    private def protect(packet, payload, now, probing:, mtu_probe:, path:)
      keys = @protection.write_keys(packet.level) or raise Error::StateError, "no keys to write #{packet.level}"
      sealed = Wire::Packet.seal(packet.header, packet_number: packet.packet_number, packet_number_length: packet.packet_number_length,
        payload:, keys:)
      if packet.level == :one_rtt
        acknowledging = packet.frames.filter_map { |frame| frame.largest if frame.is_a?(Wire::Frame::Ack) }.first
        @protection.sent(packet.packet_number, acknowledging:)
      end
      if @tracer
        @tracer.packet_sent(header: Tracer::PacketHeader.of(packet.header, packet.packet_number), # steep:ignore
          frames: @tracer.trace_frames? ? packet.frames : nil, raw_length: sealed.bytesize, now:) # steep:ignore
      end
      @packets_sent += 1
      @bytes_sent += sealed.bytesize
      ack_eliciting = packet.frames.any?(&:ack_eliciting?)
      in_flight = !probing && (ack_eliciting || payload.bytesize > Wire::Frame.encode(packet.frames, ack_delay_exponent: 0).bytesize)
      if ack_eliciting && !@eliciting_since_received
        @eliciting_since_received = true
        restart_idle(now)
      end
      @recovery.on_packet_sent(packet_type: packet.level, packet_number: packet.packet_number, sent_bytes: sealed.bytesize,
        ack_eliciting:, in_flight:, duties: packet.duties, now:, pmtu_probe: mtu_probe, path:)
      sealed
    end

    private def header_for(level)
      case level
      when :one_rtt then Wire::ShortHeader.new(dcid: @destination_connection_id, key_phase: @protection.key_phase_bit)
      when :initial
        Wire::LongHeader.new(type: level, version: @protection.version_of(level), dcid: @destination_connection_id, scid: @source_connection_id,
          token: @token)
      else Wire::LongHeader.new(type: level, version: @protection.version_of(level), dcid: @destination_connection_id, scid: @source_connection_id)
      end
    end

    private def overhead(header)
      case header
      when Wire::LongHeader then LONG_HEADER_OVERHEAD + header.dcid.bytesize + header.scid.bytesize + token_field(header)
      else SHORT_HEADER_OVERHEAD + header.dcid.bytesize
      end
    end

    # The Token Length and Token fields, which only an Initial packet has.
    private def token_field(header) = header.type == :initial ? Wire::Varint.size(header.token.bytesize) + header.token.bytesize : 0

    # The bytes of `packet` with a payload of `length` bytes, protected.
    private def sealed_size(packet, length)
      header = packet.header
      keys = @protection.write_keys(packet.level) or raise Error::StateError, "no keys to write #{packet.level}"
      body = packet.packet_number_length + length + keys.aead.tag_length
      case header
      when Wire::LongHeader
        1 + 4 + 1 + header.dcid.bytesize + 1 + header.scid.bytesize + token_field(header) + Wire::Varint.size(body) + body
      else 1 + header.dcid.bytesize + body
      end
    end

    private def own_ack_delay_exponent(level) = level == :one_rtt ? @config.ack_delay_exponent : DEFAULT_ACK_DELAY_EXPONENT

    private def peer_ack_delay_exponent(level)
      return DEFAULT_ACK_DELAY_EXPONENT unless level == :one_rtt
      @peer_parameters&.ack_delay_exponent || DEFAULT_ACK_DELAY_EXPONENT
    end

    # The path's smoothed RTT, nil before its first sample.
    private def rtt_sample = @path.rtt.first_sample_at && @path.rtt.smoothed_rtt

    # TLS's wall clock at `now`.
    private def tls_time(now) = @time + (now - @created_at)
  end
end

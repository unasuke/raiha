require "test_helper"
require "raiha/quic/test"
require "support/quic_pair"

# Handshakes of a client whose ClientHello takes two Initial packets, on
# virtual time: the Endpoint acknowledges the first before the connection
# exists, and the connection starts once the second has come. Of the first
# six datagrams each way, none, any one and any two are lost, and each in
# turn comes after the next; with a Retry and without.
class RaihaQUICTestSplitClientHelloTest < Minitest::Test
  include QUICPair

  V1 = QUIC::Version::V1
  V2 = QUIC::Version::V2
  LATER = NOW + 1
  EARLY_DATA = Random.new(5).bytes(3000)
  DELAY = QUIC::Test::Bottleneck.new(bandwidth: 10_000_000, delay: 0.01, queue: 100_000)

  PLACES = %i[forward reverse].product((0..5).to_a).freeze
  LOSSES = (0..2).flat_map { |count| PLACES.combination(count).to_a }.freeze

  # A path model that drops the datagrams whose places, counted from 0 as
  # they enter, are in `lost`, and holds the one at `late` until the next
  # has passed, or for 20 ms when none comes.
  class Disturbance < Data.define(:lost, :late)
    HOLD = 0.02

    def start(random:) = State.new(lost, late)

    class State
      def initialize(lost, late)
        @lost = lost
        @late = late
        @count = -1
        @queue = []
        @held = nil
      end

      def submit(datagram, now:)
        @count += 1
        return if @lost.include?(@count)
        return @held = [datagram, now + HOLD] if @late == @count
        @queue << datagram
        release if @held
      end

      def each_delivery(now:)
        release if @held && @held.last <= now
        queue = @queue
        @queue = []
        queue.each { yield _1 }
      end

      def next_timeout = @held&.last

      private def release
        @queue << @held.first
        @held = nil
      end
    end
  end

  # A path model that changes nothing, and gives `seen` the size of each
  # datagram as it enters.
  class Meter < Data.define(:seen)
    def start(random:) = State.new(seen)

    class State
      def initialize(seen)
        @seen = seen
        @queue = []
      end

      def submit(datagram, now:)
        @seen.(datagram.payload.bytesize)
        @queue << datagram
      end

      def each_delivery(now:)
        queue = @queue
        @queue = []
        queue.each { yield _1 }
      end

      def next_timeout = nil
    end
  end

  def test_a_handshake = assert_handshakes(version: V2)

  # The client starts in the version the server likes less.
  def test_a_compatible_version_negotiation
    assert_handshakes(version: V2, client_config: QUIC::Config.new(versions: [V1, V2]))
  end

  # The client starts in a version the server does not have.
  def test_an_incompatible_version_negotiation
    assert_handshakes(version: V1, server_config: QUIC::Config.new(versions: [V1]))
  end

  def test_zero_rtt
    tls_config = server_config(ticket_key: "\x1a".b * 32, max_early_data_size: 1)
    assert_handshakes(version: V2, tls_config:, session: session(tls_config))
  end

  # A session of an earlier connection to a server of `tls_config`.
  private def session(tls_config)
    net = QUIC::Test::Network.new(seed: 1)
    client = net.add(client_connection(tls_config: split_hello_config), address: CLIENT)
    net.add_server(config: QUIC::Config.new, tls_config:, keyring: server_keyring(config: tls_config), time: NOW, address: SERVER,
      anti_replay: TLS::AntiReplay::Memory.new(now: NOW, warmup: false))
    session = nil
    net.run_until(within: 5.0) do
      client.each_event { |event| session ||= event.session if event.is_a?(QUIC::Event::SessionTicket) }
      session
    end
    session or flunk "no session ticket came"
  end

  # Every disturbance, with a Retry and without.
  private def assert_handshakes(tls_config: server_config, **options)
    keyring = server_keyring(config: tls_config)
    [false, true].each do |retry_unvalidated|
      LOSSES.each { |lost| assert_handshake(lost:, retry_unvalidated:, tls_config:, keyring:, **options) }
      PLACES.each { |late| assert_handshake(late:, retry_unvalidated:, tls_config:, keyring:, **options) }
    end
  end

  # Both ends confirm the handshake in `version`, over one connection of
  # the server's, with ECN validated, and the server sends no more than
  # three times what it received before the address is validated (RFC 9000
  # "Address Validation"). With a `session`, the client's 0-RTT is
  # accepted and comes whole.
  private def assert_handshake(version:, tls_config:, keyring:, retry_unvalidated:, lost: [], late: nil,
    client_config: QUIC::Config.new, server_config: QUIC::Config.new, session: nil)
    message = "#{"after a Retry, " if retry_unvalidated}#{late ? "late: #{late}" : "lost: #{lost}"}"
    net = QUIC::Test::Network.new(seed: 1)
    client = net.add(client_connection(config: client_config, tls_config: split_hello_config, session:, early_data: !session.nil?, time: LATER),
      address: CLIENT)
    server = net.add_server(config: server_config, tls_config:, keyring:, time: LATER, address: SERVER, retry_unvalidated:,
      anti_replay: session && TLS::AntiReplay::Memory.new(now: NOW, warmup: false))
    received = sent = 0
    disturbance = lambda do |way|
      Disturbance.new(lost: lost.filter_map { |at, place| place if at == way }, late: (late.last if late&.first == way))
    end
    net.link(client, server, forward: [disturbance.(:forward), DELAY, Meter.new(->(size) { received += size })],
      reverse: [Meter.new(lambda { |size|
        sent += size
        assert_operator sent, :<=, 3 * received, message if server.connections.none? { _1.path.validated? }
      }), disturbance.(:reverse), DELAY])
    stream = client.open_stream.tap { client.stream_write(_1, EARLY_DATA, fin: true) } if session
    data = "".b
    done = net.run_until(within: 25.0) do
      connection = server.connections.first
      # nil once the stream has ended.
      data << connection.stream_read(stream, EARLY_DATA.bytesize).to_s if stream && connection&.readable_streams&.include?(stream)
      client.handshake_confirmed? && connection&.handshake_confirmed? && (session.nil? || data.bytesize == EARLY_DATA.bytesize)
    end
    assert done, message
    net.advance(0.5)
    assert_equal 1, server.connections.size, message
    [client, server.connections.first].each do |connection|
      assert_nil connection.close_reason, message
      assert_equal [version, :capable], [connection.version, connection.path.ecn_state], message
    end
    return unless session
    assert_equal [:accepted, EARLY_DATA], [client.zero_rtt_state, data], message
    assert server.connections.first.stream_early_data?(stream), message
  end
end

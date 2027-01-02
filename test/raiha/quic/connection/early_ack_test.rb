require "test_helper"
require "support/quic_pair"
require "support/quic_recovery"

# A server connection takes the packets of only an ACK its Endpoint sent
# the client before the connection was made as its own.
class RaihaQUICConnectionEarlyAckTest < Minitest::Test
  include QUICPair

  # The Endpoint's packet `packet_number`, which acknowledges the client's
  # first.
  def self.early_ack(packet_number, time: 0.0)
    header = QUIC::Wire::LongHeader.new(type: :initial, version: QUIC::Version::V1, dcid: "c".b * 8, scid: "s".b * 8)
    payload = QUIC::Wire::Frame.encode([QUIC::Wire::Frame::Ack.new(ranges: [0..0], delay: 0.0)], ack_delay_exponent: 3)
    QUIC::Connection::EarlyAck.new(header:, packet_number:, payload:, bytes: 50, time:)
  end

  EARLY = [early_ack(0)].freeze

  # The client's first Initial, and its header.
  def first_initial
    datagram = client_connection.transmits(now: 0.0).first.payload
    [datagram, QUIC::Wire::Packet.parse(datagram, dcid_length: 8, versions: Raiha::QUIC::Version::SUPPORTED).header]
  end

  # The client's Initial packet `packet_number` to the server with `frames`,
  # padded to 1200 bytes.
  def client_initial(header, frames, packet_number:)
    keys = QUIC::Crypto::Initial.derive(dcid: header.dcid, version: header.version).client
    long = QUIC::Wire::LongHeader.new(type: :initial, version: header.version, dcid: header.dcid, scid: header.scid)
    payload = QUIC::Wire::Frame.encode(frames, ack_delay_exponent: 3).ljust(1200, "\0".b)
    QUIC::Wire::Packet.seal(long, packet_number:, packet_number_length: 2, payload:, keys:)
  end

  # The server's Initial packets go on from the number after the early
  # ACK's, and its bytes count toward the amplification limit.
  def test_the_packet_numbers_and_the_bytes
    datagram, header = first_initial
    server = server_connection(early_acks: EARLY)
    server.receive(datagram, from: CLIENT, now: 0.0)
    assert_equal 3 * datagram.bytesize - 50, server.path.amplification_budget
    keys = QUIC::Crypto::Initial.derive(dcid: header.dcid, version: server.version).server
    sent = server.transmits(now: 0.0).first.payload
    assert_equal 1, QUIC::Wire::Packet.parse(sent, dcid_length: 8, versions: Raiha::QUIC::Version::SUPPORTED).unmask(keys.header_protection, largest: nil).packet_number
  end

  # Stats counts the early ACKs among what the connection sent.
  def test_the_stats
    datagram, = first_initial
    server = server_connection(early_acks: [self.class.early_ack(0), self.class.early_ack(1)])
    assert_equal [2, 100], [server.stats.packets_sent, server.stats.bytes_sent]
    server.receive(datagram, from: CLIENT, now: 0.0)
    sent = server.transmits(now: 0.0).sum { _1.payload.bytesize }
    assert_equal 100 + sent, server.stats.bytes_sent
  end

  # An ACK of the early ACK's packet is of one the connection sent; without
  # it, the same is a PROTOCOL_VIOLATION.
  def test_an_ack_of_the_early_ack
    [[EARLY, nil], [[], QUIC::ErrorCode::PROTOCOL_VIOLATION]].each do |early_acks, code|
      datagram, header = first_initial
      server = server_connection(early_acks:)
      server.receive(datagram, from: CLIENT, now: 0.0)
      ack = QUIC::Wire::Frame::Ack.new(ranges: [0..0], delay: 0.0)
      server.receive(client_initial(header, [ack], packet_number: 1), from: CLIENT, now: 0.01)
      code ? assert_equal(code, server.close_reason&.code) : assert_nil(server.close_reason)
    end
  end

  # The early ACKs are the connection's first packets, numbered from 0.
  def test_early_acks_in_order
    assert_raises(ArgumentError) do
      server_connection(early_acks: [self.class.early_ack(1)])
    end
  end

  # The tracer is told of them before all else, as sent when they went,
  # which was before the connection was made; their frames only when it
  # asks for them.
  def test_a_tracer_is_told_of_the_early_acks
    [true, false].each do |asked|
      tracer = QUICRecovery::RecordingTracer.new(frames: asked)
      server_connection(early_acks: [self.class.early_ack(0), self.class.early_ack(1, time: 0.5)], now: 1.0, tracer:)
      assert_equal %i[packet_sent packet_sent recovery_parameters_set], tracer.events.first(3).map(&:first)
      sent = tracer.of(:packet_sent)
      assert_equal [[0, 50, 0.0], [1, 50, 0.5]], sent.map { [_1[:header].packet_number, _1[:raw_length], _1[:now]] }
      assert_equal [[:initial, "c".b * 8, "s".b * 8]] * 2, sent.map { [_1[:header].packet_type, _1[:header].dcid, _1[:header].scid] }
      frames = [QUIC::Wire::Frame::Ack.new(ranges: [0..0], delay: 0.0)] if asked
      assert_equal [frames] * 2, sent.map { _1[:frames] }
    end
  end
end

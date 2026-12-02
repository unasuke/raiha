require "test_helper"
require "support/quic_recovery"

# A client's new attempt after Version Negotiation (RFC 9368
# "Incompatible Version Negotiation"), whose loss recovery starts over as
# after a Retry, but sends nothing of the first attempt again.
class RaihaQUICRecoveryStartOverTest < Minitest::Test
  include QUICRecovery

  Duty = QUIC::Recovery::Duty

  def test_a_new_attempt
    recovery = recovery(role: :client)
    send_packet(recovery, :initial, now: 1.0, duties: [Duty::Crypto.new(space: :initial, offset: 0, length: 300)])
    send_packet(recovery, :zero_rtt, now: 1.02, duties: [Duty::Stream.new(stream_id: 0, offset: 0, length: 100, fin: true)])
    window = recovery.path.congestion
    assert_nil recovery.start_over(now: 1.1)
    path = recovery.path
    assert_equal [0, 0], [path.bytes_in_flight, path.packets_in_flight]
    refute_same window, path.congestion
    assert_in_delta 0.1, path.rtt.smoothed_rtt
    # The packet numbers go on.
    assert_equal [1, 1], [recovery.next_packet_number(:initial), recovery.next_packet_number(:zero_rtt)]
    # A Retry after it samples from the new attempt's first Initial, not
    # from the first attempt's.
    send_packet(recovery, :initial, now: 1.5)
    recovery.on_retry(now: 1.52)
    assert_in_delta 0.02, recovery.path.rtt.smoothed_rtt
  end

  # The new attempt's peer counts only the ECT(0) packets of the new
  # attempt: more is a failed ECN validation (RFC 9000 "ECN Validation").
  def test_ecn_counts_start_over
    recovery = recovery(role: :client)
    3.times { |i| send_packet(recovery, :initial, now: i * 0.01) }
    recovery.start_over(now: 0.1)
    number = send_packet(recovery, :initial, now: 0.1)
    ecn = QUIC::Wire::Frame::Ack::ECNCounts.new(ect0: 4, ect1: 0, ce: 0)
    recovery.on_ack_received(packet_type: :initial, ack: QUIC::Wire::Frame::Ack.new(ranges: [number..number], delay: 0.0, ecn:), now: 0.2)
    assert_equal :failed, recovery.path.ecn_state
  end

  def test_no_sample_after_a_pto
    recovery = recovery(role: :client)
    send_packet(recovery, :initial, now: 0.0)
    recovery.on_timeout(now: 1.0)
    recovery.start_over(now: 1.2)
    assert_nil recovery.path.rtt.first_sample_at
    assert_equal 0, recovery.pto_count
  end
end

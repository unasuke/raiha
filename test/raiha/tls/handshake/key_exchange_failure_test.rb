require "test_helper"
require "support/tls_pair"

# A key exchange that fails on our side, not for what the peer sent, ends
# the handshake with internal_error, as RFC 10024 asks of a client whose
# decapsulation fails. What the provider said goes to the tracer only.
class RaihaTLSKeyExchangeFailureTest < Minitest::Test
  TLS = Raiha::TLS
  Pair = TLSPair
  Trace = TLS::Trace
  # What two Configs without `groups:` settle on.
  GROUP = TLS::Config::DEFAULT_GROUPS.first

  class FailingKEM < TLS::KeyExchange::OpenSSL
    def encapsulate(group, peer_public_bytes) = raise(TLS::KeyExchange::Failure, "no random bytes")
    def decapsulate(key_pair, ciphertext) = raise(TLS::KeyExchange::Failure, "no memory")
  end

  class Tracer
    attr_reader :failures

    def initialize(raises: false)
      @raises = raises
      @failures = []
    end

    def tls_trace(value)
      return unless value.is_a?(Trace::KeyExchangeFailed)
      @failures << value
      raise IOError, "tracer broke" if @raises
    end
  end

  def server(tracer: nil)
    config = Pair.server_config
    TLS::Handshake::Machine.server(config:, keyring: Pair.server_keyring(config:, key_exchange: FailingKEM.new), tracer:, now: Pair::NOW)
  end

  # A client that failed or not, and its server's flight to give it.
  def client(tracer: nil)
    client = Pair.client(key_exchange: FailingKEM.new, tracer:)
    [client, Pair.server(client.outputs.first.bytes).outputs]
  end

  def assert_ended(machine)
    assert machine.failed?
    assert_equal [[:alert, :initial, :internal_error]], Pair.shape(machine.outputs)
    assert_equal [TLS::Event::Failed.new(alert: :internal_error, reason: :key_exchange_failed)], machine.each_event.to_a
    conductor = machine.instance_variable_get(:@conductor)
    assert_includes [nil, :discarded], conductor.key_schedule&.stage
    assert_empty conductor.side.instance_variable_get(:@key_pairs) if conductor.side.is_a?(TLS::Handshake::ClientSide)
  end

  def test_a_server_that_cannot_encapsulate
    tracer = Tracer.new
    server = server(tracer:)
    Pair.deliver(Pair.client.outputs, server)
    assert_ended(server)
    assert_equal [Trace::KeyExchangeFailed.new(group: GROUP, message: "no random bytes")], tracer.failures
  end

  def test_a_client_that_cannot_decapsulate
    tracer = Tracer.new
    client, flight = client(tracer:)
    Pair.deliver(flight, client)
    assert_ended(client)
    assert_equal [Trace::KeyExchangeFailed.new(group: GROUP, message: "no memory")], tracer.failures
  end

  def test_without_a_tracer
    server = server()
    Pair.deliver(Pair.client.outputs, server)
    assert_ended(server)
    client, flight = client()
    Pair.deliver(flight, client)
    assert_ended(client)
  end

  # What a tracer raises goes on up, and the alert is there to be sent.
  def test_a_tracer_that_raises
    server = server(tracer: Tracer.new(raises: true))
    assert_raises(IOError) { Pair.deliver(Pair.client.outputs, server) }
    assert_ended(server)
    client, flight = client(tracer: Tracer.new(raises: true))
    assert_raises(IOError) { Pair.deliver(flight, client) }
    assert_ended(client)
  end
end

require "test_helper"
require "support/quic_pair"

# RFC 9368 "Compatible Version Negotiation" at a server: an Endpoint
# chooses the version by the client's version information, and the
# connection answers the client's Initials of the original version in the
# version negotiated.
class RaihaQUICConnectionCompatibleNegotiationTest < Minitest::Test
  include QUICPair

  V1 = QUIC::Version::V1
  V2 = QUIC::Version::V2
  VI = QUIC::TransportParameters::VersionInformation

  # A client Config whose transport parameters offer `available` with the
  # Chosen Version 1, otherwise than the connection would.
  def offering(*available)
    Class.new(QUIC::Config) do
      define_method(:transport_parameters) { |**options| super(**options).with(version_information: VI.new(chosen: 1, available:)) }
    end.new
  end

  # The version a server Endpoint with `settings` chooses for `client`'s
  # offer.
  def negotiated(client, **settings)
    config = QUIC::Config.new(**settings)
    endpoint = QUIC::Endpoint.server(config:, random: Random.new(3), time: NOW, now: 0.0)
    route = endpoint.receive(client.transmits(now: 0.0).first.payload, from: CLIENT, to: SERVER, now: 0.0)
    endpoint.admit(route.handle, now: 0.0).handle.negotiate(config)
  end

  # The first of the server's versions fully deployed that the client
  # offered and is compatible with the client's.
  def test_an_endpoint_chooses_the_version
    assert_equal V2, negotiated(client_connection(config: offering(1, V2.number)), versions: [V2, V1])
    assert_equal V1, negotiated(client_connection(config: offering(1, V2.number)), versions: [V1, V2])
    assert_equal V1, negotiated(client_connection(config: offering(1)), versions: [V2, V1])
    assert_equal V1, negotiated(client_connection(config: offering(1, V2.number)), versions: [V2, V1], deployed_versions: [V1])
    assert_equal V1, negotiated(client_connection(config: offering(1, V2.number)), versions: [V2, V1], deployed_versions: [])
  end

  # A client that says its Chosen Version is another than its Initial's,
  # or sends none, keeps the version it came in.
  def test_no_change_without_version_information_that_holds
    lying = Class.new(QUIC::Config) do
      define_method(:transport_parameters) do |**options|
        super(**options).with(version_information: VI.new(chosen: V2.number, available: [V2.number, 1]))
      end
    end.new
    silent = Class.new(QUIC::Config) { define_method(:transport_parameters) { |**options| super(**options).with(version_information: nil) } }.new
    assert_equal V1, negotiated(client_connection(config: lying), versions: [V2, V1])
    assert_equal V1, negotiated(client_connection(config: silent), versions: [V2, V1])
  end

  # RFC 9369 "Compatible Negotiation Requirements": every CRYPTO frame of
  # the server goes in the version negotiated, its Initials and Handshake
  # packets both; the client's Initial of version 1 opens.
  def test_the_server_answers_in_the_version_negotiated
    client = client_connection(config: offering(1, V2.number))
    server = server_connection(config: QUIC::Config.new(versions: [V2, V1]), original_version: V1, negotiated_version: V2)
    client.transmits(now: 0.0).each { server.receive(_1.payload, from: CLIENT, now: 0.0) }
    headers = server.transmits(now: 0.0).flat_map do |transmit|
      packets = []
      offset = 0
      while offset < transmit.payload.bytesize
        packet = QUIC::Wire::Packet.parse(transmit.payload, offset:, dcid_length: 8, versions: QUIC::Version::SUPPORTED)
        packets << packet.header
        offset = packet.end_offset
      end
      packets
    end
    assert_equal %i[initial handshake], headers.map(&:type).uniq
    assert_equal [V2], headers.map(&:version).uniq
  end

  # A server made without the versions takes the version of the client's
  # first Initial, though not the first it is configured with.
  def test_a_server_made_without_the_versions
    client = client_connection
    server = server_connection(config: QUIC::Config.new(versions: [V2, V1]))
    handshake(client, server)
    assert client.handshake_complete?
    assert server.handshake_complete?
  end

  def test_misuse
    assert_raises(ArgumentError) { server_connection(original_version: V1) }
  end
end

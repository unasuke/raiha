require "test_helper"
require "support/runtime_http3"
require "async"
require "json"
require "tmpdir"

# The handle of a connection of the HTTP/3 server of the runtime, which
# each request of the connection gives: one for the connection, its key,
# what the handshake came to, and its qlog file, written on asking, while
# the connection goes on and after.
class RaihaRuntimeHTTP3ConnectionTest < Minitest::Test
  include RuntimeHTTP3

  # Serves each request with `handler` on `host`, yielding the port and
  # the server.
  def serving(handler, host: "127.0.0.1", qlog_dir: nil)
    tls = h3_server_config
    server = Runtime::HTTP3::Server.new(config: QUIC::Config.new, tls_config: tls, keyring: server_keyring(config: tls), host:, port: 0,
      qlog_dir:)
    running = Fiber.schedule { server.run(&handler) }
    sleep 0.01 until server.local_address
    yield server.local_address.fetch(1), server
  ensure
    server&.stop(timeout: 1)
    sleep 0.01 while running&.alive?
  end

  def client(port, host: "127.0.0.1")
    tls = h3_client_config
    Runtime::Client.connect(host, port, config: QUIC::Config.new, tls_config: tls, keyring: client_keyring(config: tls),
      server_name: "localhost") { |session| yield Runtime::HTTP3::Client.new(session) }
  end

  # A handler that keeps the handle of each request and what the block
  # makes of it.
  def keeping(seen, &block)
    lambda do |request|
      handle = request.connection
      seen << [handle, block&.call(handle)]
      request.respond(200, [], "")
    end
  end

  # The records of a JSON Text Sequence, each whole.
  def records(path) = File.binread(path).split("\x1e").reject(&:empty?).map { JSON.parse(_1) }

  def test_the_same_handle_for_each_request_of_a_connection
    seen = []
    Sync do
      serving(keeping(seen)) do |port|
        2.times { client(port) { |http| 2.times { http.get("/") } } }
      end
    end
    first, again, other, other_again = seen.map(&:first)
    assert_same first, again
    assert_same other, other_again
    refute_equal first.key, other.key
    [first, other].each do |handle|
      assert_match(/\A\h{32}\z/, handle.key)
      assert_predicate handle.key, :frozen?
    end
  end

  # The handle answers what the application may know, and has no way to
  # let its connection go or to touch it.
  def test_what_the_handle_answers
    seen = []
    Sync { serving(keeping(seen)) { |port| client(port) { |http| http.get("/") } } }
    handle = seen.fetch(0).first
    assert_equal %i[flush_qlog info key qlog_path], (handle.public_methods - Object.instance_methods).sort
  end

  # What a connection has not, no handshake or no address, is "" rather
  # than raise, as at the connection's end nothing is to be raised.
  def test_info_of_what_is_not_there
    path = Struct.new(:remote).new(nil)
    connection = Struct.new(:path, :version).new(path, QUIC::Version::V1)
    source = Runtime::HTTP3::Connection::Source.new(Struct.new(:connection, :handshake).new(connection, nil))
    expected = { alpn: "", quic_version: 1, cipher_suite: "", group: "", remote_address: "" }
    assert_equal expected, source.info
    source.over!
    assert_equal expected, source.info
  end

  # The qlog flushed while the connection goes on reads to its last
  # record, at an absolute path.
  def test_the_qlog_while_the_connection_goes_on
    Dir.mktmpdir do |dir|
      seen = []
      flushed = keeping(seen) do |handle|
        flushed = handle.flush_qlog
        path = handle.qlog_path
        [flushed, path, records(path).map { _1["name"] }]
      end
      Sync { serving(flushed, qlog_dir: File.join(dir, "qlog")) { |port| client(port) { |http| http.get("/") } } }
      returned, path, names = seen.fetch(0).last
      assert_nil returned
      assert_equal File.join(dir, "qlog", File.basename(path)), path
      assert_includes names, "quic:packet_received"
    end
  end

  def test_no_qlog
    seen = []
    Sync { serving(keeping(seen) { |handle| [handle.flush_qlog, handle.qlog_path] }) { |port| client(port) { |http| http.get("/") } } }
    assert_equal [nil, nil], seen.fetch(0).last
  end

  def test_info
    info = info_over("127.0.0.1")
    assert_equal %i[alpn quic_version cipher_suite group remote_address], info.keys
    assert_equal "h3", info[:alpn]
    # The client starts in version 2.
    assert_equal QUIC::Version::V2.number, info[:quic_version]
    assert_includes %w[TLS_AES_128_GCM_SHA256 TLS_AES_256_GCM_SHA384 TLS_CHACHA20_POLY1305_SHA256], info[:cipher_suite]
    assert_equal Raiha::TLS::Config::DEFAULT_GROUPS.first.name, info[:group]
    assert_match(/\A127\.0\.0\.1:\d+\z/, info[:remote_address])
  end

  def test_the_address_of_ipv6_in_brackets
    socket = UDPSocket.new(Socket::AF_INET6)
    begin
      socket.bind("::1", 0)
    rescue SystemCallError
      skip "::1 cannot be bound here"
    ensure
      socket.close
    end
    assert_match(/\A\[::1\]:\d+\z/, info_over("::1")[:remote_address])
  end

  # The info of a connection to `host`, a new Hash each time.
  def info_over(host)
    seen = []
    Sync { serving(keeping(seen, &:info), host:) { |port| client(port, host:) { |http| http.get("/") } } }
    handle, info = seen.fetch(0)
    refute_same info, handle.info
    info
  end

  # Two requests of a connection that flush its qlog at once leave a file
  # of whole records.
  def test_two_requests_flushing_at_once
    Dir.mktmpdir do |dir|
      seen = []
      flushing = keeping(seen) do |handle|
        3.times { handle.flush_qlog }
        handle.qlog_path
      end
      Sync do
        serving(flushing, qlog_dir: dir) do |port|
          client(port) { |http| 2.times.map { Async { http.get("/") } }.each(&:wait) }
        end
      end
      assert_equal 2, seen.size
      refute_empty records(seen.fetch(0).last)
    end
  end

  # Once the connection is over, the handle keeps its key and info, and
  # follows the qlog's trace; a flush does nothing.
  def test_after_the_connection
    Dir.mktmpdir do |dir|
      seen = []
      Sync do
        serving(keeping(seen) { |handle| [handle.key, handle.info, handle.qlog_path] }, qlog_dir: dir) do |port|
          client(port) { |http| http.get("/") }
        end
      end
      handle, (key, info, path) = seen.fetch(0)
      assert_nil handle.instance_variable_get(:@source).instance_variable_get(:@session)
      assert_equal [key, info, path], [handle.key, handle.info, handle.qlog_path]
      written = File.binread(path)
      handle.instance_variable_get(:@qlog_trace).instance_variable_get(:@pending).write("late")
      assert_nil handle.flush_qlog
      assert_equal written, File.binread(path)
    end
  end

  # The handle follows the trace after the connection: a trace dropped as
  # its file is closed at the end has no path from then on.
  def test_a_trace_dropped_at_the_end
    Dir.mktmpdir do |dir|
      seen = []
      failing = keeping(seen) do |handle|
        handle.flush_qlog
        handle.instance_variable_get(:@qlog_trace).instance_variable_get(:@pending).instance_variable_get(:@file).define_singleton_method(:close) do
          super()
          raise Errno::ENOSPC
        end
        handle.qlog_path
      end
      Sync { serving(failing, qlog_dir: dir) { |port| client(port) { |http| http.get("/") } } }
      handle, path = seen.fetch(0)
      refute_nil path
      assert_nil handle.qlog_path
    end
  end

  # A server whose qlog draws the name of a file already there leaves that
  # file as it is and answers still; the connection has no qlog path.
  def test_a_qlog_name_already_taken
    Dir.mktmpdir do |dir|
      taken = File.join(dir, "taken_server.sqlog")
      File.binwrite(taken, "earlier")
      seen = []
      flushed = keeping(seen) do |handle|
        handle.flush_qlog
        handle.qlog_path
      end
      status = nil
      Sync do
        serving(flushed, qlog_dir: dir) do |port, server|
          server.instance_variable_get(:@server).instance_variable_get(:@qlog).define_singleton_method(:fresh_name) { "taken" }
          status = client(port) { |http| http.get("/").status }
        end
      end
      assert_equal 200, status
      assert_nil seen.fetch(0).last
      assert_equal "earlier", File.binread(taken)
    end
  end

  # A trace dropped, its file not to be written, has no path.
  def test_a_dropped_trace
    Dir.mktmpdir do |dir|
      seen = []
      dropping = keeping(seen) do |handle|
        handle.flush_qlog
        file = handle.instance_variable_get(:@qlog_trace).instance_variable_get(:@pending).instance_variable_get(:@file)
        file.define_singleton_method(:write) { |*| raise Errno::ENOSPC }
        file.define_singleton_method(:flush) { raise Errno::ENOSPC }
        handle.flush_qlog
        handle.qlog_path
      end
      Sync { serving(dropping, qlog_dir: dir) { |port| client(port) { |http| http.get("/") } } }
      assert_nil seen.fetch(0).last
    end
  end
end

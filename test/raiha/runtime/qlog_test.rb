require "test_helper"
require "support/runtime_http3"
require "async"
require "json"
require "timeout"
require "tmpdir"

# The qlog of the runtime: a file for each connection of a client and a
# server, written after the turn that traced it and closed once the
# connection is over, and one budget for the traces of a worker.
class RaihaRuntimeQlogTest < Minitest::Test
  include RuntimeHTTP3

  # Writes `strings` into the trace of `qlog` as its tracer does, spending
  # them from the budget.
  def spend(qlog, pending, *strings) = qlog.budget.spend(pending.write(*strings))

  # The records of a JSON Text Sequence.
  def records(path) = File.binread(path).split("\x1e").reject(&:empty?).map { JSON.parse(_1) }

  # The Original Destination Connection ID of the connection of a trace,
  # set by `owner`.
  def original_destination_connection_id(path, owner)
    set = records(path).find { _1["name"] == "quic:parameters_set" && _1.dig("data", "owner") == owner }
    set.dig("data", "original_destination_connection_id")
  end

  def test_a_file_for_each_connection_at_each_end
    Dir.mktmpdir do |dir|
      Sync do
        tls = server_config
        server = Runtime::Server.new(config: QUIC::Config.new, tls_config: tls, keyring: server_keyring(config: tls), host: "127.0.0.1",
          port: 0, qlog_dir: File.join(dir, "server"))
        running = Fiber.schedule { server.run { |session| session.each_stream { |stream| (stream << stream.read).close_write } } }
        sleep 0.01 until server.local_address
        tls = client_config
        echoed = Runtime::Client.connect("127.0.0.1", server.local_address.fetch(1), config: QUIC::Config.new, tls_config: tls,
          keyring: client_keyring(config: tls), server_name: "localhost", qlog_dir: File.join(dir, "client")) do |session|
          stream = session.open_stream
          (stream << "traced").close_write
          stream.read
        end
        assert_equal "traced", echoed
        server.stop(timeout: 1)
        sleep 0.01 while running.alive?
        assert_empty server.instance_variable_get(:@qlog).instance_variable_get(:@pending)
      end
      server_files = Dir[File.join(dir, "server", "*_server.sqlog")]
      client_files = Dir[File.join(dir, "client", "*_client.sqlog")]
      assert_equal [1, 1], [server_files.size, client_files.size]
      # The server does not name its file by the Original Destination
      # Connection ID, which the client's Initial shows; the traces of the
      # two ends meet at it.
      name = File.basename(server_files.first)
      assert_match(/\A\h{16}_server\.sqlog\z/, name)
      odcid = original_destination_connection_id(server_files.first, "local")
      assert_match(/\A\h{16}\z/, odcid)
      refute_equal odcid, name.delete_suffix("_server.sqlog")
      assert_equal odcid, original_destination_connection_id(client_files.first, "remote")
      [server_files.first, client_files.first].zip(%w[server client]).each do |path, vantage_point|
        header, *events = records(path)
        assert_equal vantage_point, header.dig("trace", "vantage_point", "type")
        assert_includes events.map { _1["name"] }, "quic:packet_received"
      end
    end
  end

  # A server's Session has the Qlog::Trace of its connection, whose file
  # can be read while the connection goes on; with no qlog, none.
  def test_the_trace_of_a_session
    Dir.mktmpdir do |dir|
      [File.join(dir, "qlog"), nil].each do |qlog_dir|
        traces = []
        Sync do
          tls = server_config
          server = Runtime::Server.new(config: QUIC::Config.new, tls_config: tls, keyring: server_keyring(config: tls), host: "127.0.0.1",
            port: 0, qlog_dir:)
          running = Fiber.schedule do
            server.run do |session|
              trace = session.qlog_trace
              trace&.flush
              traces << [trace&.path, trace&.path && records(trace.path).map { _1["name"] }]
              session.each_stream { |stream| (stream << stream.read).close_write }
            end
          end
          sleep 0.01 until server.local_address
          tls = client_config
          Runtime::Client.connect("127.0.0.1", server.local_address.fetch(1), config: QUIC::Config.new, tls_config: tls,
            keyring: client_keyring(config: tls), server_name: "localhost") do |session|
            (session.open_stream << "x").tap(&:close_write).read
          end
        ensure
          server&.stop(timeout: 1)
          sleep 0.01 while running&.alive?
        end
        path, names = traces.fetch(0)
        if qlog_dir
          assert_equal File.join(qlog_dir, File.basename(path)), path
          assert_includes names, "quic:packet_received"
        else
          assert_nil path
        end
      end
    end
  end

  # A Qlog::Trace gives its file and nothing else of the Qlog or the
  # Pending, whose other methods are the driver's.
  def test_what_a_trace_gives
    Dir.mktmpdir do |dir|
      qlog = Runtime::Qlog.new(dir)
      _, pending = qlog.trace(:server, "a", tls_config: server_config)
      trace = Runtime::Qlog::Trace.new(qlog, pending)
      assert_equal %i[flush path], (trace.public_methods - Object.instance_methods).sort
      pending.over!
      qlog.flush
    end
  end

  # A connection of HTTP/3 has the events of HTTP/3 in its qlog, under the
  # schema the header names, at either end.
  def test_the_events_of_http3
    Dir.mktmpdir do |dir|
      Sync do
        tls = h3_server_config
        server = Runtime::HTTP3::Server.new(config: QUIC::Config.new, tls_config: tls, keyring: server_keyring(config: tls), host: "127.0.0.1",
          port: 0, qlog_dir: File.join(dir, "server"))
        running = Fiber.schedule { server.run { |request| request.respond(200, [], "traced") } }
        sleep 0.01 until server.local_address
        tls = h3_client_config
        body = Runtime::Client.connect("127.0.0.1", server.local_address.fetch(1), config: QUIC::Config.new, tls_config: tls,
          keyring: client_keyring(config: tls), server_name: "localhost", qlog_dir: File.join(dir, "client")) do |session|
          Runtime::HTTP3::Client.new(session).get("/").body
        end
        assert_equal "traced", body
      ensure
        server&.stop(timeout: 1)
        sleep 0.01 while running&.alive?
      end
      %w[server client].each do |vantage_point|
        header, *events = records(Dir[File.join(dir, vantage_point, "*.sqlog")].fetch(0))
        assert_includes header.dig("trace", "event_schemas"), Raiha::HTTP3::Qlog::EVENT_SCHEMA
        assert_includes events.map { _1["name"] }, "http3:frame_parsed"
      end
    end
  end

  # One budget for the traces of a Ractor, whichever client or server
  # writes them.
  def test_one_budget_for_a_worker
    Dir.mktmpdir do |dir|
      assert_same Runtime::Qlog.budget, Runtime::Qlog.new(dir).budget
      assert_same Runtime::Qlog.new(dir).budget, Runtime::Qlog.new(File.join(dir, "other")).budget
      assert_equal 1024**3, Runtime::Qlog.budget.max_bytes
    end
  end

  # Before a trace begins, the oldest files no trace writes to go, those of
  # earlier runs first, until the new one fits in the count and the
  # directory in its bytes.
  def test_rotation
    Dir.mktmpdir do |dir|
      old = Array.new(5) do |i|
        File.join(dir, "old#{i}_server.sqlog").tap do |path|
          File.binwrite(path, "x" * 100)
          File.utime(Time.at(1_000 + i), Time.at(1_000 + i), path)
        end
      end
      File.binwrite(File.join(dir, "notes.txt"), "kept")
      qlog = Runtime::Qlog.new(dir, max_bytes: 350, max_files: 4)
      _, writing = qlog.trace(:server, "new", tls_config: server_config)
      assert_equal old.last(3), old.select { File.exist?(_1) }
      spend(qlog, writing, "y" * 300)
      qlog.flush
      _, newer = qlog.trace(:server, "newer", tls_config: server_config)
      assert_equal [writing.path], (old + [writing.path]).select { File.exist?(_1) }
      writing.over!
      spend(qlog, newer, "z" * 100)
      qlog.flush
      qlog.trace(:server, "newest", tls_config: server_config)
      assert_equal [newer.path], [writing.path, newer.path].select { File.exist?(_1) }
      assert File.exist?(File.join(dir, "notes.txt"))
    end
  end

  # A file another Qlog of the same directory is writing is not taken away,
  # though the first counted it among the old ones.
  def test_a_file_another_writer_holds_stays
    Dir.mktmpdir do |dir|
      other = Runtime::Qlog.new(dir)
      _, live = other.trace(:server, "live", tls_config: server_config)
      spend(other, live, "x" * 100)
      other.flush
      qlog = Runtime::Qlog.new(dir, max_files: 1)
      qlog.trace(:server, "mine", tls_config: server_config)
      assert File.exist?(live.path)
      live.over!
      other.flush
    end
  end

  # A trace has a path to give once it has opened its file, not before.
  def test_a_path_once_opened
    Dir.mktmpdir do |dir|
      qlog = Runtime::Qlog.new(dir)
      _, pending = qlog.trace(:server, "a", tls_config: server_config)
      assert_nil pending.kept_path
      qlog.flush
      assert_equal File.join(dir, "a_server.sqlog"), pending.kept_path
      pending.over!
      qlog.flush
    end
  end

  # A trace that could not open the file of its name does not count that
  # file as its own: rotation leaves it to whoever wrote it.
  def test_a_file_not_opened_is_not_counted
    Dir.mktmpdir do |dir|
      # Made while the directory is empty, the Qlog counts no file of its
      # own, so what its rotation takes away is what `retire` counted.
      qlog = Runtime::Qlog.new(dir, max_files: 1)
      other = Runtime::Qlog.new(dir)
      _, theirs = other.trace(:server, "a", tls_config: server_config)
      other.flush
      _, mine = qlog.trace(:server, "a", tls_config: server_config)
      mine.over!
      qlog.flush
      refute mine.opened?
      theirs.over!
      other.flush
      qlog.trace(:server, "b", tls_config: server_config)
      assert File.exist?(theirs.path)
    end
  end

  # A trace whose file is already there, an earlier connection's of the
  # same name, writes nothing into it and is dropped.
  def test_a_file_already_there
    Dir.mktmpdir do |dir|
      earlier = File.join(dir, "a_server.sqlog")
      File.binwrite(earlier, "earlier")
      qlog = Runtime::Qlog.new(dir)
      _, pending = qlog.trace(:server, "a", tls_config: server_config)
      spend(qlog, pending, "later")
      qlog.flush
      assert_equal "earlier", File.binread(earlier)
      assert_nil pending.kept_path
      pending.over!
      qlog.flush
    end
  end

  # A trace that had no file of its own gives back all it spent once it is
  # done with; one that had keeps what it spent on its file.
  def test_spent_on_the_file_of_a_trace
    Dir.mktmpdir do |dir|
      budget = QUIC::Qlog::Budget.new(max_bytes: 1_000_000)
      qlog = Runtime::Qlog.new(dir, budget:)
      File.binwrite(File.join(dir, "taken_server.sqlog"), "earlier")
      _, taken = qlog.trace(:server, "taken", tls_config: server_config)
      _, mine = qlog.trace(:server, "mine", tls_config: server_config)
      spend(qlog, mine, "x" * 100)
      [taken, mine].each(&:over!)
      qlog.flush
      refute taken.opened?
      assert_equal [mine.size, mine.size], [budget.spent, File.size(mine.path)]
      assert_equal mine.size, Runtime::Qlog::Ledger.of(budget).take(mine.path)
    end
  end

  # A trace dropped as its file could not be written, flushed or closed
  # gives back what it could not write, and its file is counted at the
  # size it has, and once the file goes, what stays comes back, no more.
  # The close here fails after it has put all in the file, so nothing is
  # left unwritten.
  def test_what_a_dropped_trace_could_not_write
    %i[write flush close].each do |failing|
      Dir.mktmpdir do |dir|
        budget = QUIC::Qlog::Budget.new(max_bytes: 1_000_000)
        qlog = Runtime::Qlog.new(dir, budget:, scan_interval: 0)
        _, pending = qlog.trace(:server, "a", tls_config: server_config)
        spend(qlog, pending, "before")
        qlog.flush_trace(pending)
        file = pending.instance_variable_get(:@file)
        if failing == :close
          file.define_singleton_method(:close) do
            super()
            raise Errno::ENOSPC
          end
        else
          file.define_singleton_method(failing) { |*| raise Errno::ENOSPC }
        end
        spend(qlog, pending, "lost")
        qlog.flush_trace(pending)
        spend(qlog, pending, "after")
        pending.over!
        qlog.flush
        size = File.size(pending.path)
        assert_operator size, :<, pending.size, failing unless failing == :close
        assert_equal size, budget.spent, failing
        assert_equal [pending.path, size], qlog.instance_variable_get(:@closed).last, failing
        File.delete(pending.path)
        _, latest = qlog.trace(:server, "latest", tls_config: server_config)
        assert_equal latest.size, budget.spent, failing
      end
    end
  end

  # A trace whose file has gone before it is done with gives back all it
  # spent, and its file is counted no more.
  def test_a_file_gone_before_the_end
    Dir.mktmpdir do |dir|
      budget = QUIC::Qlog::Budget.new(max_bytes: 1_000_000)
      qlog = Runtime::Qlog.new(dir, budget:)
      _, pending = qlog.trace(:server, "a", tls_config: server_config)
      qlog.flush
      File.delete(pending.path)
      pending.over!
      qlog.flush
      assert_equal 0, budget.spent
      assert_nil Runtime::Qlog::Ledger.of(budget).take(pending.path)
      assert_empty qlog.instance_variable_get(:@closed)
    end
  end

  # What was spent on a file the rotation takes away, or finds gone, comes
  # back; one another writer holds stays, and so does what was spent on
  # it.
  def test_rotation_gives_back
    Dir.mktmpdir do |dir|
      budget = QUIC::Qlog::Budget.new(max_bytes: 1_000_000)
      qlog = Runtime::Qlog.new(dir, budget:, max_files: 1)
      _, deleted = qlog.trace(:server, "deleted", tls_config: server_config)
      deleted.over!
      qlog.flush
      _, gone = qlog.trace(:server, "gone", tls_config: server_config)
      refute File.exist?(deleted.path)
      assert_equal gone.size, budget.spent
      gone.over!
      qlog.flush
      File.delete(gone.path)
      _, held = qlog.trace(:server, "held", tls_config: server_config)
      assert_equal held.size, budget.spent
      held.over!
      qlog.flush
      File.open(held.path) do |file|
        file.flock(File::LOCK_EX)
        _, last = qlog.trace(:server, "last", tls_config: server_config)
        assert File.exist?(held.path)
        assert_equal held.size + last.size, budget.spent
        last.over!
        qlog.flush
      end
    end
  end

  # A trace of `qlog` named `name`, written and done with: its file stays
  # spent on.
  def kept_trace(qlog, name)
    _, pending = qlog.trace(:server, name, tls_config: server_config)
    pending.over!
    qlog.flush
    pending
  end

  # What was spent on a file something else deleted comes back when a
  # trace next begins; what a file of an earlier run, or one of another
  # budget, took was never spent, and nothing comes back for it.
  def test_a_file_deleted_elsewhere_gives_back
    Dir.mktmpdir do |dir|
      earlier = File.join(dir, "earlier_server.sqlog")
      File.binwrite(earlier, "x" * 100)
      budget = QUIC::Qlog::Budget.new(max_bytes: 1_000_000)
      qlog = Runtime::Qlog.new(dir, budget:, scan_interval: 0)
      theirs = kept_trace(Runtime::Qlog.new(dir, budget: QUIC::Qlog::Budget.new(max_bytes: 1_000_000)), "theirs")
      mine = kept_trace(qlog, "mine")
      [earlier, theirs.path, mine.path].each { File.delete(_1) }
      _, latest = qlog.trace(:server, "latest", tls_config: server_config)
      assert_equal latest.size, budget.spent
    end
  end

  # A Qlog let go, as a client's is after its connection, leaves what its
  # files took to the next Qlog of the same budget.
  def test_a_qlog_let_go
    Dir.mktmpdir do |dir|
      budget = QUIC::Qlog::Budget.new(max_bytes: 1_000_000)
      gone = kept_trace(Runtime::Qlog.new(dir, budget:), "gone")
      File.delete(gone.path)
      GC.start
      qlog = Runtime::Qlog.new(dir, budget:, scan_interval: 0)
      assert_equal 0, budget.spent
      kept_trace(qlog, "next")
    end
  end

  # A file of the ledger written after the directory was read, by another
  # Qlog of the budget on another thread, is there, and keeps what it took.
  def test_a_file_written_after_the_directory_was_read
    Dir.mktmpdir do |dir|
      budget = QUIC::Qlog::Budget.new(max_bytes: 1_000_000)
      qlog = Runtime::Qlog.new(dir, budget:, scan_interval: 0)
      late = kept_trace(Runtime::Qlog.new(dir, budget:), "late")
      qlog.define_singleton_method(:children) { [] }
      _, latest = qlog.trace(:server, "latest", tls_config: server_config)
      assert_equal late.size + latest.size, budget.spent
    end
  end

  # A file the rotation could not take away, as another writer held it,
  # gives back what it took once it has gone.
  def test_a_file_held_gives_back_later
    Dir.mktmpdir do |dir|
      budget = QUIC::Qlog::Budget.new(max_bytes: 1_000_000)
      qlog = Runtime::Qlog.new(dir, budget:, max_files: 1, scan_interval: 0)
      held = kept_trace(qlog, "held")
      File.open(held.path) do |file|
        file.flock(File::LOCK_EX)
        kept_trace(qlog, "while")
      end
      assert File.exist?(held.path)
      File.delete(held.path)
      _, latest = qlog.trace(:server, "latest", tls_config: server_config)
      assert_equal latest.size, budget.spent
    end
  end

  # A file deleted while its trace writes it stays spent on until the
  # trace is done with.
  def test_a_file_deleted_while_written
    Dir.mktmpdir do |dir|
      budget = QUIC::Qlog::Budget.new(max_bytes: 1_000_000)
      qlog = Runtime::Qlog.new(dir, budget:, scan_interval: 0)
      _, writing = qlog.trace(:server, "writing", tls_config: server_config)
      qlog.flush
      File.delete(writing.path)
      _, other = qlog.trace(:server, "other", tls_config: server_config)
      assert_equal writing.size + other.size, budget.spent
      writing.over!
      qlog.flush
      assert_equal other.size, budget.spent
    end
  end

  # Once the directory is looked at again, a file deleted elsewhere is no
  # longer counted, and the rotation takes away no more than it must.
  def test_a_file_deleted_elsewhere_is_not_counted
    Dir.mktmpdir do |dir|
      old = Array.new(3) do |i|
        File.join(dir, "old#{i}_server.sqlog").tap do |path|
          File.binwrite(path, "x")
          File.utime(Time.at(1_000 + i), Time.at(1_000 + i), path)
        end
      end
      qlog = Runtime::Qlog.new(dir, max_files: 3, scan_interval: 0)
      File.delete(old.last)
      qlog.trace(:server, "new", tls_config: server_config)
      assert_equal old.first(2), old.select { File.exist?(_1) }
    end
  end

  # The directory is looked at no more than once a scan interval: a trace
  # begun soon after does not find a file deleted elsewhere.
  def test_the_scan_interval
    Dir.mktmpdir do |dir|
      budget = QUIC::Qlog::Budget.new(max_bytes: 1_000_000)
      qlog = Runtime::Qlog.new(dir, budget:, scan_interval: 3600)
      mine = kept_trace(qlog, "mine")
      File.delete(mine.path)
      _, latest = qlog.trace(:server, "latest", tls_config: server_config)
      assert_equal mine.size + latest.size, budget.spent
    end
  end

  # A directory that cannot be read leaves what was known: nothing comes
  # back, and no error reaches the driver.
  def test_a_directory_that_cannot_be_read
    skip "root reads any directory" if Process.uid.zero?
    Dir.mktmpdir do |dir|
      budget = QUIC::Qlog::Budget.new(max_bytes: 1_000_000)
      qlog = Runtime::Qlog.new(dir, budget:, scan_interval: 0)
      mine = kept_trace(qlog, "mine")
      begin
        File.chmod(0o000, dir)
        qlog.trace(:server, "blind", tls_config: server_config)
      ensure
        File.chmod(0o700, dir)
      end
      assert_equal mine.size, budget.spent - qlog.instance_variable_get(:@pending).sum(&:size)
      assert_equal [[mine.path, mine.size]], qlog.instance_variable_get(:@closed)
    end
  end

  # A server whose qlog budget is gone writes the qlog of its connections
  # again once the files that took it are deleted.
  def test_a_server_traces_again
    Dir.mktmpdir do |dir|
      budget = QUIC::Qlog::Budget.new(max_bytes: 4096)
      Sync do
        tls = server_config
        server = Runtime::Server.new(config: QUIC::Config.new, tls_config: tls, keyring: server_keyring(config: tls), host: "127.0.0.1",
          port: 0, qlog_dir: dir)
        qlog = Runtime::Qlog.new(dir, budget:, scan_interval: 0)
        server.instance_variable_set(:@qlog, qlog)
        running = Fiber.schedule { server.run { |session| session.each_stream { |stream| (stream << stream.read).close_write } } }
        sleep 0.01 until server.local_address
        connect = lambda do
          tls = client_config
          Runtime::Client.connect("127.0.0.1", server.local_address.fetch(1), config: QUIC::Config.new, tls_config: tls,
            keyring: client_keyring(config: tls), server_name: "localhost") { |session| (session.open_stream << "x").tap(&:close_write).read }
          Timeout.timeout(5) { sleep 0.01 until qlog.instance_variable_get(:@pending).empty? }
        end
        connect.call
        spent = Dir[File.join(dir, "*.sqlog")]
        assert_equal 1, spent.size
        budget.spend(budget.left)
        connect.call
        assert_equal spent, Dir[File.join(dir, "*.sqlog")]
        File.delete(*spent)
        connect.call
        again = Dir[File.join(dir, "*.sqlog")]
        assert_equal 1, again.size
        assert_equal "server", records(again.fetch(0)).first.dig("trace", "vantage_point", "type")
      ensure
        server&.stop(timeout: 1)
        sleep 0.01 while running&.alive?
      end
    end
  end

  # A Qlog that would give back more of its budget than was spent, a count
  # gone wrong, stops tracing, with a warning, rather than raise into the
  # driver; another Qlog of the same budget goes on.
  def test_a_budget_miscounted
    Dir.mktmpdir do |dir|
      budget = QUIC::Qlog::Budget.new(max_bytes: 1_000_000)
      qlog = Runtime::Qlog.new(dir, budget:)
      File.binwrite(File.join(dir, "taken_server.sqlog"), "earlier")
      _, unspent = qlog.trace(:server, "taken", tls_config: server_config)
      unspent.write("not spent")
      unspent.over!
      assert_output(nil, /\Araiha: the qlog in #{Regexp.escape(dir)} has stopped/) { qlog.flush }
      assert_nil qlog.trace(:server, "later", tls_config: server_config)
      other = Runtime::Qlog.new(File.join(dir, "other"), budget:)
      refute_nil other.trace(:server, "other", tls_config: server_config)
    end
  end

  # A Qlog stopped as it miscounted leaves what its files took in the
  # ledger, for another Qlog of the budget to give back.
  def test_a_stopped_qlog_leaves_the_ledger
    Dir.mktmpdir do |dir|
      budget = QUIC::Qlog::Budget.new(max_bytes: 1_000_000)
      qlog = Runtime::Qlog.new(dir, budget:, scan_interval: 3600)
      Runtime::Qlog::Ledger.of(budget).charge(File.join(dir, "miscounted_server.sqlog"), 1_000_000)
      mine = kept_trace(qlog, "mine")
      File.delete(mine.path)
      assert_output(nil, /has stopped/) { qlog.send(:scan) }
      assert_nil qlog.trace(:server, "later", tls_config: server_config)
      assert_equal mine.size, budget.spent
      Runtime::Qlog.new(dir, budget:)
      assert_equal 0, budget.spent
    end
  end

  # A FIFO or a symbolic link in place of a file neither stops the Qlog nor
  # takes what it writes: a trace that cannot have a regular file of its
  # own is dropped, and an old file turned into something else stays.
  def test_what_is_not_a_regular_file
    Dir.mktmpdir do |dir|
      old = File.join(dir, "old_server.sqlog")
      File.binwrite(old, "x")
      target = File.join(dir, "elsewhere")
      File.binwrite(target, "kept")
      File.mkfifo(File.join(dir, "fifo_server.sqlog"))
      File.symlink(target, File.join(dir, "link_server.sqlog"))
      qlog = Runtime::Qlog.new(dir, max_files: 1)
      File.delete(old)
      File.mkfifo(old)
      Timeout.timeout(5) do
        traces = %w[fifo link].map { qlog.trace(:server, _1, tls_config: server_config).last }
        traces.each { spend(qlog, _1, "written") && _1.over! }
        qlog.flush
      end
      assert File.pipe?(old)
      assert_equal "kept", File.binread(target)
    end
  end

  # The path of a trace is absolute, a relative directory taken of the
  # working directory when the Qlog is made.
  def test_an_absolute_path
    Dir.mktmpdir do |dir|
      expected = nil
      qlog = Dir.chdir(dir) do
        expected = File.join(Dir.pwd, "relative", "a_server.sqlog")
        Runtime::Qlog.new("relative")
      end
      _, pending = qlog.trace(:server, "a", tls_config: server_config)
      assert_equal expected, pending.path
      spend(qlog, pending, "x")
      pending.over!
      qlog.flush
      assert File.exist?(File.join(dir, "relative", "a_server.sqlog"))
    end
  end

  # A trace whose file cannot be written, the disk full, is dropped rather
  # than raise into the driver: it writes no more, and what it wrote is
  # left in its file.
  def test_a_trace_that_cannot_be_written
    Dir.mktmpdir do |dir|
      qlog = Runtime::Qlog.new(dir)
      _, pending = qlog.trace(:server, "full", tls_config: server_config)
      spend(qlog, pending, "before")
      qlog.flush
      file = pending.instance_variable_get(:@file)
      file.define_singleton_method(:write) { |*| raise Errno::ENOSPC }
      spend(qlog, pending, "lost")
      qlog.flush
      assert file.closed?
      spend(qlog, pending, "after")
      pending.over!
      qlog.flush
      assert_empty qlog.instance_variable_get(:@pending)
      assert File.binread(pending.path).end_with?("before")
      assert_nil pending.kept_path
    end
  end

  # What a trace writes after its file was closed, the connection over,
  # does not open the file again, which rotation may have taken away.
  def test_no_file_again_once_closed
    Dir.mktmpdir do |dir|
      pending = Runtime::Qlog::Pending.new(File.join(dir, "a.sqlog"))
      pending.write("a")
      pending.over!
      assert pending.flush
      File.delete(pending.path)
      pending.write("late")
      pending.flush
      refute File.exist?(pending.path)
    end
  end

  # A close that fails, as the last of the buffer cannot be written, drops
  # the trace as well.
  def test_a_close_that_fails
    Dir.mktmpdir do |dir|
      pending = Runtime::Qlog::Pending.new(File.join(dir, "a.sqlog"))
      pending.write("a")
      pending.flush
      pending.instance_variable_get(:@file).define_singleton_method(:close) { raise Errno::ENOSPC }
      pending.over!
      assert pending.flush
      assert pending.instance_variable_get(:@dropped)
    end
  end

  # A file whose writes yield, the first for longer, as a write to a file
  # may under a Fiber scheduler.
  class YieldingFile
    attr_reader :chunks

    def initialize
      @chunks = []
      @writes = 0
    end

    def write(data)
      @writes += 1
      sleep(@writes == 1 ? 0.05 : 0)
      @chunks << data
      data.bytesize
    end

    def flush = self

    def close = nil
  end

  # A trace flushed from a request's fiber while the driver's flush waits
  # in a write is written after what the driver took, not before it.
  def test_one_writer_at_a_time
    Dir.mktmpdir do |dir|
      qlog = Runtime::Qlog.new(dir)
      _, pending = qlog.trace(:server, "a", tls_config: server_config)
      file = YieldingFile.new
      pending.instance_variable_set(:@file, file)
      Sync do
        driver = Async { qlog.flush }
        spend(qlog, pending, "later")
        request = Async { qlog.flush_trace(pending) }
        [driver, request].each(&:wait)
      end
      assert_equal 2, file.chunks.size
      assert_equal "later", file.chunks.last
    end
  end

  # flush_trace puts what is pending in the file and out of Ruby's buffer,
  # so that the file can be read while the connection goes on; once the
  # connection is over it leaves the file to the driver's flush.
  def test_flush_trace
    Dir.mktmpdir do |dir|
      qlog = Runtime::Qlog.new(dir)
      _, live = qlog.trace(:server, "live", tls_config: server_config)
      spend(qlog, live, "now")
      assert_nil qlog.flush_trace(live)
      assert File.binread(live.path).end_with?("now")
      _, over = qlog.trace(:server, "over", tls_config: server_config)
      spend(qlog, over, "left to the driver")
      over.over!
      qlog.flush_trace(over)
      refute File.exist?(over.path)
      live.over!
      qlog.flush
    end
  end

  # A flush out of Ruby's buffer that fails drops the trace too.
  def test_a_flush_that_fails
    Dir.mktmpdir do |dir|
      qlog = Runtime::Qlog.new(dir)
      _, pending = qlog.trace(:server, "a", tls_config: server_config)
      qlog.flush_trace(pending)
      assert_equal pending.path, pending.kept_path
      pending.instance_variable_get(:@file).define_singleton_method(:flush) { raise Errno::ENOSPC }
      spend(qlog, pending, "x")
      qlog.flush_trace(pending)
      assert_nil pending.kept_path
    end
  end

  # What a trace writes while its file is being written goes in the next
  # flush, and a file is closed once its connection is over.
  def test_pending_writes
    Dir.mktmpdir do |dir|
      pending = Runtime::Qlog::Pending.new(File.join(dir, "a.sqlog"))
      assert_equal 3, pending.write("a", "bc")
      refute pending.flush
      pending.write("d")
      pending.over!
      assert pending.flush
      assert_equal "abcd", File.binread(pending.path)
      assert_equal 0o600, File.stat(pending.path).mode & 0o777
    end
  end
end

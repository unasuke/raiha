# frozen_string_literal: true

require "fileutils"
require "securerandom"

module Raiha::Runtime
  # The qlog of the connections of a client or a server of the runtime, a
  # file of its own for each in one directory. A trace writes to memory, as
  # a call into the core never waits, and what it wrote goes to its file
  # when the driver's owner flushes after its turn. The traces of a worker,
  # a Ractor, all draw on one QUIC::Qlog::Budget, 1 GiB, which what a file
  # took comes back to once the file has gone: at once when the rotation
  # takes it away, and when the directory is next looked at when something
  # else does. A Ledger kept for the budget has what each file took, so
  # that a Qlog let go, as a client's is after its connection, leaves it
  # for the next one of the Ractor. A Qlog that would give back more than
  # was spent has miscounted, and stops tracing, with a warning, rather
  # than stop the driver.
  #
  # The files of the directory are kept to `max_bytes` (1 GiB) and
  # `max_files` (4,096) together, those of earlier runs and of other
  # writers included: before a new trace begins, the oldest files not
  # being written are taken away. The directory is looked at then, at
  # most once a `scan_interval` (a second); in between, what the Qlog has
  # closed since is all it adds. A trace holds its file under an exclusive
  # flock while it writes, and a file whose lock cannot be had, which
  # another Qlog or process sharing the directory is writing, is not taken
  # away.
  #
  # A server's file is named by 16 random hex digits the Qlog picks, which
  # nothing on the wire shows, and a client's by the time it connected. A
  # name may still be taken, by another process or a client of the same
  # microsecond, and whoever can write to the directory could put a FIFO or
  # a symbolic link there first. A trace creates its file and never opens
  # one already there, whatever it is; that the file is not a link, is not
  # waited on and is a regular file is checked as well, a guard should the
  # creation ever change. A trace whose file cannot be had so is dropped,
  # and so is one whose file cannot be written, the disk full, say, rather
  # than stop the driver.
  class Qlog
    BUDGET = 1024 * 1024 * 1024
    MAX_FILES = 4096
    SCAN_INTERVAL = 1

    # What one trace has written and not yet put in its file: the IO its
    # tracer writes to.
    class Pending
      attr_reader :path

      # The bytes written so far.
      attr_reader :size

      def initialize(path)
        @path = path
        @data = "".b
        @file = nil #: File?
        @over = false
        @size = 0
        @dropped = false
        # The trace has had a file of its own, which it may have closed or
        # dropped since.
        @opened = false
        # The file has been closed for good, the connection over.
        @done = false
      end

      def write(*strings)
        strings.sum do |string|
          @data << string
          @size += string.bytesize
          string.bytesize
        end
      end

      # The connection is over: the file closes once flushed.
      def over!
        @over = true
      end

      # Puts what is pending in the file, opened the first time; whether the
      # file is done with.
      def flush
        data, over = take
        put(data, over)
      end

      # Puts what is pending in the file and has it leave Ruby's buffer,
      # for whoever reads the file while the connection goes on; nothing
      # once the connection is over, as its file is closed or about to be,
      # or once the trace is dropped. A flush that fails drops the trace
      # as a write that fails does.
      def flush_now
        return if @over || @dropped
        data, over = take
        put(data, over)
        file = @file or return
        begin
          file.flush
        rescue SystemCallError
          drop
        end
      end

      # Whether the trace has had a file of its own: what is at its path
      # otherwise, if anything, is someone else's.
      def opened? = @opened

      # The path, once the trace has had its file, and unless it is dropped
      # since.
      def kept_path = (@path if opened? && !@dropped)

      # What the tracer has written since, and whether the connection was
      # over by then: for `put`, which may come later, so that the file is
      # written outside the lock the tracer writes under.
      def take
        data = @data
        @data = "".b
        [data, @over]
      end

      # Puts `data` of `take` in the file, opened the first time; whether
      # the file is done with, closed once the connection was `over`. The
      # write may yield, so what the tracer writes meanwhile is kept for the
      # next take. A write or a close that fails, the disk full, say, drops
      # the trace as a file that cannot be opened does: what was written is
      # left as it is.
      def put(data, over)
        unless data.empty?
          file = (@file ||= open_locked)
          begin
            file&.write(data)
          rescue SystemCallError
            drop
          end
        end
        return false unless over
        close
        @done = true
        true
      end

      # The file, created for the trace, a regular one held under an
      # exclusive lock while the trace writes it; nil, and the trace dropped,
      # when it cannot be had so, as when something is already there under
      # its name. A file closed once the connection was over is not opened
      # again, lest one rotation took away be made anew.
      private def open_locked
        return nil if @dropped || @done
        # EXCL is what keeps a trace out of what is already there;
        # NOFOLLOW and the checks below are a second guard.
        flags = File::WRONLY | File::APPEND | File::CREAT | File::EXCL | File::NOFOLLOW | File::NONBLOCK
        # A trace has what the peers said, which is no one else's to read.
        file = File.open(@path, flags, 0o600)
        if file.stat.file? && file.flock(File::LOCK_EX | File::LOCK_NB)
          @opened = true
          return file
        end
        file.close
        @dropped = true
        nil
      rescue SystemCallError
        @dropped = true
        nil
      end

      # Writes no more: the file is closed and not opened again.
      private def drop
        @dropped = true
        close
      end

      private def close
        file = @file or return
        @file = nil
        file.close
      rescue SystemCallError
        @dropped = true
      end
    end

    # The trace of one connection as the runtime hands it on: its file,
    # flushed when asked, and its path, nil until the trace has its file
    # and once it is dropped. It gives nothing else of the Qlog or the
    # Pending, whose other methods are the driver's.
    class Trace # :nodoc:
      def initialize(qlog, pending)
        @qlog = qlog
        @pending = pending
      end

      def flush = @qlog.flush_trace(@pending)

      def path = @pending.kept_path
    end

    # What the traces of one budget have spent on the files they left, by
    # path: kept for the Ractor rather than in a Qlog, as a client makes a
    # Qlog for each connection and lets it go long before its files go, so
    # that whichever Qlog finds a file gone gives back what it took.
    class Ledger
      # The ledger of `budget`, one for each budget in the current Ractor.
      def self.of(budget)
        ledgers = Ractor.current[:raiha_runtime_qlog_ledgers] ||= ObjectSpace::WeakKeyMap.new #: ObjectSpace::WeakKeyMap[Raiha::QUIC::Qlog::Budget, Ledger]
        ledgers[budget] ||= new
      end

      def initialize
        @charged = {} #: Hash[String, Integer]
        # The drivers of the runtime on threads each have a lock of their
        # own.
        @lock = Thread::Mutex.new
      end

      # `bytes` spent are on the file at `path`.
      def charge(path, bytes)
        @lock.synchronize { @charged[path] = bytes }
        nil
      end

      # What was spent on the file at `path`, counted no more: for the
      # budget to be given back once; nil when nothing was.
      def take(path) = @lock.synchronize { @charged.delete(path) }

      # The paths in `dir` something was spent on.
      def paths(dir) = @lock.synchronize { @charged.keys.select { |path| File.dirname(path) == dir } }
    end

    # The budget of the traces of the current Ractor.
    def self.budget
      Ractor.current[:raiha_next_runtime_qlog_budget] ||= Raiha::QUIC::Qlog::Budget.new(max_bytes: BUDGET) #: Raiha::QUIC::Qlog::Budget
    end

    attr_reader :budget

    # A relative `dir` is of the working directory now, so that the paths
    # of the traces stay right when it changes later.
    def initialize(dir, budget: Qlog.budget, max_bytes: BUDGET, max_files: MAX_FILES, scan_interval: SCAN_INTERVAL)
      @dir = File.expand_path(dir)
      FileUtils.mkdir_p(@dir)
      @budget = budget
      @ledger = Ledger.of(budget)
      @max_bytes = max_bytes
      @max_files = max_files
      @scan_interval = scan_interval
      # It has miscounted its budget, and traces no more.
      @stopped = false
      @pending = [] #: Array[Pending]
      # One writer of the files at a time: a write may yield to another
      # fiber, which would otherwise put what it took before what is being
      # written, or look at the directory while a trace is let go.
      @writing = Thread::Mutex.new
      # The files no trace writes to, oldest first, with their sizes.
      @closed = [] #: Array[[String, Integer]]
      @scanned_at = now
      scan
    end

    # A tracer of a connection seen from `vantage_point` (:client or
    # :server), in the file "<name>_<vantage point>.sqlog", and its Pending,
    # to be told when the connection is over. Without `name`, the Qlog picks
    # one. A connection whose ALPN may be HTTP/3 names the schema of HTTP/3's
    # events too, which an HTTP3::Qlog::Tracer over this one records. Nil
    # once the Qlog has stopped.
    def trace(vantage_point, name = fresh_name, tls_config:)
      return nil if @stopped
      @writing.synchronize do
        scan if now - @scanned_at >= @scan_interval
        rotate
      end
      return nil if @stopped
      pending = Pending.new(File.join(@dir, "#{name}_#{vantage_point}.sqlog"))
      @pending << pending
      event_schemas = tls_config.alpn.include?("h3") ? [Raiha::HTTP3::Qlog::EVENT_SCHEMA] : [] #: Array[String]
      [Raiha::QUIC::Qlog::Tracer.new(pending, vantage_point:, budget: @budget, event_schemas:), pending]
    end

    # Puts what the traces have written in their files, and lets go those
    # whose connections are over.
    def flush
      @writing.synchronize { retire(put(take)) }
    end

    # Puts what `pending` has written in its file and flushes it, as
    # Pending#flush_now, one writer at a time with `flush`, from whichever
    # fiber asks.
    def flush_trace(pending)
      @writing.synchronize { pending.flush_now }
      nil
    end

    # What each trace has written since, as Pending#take has it: for `put`,
    # under the lock the tracers write under, as `trace` and `retire` are.
    def take
      @pending.map do |pending|
        data, over = pending.take
        [pending, data, over] #: [Pending, String, bool]
      end
    end

    # Puts what `take` took in the files, outside that lock; the traces done
    # with, for `retire`. It touches no list of the Qlog's.
    def put(taken)
      taken.filter_map { |pending, data, over| pending if pending.put(data, over) }
    end

    # Lets go the traces `put` was done with, counting their files among
    # those to take away: those of the traces that had a file of their own,
    # not those that could not open theirs, which are someone else's.
    def retire(done)
      @pending -= done
      done.each { |pending| keep(pending) }
      nil
    end

    # Counts the file of a trace done with at its size, and in the ledger
    # at no more than the trace spent, as the tracer spends what it writes:
    # the rest, which a dropped trace could not write, is given back, and
    # all of it for a trace that had no file of its own or whose file has
    # gone already. A file that cannot be looked at stays counted as
    # written.
    private def keep(pending)
      spent = pending.size
      return refund(spent) unless pending.opened?
      size = begin
        File.stat(pending.path).size
      rescue Errno::ENOENT
        return refund(spent)
      rescue SystemCallError
        spent
      end
      kept = [spent, size].min
      refund(spent - kept)
      @ledger.charge(pending.path, kept)
      @closed << [pending.path, size]
    end

    # A name of a trace no one can tell beforehand: 16 random hex digits.
    private def fresh_name = SecureRandom.hex(8)

    # Looks at the directory again: the qlog files there no trace of the
    # Qlog writes become those to take away, oldest first, with their
    # sizes, and what was spent on a file of the ledger that has gone comes
    # back. Only a file found missing has gone: when the directory cannot
    # be read, what was known stays, and a file that cannot be looked at is
    # still there.
    private def scan
      @scanned_at = now
      names = children or return
      writing = @pending.map(&:path)
      found = {} #: Hash[String, File::Stat]
      unknown = [] #: Array[String]
      names.each do |name|
        next unless name.end_with?(".sqlog")
        path = File.join(@dir, name)
        next if writing.include?(path)
        begin
          stat = File.stat(path)
          found[path] = stat if stat.file?
        rescue Errno::ENOENT
          nil
        rescue SystemCallError
          unknown << path
        end
      end
      @closed = found.sort_by { |_, stat| stat.mtime }.map do |path, stat|
        [path, stat.size] #: [String, Integer]
      end
      @ledger.paths(@dir).each do |path|
        next if found.key?(path) || unknown.include?(path) || writing.include?(path)
        give_back(path) if gone?(path)
      end
    end

    # Whether nothing is at `path` now: a file another Qlog of the budget
    # closed after the directory was read is there, though not read.
    private def gone?(path)
      File.stat(path)
      false
    rescue Errno::ENOENT
      true
    rescue SystemCallError
      false
    end

    # The names in the directory, none once it has gone; nil when it cannot
    # be read.
    private def children
      Dir.children(@dir)
    rescue Errno::ENOENT
      []
    rescue SystemCallError
      nil
    end

    private def now = Process.clock_gettime(Process::CLOCK_MONOTONIC)

    # Takes the oldest files no trace writes to away until one more file
    # fits within `max_files`, and what is there within `max_bytes`.
    private def rotate
      bytes = @closed.sum { |_, size| size } + @pending.sum(&:size)
      while (oldest = @closed.first) && (@closed.size + @pending.size + 1 > @max_files || bytes > @max_bytes)
        @closed.shift
        bytes -= oldest[1]
        give_back(oldest[0]) if delete(oldest[0])
      end
    end

    # Gives back `bytes` the traces spent. Giving back more than they spent
    # is a count gone wrong: rather than raise into the driver and stop
    # the server, the Qlog stops, with a warning, tracing no more
    # connections and giving back nothing more; what its traces write goes
    # on.
    private def refund(bytes)
      return if @stopped
      @budget.refund(bytes)
    rescue ArgumentError => error
      @stopped = true
      warn "raiha: the qlog in #{@dir} has stopped, as it would give back more of its budget than was spent: #{error.message}"
    end

    # Gives back what the traces spent on the file at `path`, which has
    # gone, if anything; a Qlog stopped leaves it in the ledger for the
    # others of the budget.
    private def give_back(path)
      return if @stopped
      bytes = @ledger.take(path) or return
      refund(bytes)
    end

    # Takes a file away when it is a regular file no other writer holds the
    # lock of; whether it is gone, as one that has gone already is. One left,
    # held by another writer, say, keeps what was spent on it.
    private def delete(path)
      File.open(path, File::RDONLY | File::NOFOLLOW | File::NONBLOCK) do |file|
        next false unless file.stat.file? && file.flock(File::LOCK_EX | File::LOCK_NB)
        File.delete(path)
        true
      end
    rescue Errno::ENOENT
      true
    rescue SystemCallError
      false
    end
  end
end

# frozen_string_literal: true

# What .github/workflows/interop.yml does with quic-interop-runner around
# its two runs: raiha's server against the clients, then raiha's client
# against the servers.
#
#   ruby interop/results.rb peers <implementations_quic.json> <client|server> <name>...
#     The names, comma-separated, of those that take the role.
#   ruby interop/results.rb merge <server run's JSON> <client run's JSON> <out>
#     One result of the two, raiha's row and column in the full table.
#   ruby interop/results.rb summary <result.json>
#     The table of the result in Markdown.
#
# The runner with -i raiha would run the same pairs at once, but it looks
# up every server and client of the table, of which it has set up only
# the pairs with raiha, and fails before it writes its JSON. Each run here
# has raiha alone on one side, so the runner neither fails nor marks
# raiha's tests "unsupported" when they fail against all the others. The
# pairs without raiha are null in the merged table, as the runner leaves
# a pair it did not run.

require "json"

module InteropResults
  RAIHA = "raiha"
  MARKS = { "succeeded" => "✓", "failed" => "✗", "unsupported" => "?" }.freeze

  module_function

  # The names that take `role` in the runner's list, in their order.
  def peers(implementations, role, names)
    roles = JSON.parse(File.read(implementations)).transform_values { _1["role"] }
    names.select { [role, "both"].include?(roles[_1]) }
  end

  # The tests of each pair of a run of the runner, by server and client:
  # its results are one list, the client's index times the number of
  # servers plus the server's index. A list of another length is of a
  # runner that has changed its shape, and raises rather than be read
  # wrong.
  def cells(run)
    servers = run.fetch("servers")
    clients = run.fetch("clients")
    unless run.fetch("results").size == clients.size * servers.size
      raise ArgumentError, "#{run.fetch("results").size} results for #{clients.size} clients and #{servers.size} servers"
    end
    clients.each_with_index.flat_map do |client, i|
      servers.each_with_index.map { |server, j| [[server, client], run.fetch("results")[i * servers.size + j]] }
    end.to_h
  end

  # The two runs in one table, raiha first on each side and the others by
  # name.
  def merge(server_run, client_run)
    servers = [RAIHA] + (client_run.fetch("servers") - [RAIHA]).sort
    clients = [RAIHA] + (server_run.fetch("clients") - [RAIHA]).sort
    tests = server_run.fetch("tests").merge(client_run.fetch("tests"))
    ran = cells(server_run).merge(cells(client_run))
    results = clients.product(servers).map do |client, server|
      by_abbr = (ran[[server, client]] || []).to_h { [_1["abbr"], _1] }
      tests.map { |abbr, test| by_abbr.fetch(abbr) { { "abbr" => abbr, "name" => test["name"], "result" => nil } } }
    end
    {
      "start_time" => [server_run, client_run].map { _1.fetch("start_time") }.min,
      "end_time" => [server_run, client_run].map { _1.fetch("end_time") }.max,
      "log_dir" => "logs",
      "servers" => servers,
      "clients" => clients,
      "urls" => server_run.fetch("urls").merge(client_run.fetch("urls")),
      "tests" => tests,
      "quic_version" => server_run.fetch("quic_version"),
      "results" => results,
      "measurements" => results.map { [] }
    }
  end

  # The table of the result in Markdown: a row for each pair with raiha, a
  # column for each test.
  def summary(result)
    tests = result.fetch("tests")
    rows = cells(result).filter_map do |(server, client), ran|
      next unless [server, client].include?(RAIHA)
      by_abbr = ran.to_h { [_1["abbr"], _1["result"]] }
      "| #{server} | #{client} | #{tests.keys.map { mark(by_abbr[_1]) }.join(" | ")} |"
    end
    [
      "| server | client | #{tests.keys.join(" | ")} |",
      "| --- | --- | #{tests.keys.map { "---" }.join(" | ")} |",
      *rows,
      "",
      "✓ succeeded, ✗ failed, ? unsupported, — not run. #{tests.map { |abbr, test| "#{abbr}: #{test["name"]}" }.join(", ")}"
    ].join("\n")
  end

  # The mark of a test's result; one the runner did not have before, as
  # it is.
  def mark(result)
    return "—" if result.nil?
    MARKS.fetch(result, result.to_s)
  end

  def main(args)
    command, *rest = args
    case command
    when "peers"
      implementations, role, *names = rest
      puts peers(implementations, role, names).join(",")
    when "merge"
      server_path, client_path, out = rest
      File.write(out, JSON.generate(merge(JSON.parse(File.read(server_path)), JSON.parse(File.read(client_path)))))
    when "summary"
      puts summary(JSON.parse(File.read(rest.fetch(0))))
    else
      abort "unknown command: #{command}"
    end
  end
end

InteropResults.main(ARGV) if $PROGRAM_NAME == __FILE__

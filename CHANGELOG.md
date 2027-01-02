# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `Raiha::Runtime::HTTP3::Request#connection`, the handle of the connection a request came on, the same for each request of it: a random `key`, `info` (ALPN, QUIC version, cipher suite and the peer's address), `flush_qlog` to write the connection's qlog so far, and `qlog_path` ([#20](https://github.com/unasuke/raiha/pull/20))
- `env["raiha.connection"]` in `Raiha::Runtime::Rack`, the same handle ([#20](https://github.com/unasuke/raiha/pull/20))
- `Raiha::QUIC::Qlog::Budget#refund`, to give back what traces spent ([#23](https://github.com/unasuke/raiha/pull/23))
- The post-quantum hybrid key exchange X25519MLKEM768 (RFC 10024), over TCP and QUIC, with OpenSSL 3.5 or later and the `openssl` gem 4.1 or later ([#32](https://github.com/unasuke/raiha/pull/32))
- `key_share_groups:` of `Raiha::TLS::Config`, the groups a client sends a key share for ([#32](https://github.com/unasuke/raiha/pull/32))
- `:group` in the `info` of a connection of `Raiha::Runtime::HTTP3::Server`, the key exchange group it uses ([#32](https://github.com/unasuke/raiha/pull/32))
- `Raiha::TLS::KeyExchange::Failure`, for a key exchange provider to raise when it fails itself: the handshake ends with an `internal_error` alert, and the tracer and qlog are told why ([#32](https://github.com/unasuke/raiha/pull/32))

### Changed

- The paths of qlog files are absolute: a relative `qlog_dir` is taken of the working directory when the server or client is made ([#20](https://github.com/unasuke/raiha/pull/20))
- A server's qlog file is named by 16 random hex digits the server picks, as `<hex>_server.sqlog`, instead of the Destination Connection ID the client first chose, which a client could send again to write into an earlier connection's qlog ([#21](https://github.com/unasuke/raiha/pull/21))
- The qlog budget of a Ractor is given back as the files of its traces go: at once for a file the rotation deletes, and when a trace next begins, at most once a second, for one deleted by something else ([#23](https://github.com/unasuke/raiha/pull/23))
- `groups` starts with `X25519MLKEM768` by default, where OpenSSL has ML-KEM, and a client then sends key shares for it and for `x25519`. The ClientHello is about 1.2 KB longer and takes at least two datagrams over QUIC; give `groups: %i[x25519 secp256r1 secp384r1]` for the classical groups alone ([#32](https://github.com/unasuke/raiha/pull/32))
- A key exchange provider of your own that has no X25519MLKEM768 needs `groups:` as well, as it has to support all of them ([#32](https://github.com/unasuke/raiha/pull/32))
- A server asks with a HelloRetryRequest for a hybrid group it prefers, when the client offers it without a key share ([#32](https://github.com/unasuke/raiha/pull/32))
- A server sends `supported_groups` in EncryptedExtensions when it prefers another group to the one of the connection ([#32](https://github.com/unasuke/raiha/pull/32))

### Fixed

- A qlog file that cannot be written, as on a full disk, no longer stops the server or client: its trace is dropped ([#20](https://github.com/unasuke/raiha/pull/20))
- A qlog trace is no longer appended to a file that already exists under its name: the trace is dropped ([#21](https://github.com/unasuke/raiha/pull/21))
- The qlog rotation no longer counts files deleted by something else, nor what a dropped trace could not write ([#23](https://github.com/unasuke/raiha/pull/23))
- A server no longer stops using ECN on a connection whose ClientHello took more than one Initial packet ([#32](https://github.com/unasuke/raiha/pull/32))
- The ACKs a server sends before the whole ClientHello has come are in its qlog, as `quic:packet_sent`, and in `packets_sent` and `bytes_sent` of `Raiha::QUIC::Connection#stats` ([#32](https://github.com/unasuke/raiha/pull/32))

## [0.2.0] - 2026-12-03

### Added

- QUIC version 1 (RFC 9000, RFC 9001, RFC 9002): streams, DATAGRAM frames (RFC 9221), 0-RTT and resumption, Retry, connection migration and preferred addresses, path MTU discovery, ECN, NewReno and CUBIC
- QUIC version 2 (RFC 9369) and version negotiation (RFC 9368), compatible and incompatible: a client starts in version 2 and falls back to version 1, and a server can roll a version out in steps with `offered_versions` and `deployed_versions` ([#11](https://github.com/unasuke/raiha/pull/11))
- HTTP/3 (RFC 9114) with QPACK (RFC 9204) and extensible priorities (RFC 9218)
- TLS 1.3, for QUIC and over TCP
- A sans-I/O core: the protocols do no I/O, and you drive them from your own socket loop
- `Raiha::Runtime`, a runtime that serves and connects over UDP sockets under a Fiber scheduler, with Ractor workers (`Raiha::Runtime::Workers`), a Rack 3 adapter (`Raiha::Runtime::Rack`) and qlog
- `Raiha::Runtime::Threaded`, a runtime on threads that needs no Fiber scheduler
- RBS signatures under `sig/`
- Documentation under `docs/` and examples under `examples/`

### Changed

- Require Ruby 4.0 or later and the `openssl` gem 4.0 or later
- License under the Apache License 2.0

## [0.1.0] - 2021-08-04

### Added

- The skeleton of the gem, with nothing implemented

[0.2.0]: https://github.com/unasuke/raiha/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/unasuke/raiha/releases/tag/v0.1.0

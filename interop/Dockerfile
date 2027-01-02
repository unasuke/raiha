# quic-interop-runner endpoint image for raiha.
#
# The image provides a small Ruby script (raiha-interop) that the
# runner invokes via run_endpoint.sh. ROLE / TESTCASE_* / CERTS /
# WAITFORSERVER / WWW / DOWNLOADS / QLOGDIR / SSLKEYLOGFILE come in
# as environment variables; raiha-interop reads them and either
# binds a UDP server or runs a one-shot client.
#
# The image runs raiha with hq-interop, or HTTP/3
# for http3. Built with --build-arg RAIHA_STARTUP=rapid_start, its paths
# start with Rapid Start.
#
# raiha-interop runs without bundler, so the gems of Gemfile.lock have to be
# where RubyGems looks, in the GEM_HOME of the ruby image. Bundler installs
# there as long as BUNDLE_PATH is not set; with it, the openssl gem that
# comes with Ruby would be used instead, which has no ML-KEM.
#
# iproute2 and ethtool set up the routes through the ns-3 simulator and
# turn the checksum offload off (run_endpoint.sh).

FROM ruby:4.0-slim AS builder
ENV LANG=C.UTF-8
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      build-essential libssl-dev pkg-config git \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY Gemfile Gemfile.lock raiha.gemspec ./
COPY lib ./lib
RUN bundle config set --local without 'development test' \
 && bundle install

FROM ruby:4.0-slim
ARG RAIHA_STARTUP=
ENV LANG=C.UTF-8 RAIHA_STARTUP=$RAIHA_STARTUP
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      libssl3 ca-certificates iproute2 ethtool tcpdump \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY --from=builder /usr/local/bundle /usr/local/bundle
COPY lib ./lib
COPY interop ./interop
RUN chmod +x /app/interop/run_endpoint.sh /app/interop/bin/raiha-interop

ENV PATH=/app/interop/bin:$PATH \
    RUBYOPT="-W0"

ENTRYPOINT ["/app/interop/run_endpoint.sh"]

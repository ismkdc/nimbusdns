# =============================================================================
# NimbusDNS -- Distroless multi-stage build
# =============================================================================
FROM docker.io/rust:1-trixie AS builder
RUN apt-get update && apt-get install -y --no-install-recommends \
    pkg-config libsqlite3-dev libssl-dev ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY . .
RUN cargo build --locked --release --bin nimbusdns

FROM gcr.io/distroless/cc-debian13
COPY --from=builder /etc/ssl/certs /etc/ssl/certs
COPY --from=builder /app/target/release/nimbusdns /usr/bin/nimbusdns
# No config in the image: it would hide a nimbus.toml that a user has mounted.
ENV NIMBUS_database_gravity_db=/var/lib/nimbusdns/gravity.db

EXPOSE 53/udp 53/tcp 80/tcp 67/udp
ENTRYPOINT ["/usr/bin/nimbusdns"]
CMD ["-f"]

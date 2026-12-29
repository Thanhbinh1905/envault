FROM rust:1-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates/ crates/
RUN cargo build --locked --release --package envault-server

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/* \
    && install -d -m 0700 -o 10001 -g 10001 /data \
    && install -d -m 0755 -o 10001 -g 10001 /run/envault
COPY --from=build /src/target/release/envault-server /usr/local/bin/envault-server
USER 10001:10001
ENTRYPOINT ["/usr/local/bin/envault-server"]

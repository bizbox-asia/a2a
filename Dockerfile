# syntax=docker/dockerfile:1
# a2a node image: single Rust binary on a slim Debian runtime.
FROM rust:1.100-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY README.md LICENSE ./
RUN cargo build --release --locked

FROM debian:bookworm-slim AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/a2a /usr/local/bin/a2a
RUN useradd --system --uid 10001 --create-home mesh
USER mesh
WORKDIR /home/mesh
# Default HTTP listener for `serve`; Iroh-only mode needs no inbound port.
EXPOSE 9101
ENTRYPOINT ["a2a"]
CMD ["--help"]

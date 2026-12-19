# syntax=docker/dockerfile:1
FROM rust:1-bookworm AS build
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl && rm -rf /var/lib/apt/lists/* \
 && curl -fsSL https://deb.nodesource.com/setup_22.x | bash - && apt-get install -y --no-install-recommends nodejs \
 && rustup target add wasm32-unknown-unknown \
 && curl -sSf https://rustwasm.github.io/wasm-pack/installer/init.sh | sh
WORKDIR /src
# wasm-pack's downloaded wasm-bindgen does not run on every platform: build the exact locked version.
# (Copying only the lockfile first keeps this slow step cached across source changes.)
COPY Cargo.lock ./
RUN cargo install wasm-bindgen-cli --locked --version "$(grep -A1 'name = "wasm-bindgen"$' Cargo.lock | grep version | cut -d'"' -f2)"
COPY . .
RUN cd web && npm ci && npm run wasm:ci && npx vite build
# One binary: the web UI is compiled in, so the UI and server always match.
RUN cargo build --release --features embed-web -p compendium-server

FROM debian:bookworm-slim
RUN useradd --system --uid 10001 --home /data compendium && mkdir /data && chown compendium /data
COPY --from=build /src/target/release/compendium-server /usr/local/bin/compendium-server
USER compendium
ENV COMPENDIUM_DATA_DIR=/data COMPENDIUM_BIND=0.0.0.0:8080
VOLUME /data
EXPOSE 8080
HEALTHCHECK CMD ["/usr/local/bin/compendium-server", "--healthcheck"]
ENTRYPOINT ["/usr/local/bin/compendium-server"]

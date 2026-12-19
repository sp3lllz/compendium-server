# syntax=docker/dockerfile:1
FROM rust:1-bookworm AS build
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl && rm -rf /var/lib/apt/lists/* \
 && curl -fsSL https://deb.nodesource.com/setup_22.x | bash - && apt-get install -y --no-install-recommends nodejs \
 && rustup target add wasm32-unknown-unknown \
 && curl -sSf https://rustwasm.github.io/wasm-pack/installer/init.sh | sh
WORKDIR /src
COPY . .
RUN cargo build --release -p compendium-server
RUN cd web && npm ci && npm run build

FROM debian:bookworm-slim
RUN useradd --system --uid 10001 --home /data compendium && mkdir /data && chown compendium /data
COPY --from=build /src/target/release/compendium-server /usr/local/bin/compendium-server
COPY --from=build /src/web/dist /app/web
USER compendium
ENV COMPENDIUM_DATA_DIR=/data COMPENDIUM_BIND=0.0.0.0:8080 COMPENDIUM_WEB_DIR=/app/web
VOLUME /data
EXPOSE 8080
HEALTHCHECK CMD ["/usr/local/bin/compendium-server", "--healthcheck"]
ENTRYPOINT ["/usr/local/bin/compendium-server"]

# syntax=docker/dockerfile:1
FROM rust:1-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release -p compendium-server

FROM debian:bookworm-slim
RUN useradd --system --uid 10001 --home /data compendium && mkdir /data && chown compendium /data
COPY --from=build /src/target/release/compendium-server /usr/local/bin/compendium-server
USER compendium
ENV COMPENDIUM_DATA_DIR=/data COMPENDIUM_BIND=0.0.0.0:8080
VOLUME /data
EXPOSE 8080
HEALTHCHECK CMD ["/usr/local/bin/compendium-server", "--healthcheck"]
ENTRYPOINT ["/usr/local/bin/compendium-server"]

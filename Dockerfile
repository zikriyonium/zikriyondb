FROM rust:1-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release --workspace

FROM debian:bookworm-slim
RUN useradd --system --create-home --home-dir /data zikriyon
COPY --from=build /src/target/release/zikriyon /src/target/release/zikriyon-relay /usr/local/bin/
COPY LICENSE NOTICE /usr/share/doc/zikriyon/
USER zikriyon
WORKDIR /data
VOLUME /data
EXPOSE 7860
ENTRYPOINT ["zikriyon"]
CMD ["serve", "--config", "/data/zikriyon.json"]
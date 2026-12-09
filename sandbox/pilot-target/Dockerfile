# Minimal multi-stage Rust QA target image for Stage 11 microVM verification tests.
FROM rust:1.85-slim-bookworm AS builder
WORKDIR /build
COPY main.rs /build/main.rs
RUN rustc -O /build/main.rs -o /build/pilot-target

FROM debian:bookworm-slim
RUN useradd --create-home --uid 10001 --shell /bin/sh sandbox
COPY --from=builder /build/pilot-target /usr/local/bin/pilot-target
USER sandbox
WORKDIR /home/sandbox/work
ENTRYPOINT ["/usr/local/bin/pilot-target"]

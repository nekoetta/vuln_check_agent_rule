# Minimal non-root sandbox image for Phase D0 isolation verification
# and Stage 11 dynamic verification targets.
FROM debian:bookworm-slim

# Keep installed packages minimal to reduce guest attack surface.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Run as an unprivileged user inside the microVM guest as defense in depth.
RUN useradd --create-home --uid 10001 --shell /bin/sh sandbox
USER sandbox
WORKDIR /home/sandbox/work

# Default diagnostic command prints guest kernel and user identity.
CMD ["sh", "-c", "uname -r && id"]

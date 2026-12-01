# Lab for thetustrat E2E tests (`cargo test -- --ignored`) and artifact roundtrips.
# Authorized lab use only. Kali last-release keeps apt versions stable enough for
# a pinned lab; doctor reports the exact msfvenom version inside the container.
FROM kalilinux/kali-last-release

ENV DEBIAN_FRONTEND=noninteractive RUSTUP_HOME=/usr/local/rustup CARGO_HOME=/usr/local/cargo
ENV PATH="/usr/local/cargo/bin:$PATH" THETUSTRAT_HOME=/thetustrat-home

RUN apt-get update && apt-get install -y --no-install-recommends \
    metasploit-framework \
    mingw-w64 \
    apktool \
    default-jre-headless \
    android-sdk-build-tools \
    build-essential \
    ca-certificates \
    curl \
    git \
    python3 \
    unzip \
    zipalign \
  && rm -rf /var/lib/apt/lists/*

# Pinned Rust toolchain for reproducible lab builds; matches rust-toolchain.toml in repo root when present.
ARG RUST_VERSION=1.90.0
RUN curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain "${RUST_VERSION}" \
  && rustup component add clippy rustfmt

RUN mkdir -p /thetustrat-home /work && chmod 777 /thetustrat-home
VOLUME /thetustrat-home
WORKDIR /work

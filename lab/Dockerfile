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
    openjdk-17-jdk-headless \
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

# Non-root lab user: the build/test process must never run as root, and nothing is 777.
# CARGO_HOME/RUSTUP_HOME are chowned so cargo and rustup keep working without sudo.
ARG LAB_USER=lab
RUN useradd --create-home --uid 1000 --shell /bin/bash "${LAB_USER}" \
  && mkdir -p /thetustrat-home /work \
  && chown -R "${LAB_USER}:${LAB_USER}" /thetustrat-home /work /usr/local/cargo /usr/local/rustup
VOLUME /thetustrat-home
WORKDIR /work
USER ${LAB_USER}

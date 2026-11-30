FROM rust:bookworm

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    file \
    git \
    jq \
    libayatana-appindicator3-dev \
    libgtk-3-dev \
    librsvg2-dev \
    libwebkit2gtk-4.1-dev \
    musl-tools \
    nodejs \
    patchelf \
    pkg-config \
    rpm \
    xz-utils \
 && rm -rf /var/lib/apt/lists/*

RUN rustup target add x86_64-unknown-linux-musl \
 && cargo install tauri-cli --version '^2.0' --locked

RUN rustc --version \
 && cargo --version \
 && cargo tauri --version \
 && node --version \
 && jq --version

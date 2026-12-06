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
    python3 \
    rpm \
    xz-utils \
 && rm -rf /var/lib/apt/lists/*

RUN rustup target add x86_64-unknown-linux-musl \
 && cargo install tauri-cli --version '^2.0' --locked

# rust-toolchain.toml asks for `stable`; make that exact rustup toolchain and
# its musl target exist too, or the first job downloads a fresh stable toolchain
# without musl and the CLI sidecar silently degrades to glibc.
RUN rustup toolchain install stable --profile minimal \
 && rustup target add --toolchain stable x86_64-unknown-linux-musl \
 && rustup default stable

RUN rustc --version \
 && cargo --version \
 && cargo tauri --version \
 && node --version \
 && jq --version

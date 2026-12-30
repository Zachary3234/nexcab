FROM node:24-bookworm-slim@sha256:c86ecead9e55a5210ac1727de38a4ca840bf03dcaf34dc9749addbf383b1920c AS node
FROM ubuntu:24.04@sha256:68ee22004a9109b44973313b02ff7b1de250f1de0f5ecb628d73f579aaff33ac

ARG PIP_INDEX_URL=https://pypi.tuna.tsinghua.edu.cn/simple
ENV PIP_INDEX_URL=${PIP_INDEX_URL} PATH="/usr/lib/llvm-18/bin:${PATH}"
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/npm
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates curl git tar xz-utils cmake=3.28.3-1build7 \
        build-essential=12.10ubuntu1 libssl-dev pkg-config \
        clang-18=1:18.1.3-1ubuntu1 lld-18=1:18.1.3-1ubuntu1 llvm-18=1:18.1.3-1ubuntu1 \
    && rm -rf /var/lib/apt/lists/*

# These LLVM drivers select CL, LINK and LIB compatibility from argv[0].
RUN set -eu; \
    ln -s ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm; \
    command -v clang-cl || ln -s "$(command -v clang)" /usr/local/bin/clang-cl; \
    command -v lld-link || ln -s "$(command -v lld)" /usr/local/bin/lld-link; \
    command -v llvm-lib || ln -s "$(command -v llvm-ar)" /usr/local/bin/llvm-lib; \
    node --version; npm --version; clang-cl --version; lld-link --version; llvm-readobj --version

# SHA-256 values from https://static.rust-lang.org/dist/channel-rust-1.100.0.toml.
# Microsoft components are private runtime inputs, never image layers.
RUN set -eu; cd /tmp; \
    install_component() { \
        curl -fsSLO "https://static.rust-lang.org/dist/2026-11-12/$1.tar.xz"; \
        echo "$2  $1.tar.xz" | sha256sum -c -; \
        tar -xf "$1.tar.xz"; \
        "$1/install.sh" --prefix=/usr/local --disable-ldconfig; \
        rm -rf "$1" "$1.tar.xz"; \
    }; \
    install_component rustc-1.100.0-x86_64-unknown-linux-gnu f1d0b1dec81dab6f523cd098507763487b0d4bd7fd2c87582f154128719be03b; \
    install_component cargo-1.100.0-x86_64-unknown-linux-gnu 7e29ce07d7c6e92d1826870575ba27d57fff6cb3e754aa57d99099cb88fab35d; \
    install_component rust-std-1.100.0-x86_64-unknown-linux-gnu 4591b6486594ded52ecd6135db95bf9355bbd3ca7a380888b141528bbcf9a5d4; \
    install_component rust-std-1.100.0-x86_64-pc-windows-msvc 24ad2f28791e08a573b9c7df5efa3ace884eecd1fa7e7f5b62c65f4b49bb4532

RUN CARGO_HOME=/tmp/cargo cargo install --root /usr/local --locked --version '=0.23.1' cargo-xwin \
    && rm -rf /tmp/cargo && cargo xwin --version
RUN cargo xwin cache xwin --help >/dev/null
COPY --chmod=644 scripts/build/docker/entry.js scripts/build/docker/dependencies.js /opt/
ENTRYPOINT ["node", "/opt/entry.js", "windows-xwin"]

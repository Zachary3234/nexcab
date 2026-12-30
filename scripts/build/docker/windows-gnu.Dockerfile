FROM node:24-bookworm-slim@sha256:c86ecead9e55a5210ac1727de38a4ca840bf03dcaf34dc9749addbf383b1920c AS node
FROM rust:1.100.0-slim-trixie@sha256:24516ae4487ab804e3db145c93f7240e58e225587ab9b7c62ea31a218727bf67

ARG PIP_INDEX_URL=https://pypi.tuna.tsinghua.edu.cn/simple
ENV PIP_INDEX_URL=${PIP_INDEX_URL} PATH="/usr/lib/llvm-19/bin:${PATH}"
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/npm
RUN sed -i 's|http://deb.debian.org|https://deb.debian.org|g' /etc/apt/sources.list.d/debian.sources \
    && apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl git tar xz-utils cmake make pkg-config llvm-19=1:19.1.7-3+b1 \
    gcc-mingw-w64-x86-64-posix=14.2.0-19+27+b1 g++-mingw-w64-x86-64-posix=14.2.0-19+27+b1 \
    mingw-w64-x86-64-dev=12.0.0-5 binutils-mingw-w64-x86-64=2.44-3+12+b1 \
    && rm -rf /var/lib/apt/lists/* \
    && ln -s ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm

# Verify the target standard library against the pinned Rust release manifest.
RUN set -eu; cd /tmp; \
    component=rust-std-1.100.0-x86_64-pc-windows-gnu; \
    curl -fsSL --retry 3 "https://static.rust-lang.org/dist/2026-11-12/$component.tar.xz" -o "$component.tar.xz"; \
    echo "f96259e34f86f270d75944cfd870b40003c9601678269a2751708e5a0000ab06  $component.tar.xz" | sha256sum -c -; \
    tar -xf "$component.tar.xz"; \
    "$component/install.sh" --prefix="$(rustc --print sysroot)" --disable-ldconfig; \
    rm -rf "$component" "$component.tar.xz"; \
    rustc -V; cargo -V; x86_64-w64-mingw32-gcc -dumpfullversion; \
    x86_64-w64-mingw32-ld --version; node -v; npm -v; llvm-readobj --version

ENV CC_x86_64_pc_windows_gnu=x86_64-w64-mingw32-gcc \
    CXX_x86_64_pc_windows_gnu=x86_64-w64-mingw32-g++ \
    AR_x86_64_pc_windows_gnu=x86_64-w64-mingw32-ar \
    CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc
COPY --chmod=644 scripts/build/docker/entry.js scripts/build/docker/dependencies.js /opt/
ENTRYPOINT ["node", "/opt/entry.js", "windows-gnu"]

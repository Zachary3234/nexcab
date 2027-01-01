FROM rust:1.100-alpine@sha256:1906bb6dd3d6de828a5b0707f06fb35c1f1de4e79c3bceb0193df54e7caa6d32 AS build-base

ARG PIP_INDEX_URL=https://pypi.tuna.tsinghua.edu.cn/simple
ENV PIP_INDEX_URL=${PIP_INDEX_URL} RUSTUP_TOOLCHAIN=1.100.1

RUN apk add --no-cache nodejs=26.15.1-r0 npm=12.2.3-r0 git=2.56.1-r0 \
        cmake=4.3.4-r0 make=4.4.1-r4 g++=15.2.0-r9 tar=1.35-r5 \
    && test "$(rustup show active-toolchain | cut -d ' ' -f 1)" = 1.100.1-x86_64-unknown-linux-musl \
    && mkdir -p /runtime/rust-link \
    && ln -s "$(rustc --print sysroot)/lib/rustlib/x86_64-unknown-linux-musl/lib/self-contained/libunwind.a" /runtime/rust-link/ \
    && printf '%s  %s\n' \
        35ca98213a94cd3cb48d303ddfc6a784692fdcfc6c4eddf9823e7983f2b01cc8 /usr/lib/libc.a \
        18ad5e6b1b383da0f07b64e94f68f20021412490d38835e99268569a03c7f449 /runtime/rust-link/libunwind.a | sha256sum -c -

# Use Alpine's libc and GCC startup objects with the Rust static unwinder.
ENV RUSTFLAGS="-Clink-self-contained=no -Lnative=/runtime/rust-link"
COPY --chmod=644 scripts/build/docker/entry.js scripts/build/docker/dependencies.js /opt/
ENTRYPOINT ["node", "/opt/entry.js", "linux-musl"]

FROM build-base AS local-verification
RUN apk add --no-cache bash coreutils findutils util-linux \
    && rustup component add --toolchain "$RUSTUP_TOOLCHAIN" rustfmt clippy \
    && cargo fmt --version && cargo clippy --version

FROM build-base AS binaries

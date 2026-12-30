FROM node:24-bookworm-slim@sha256:c86ecead9e55a5210ac1727de38a4ca840bf03dcaf34dc9749addbf383b1920c AS node
FROM ubuntu:24.04@sha256:68ee22004a9109b44973313b02ff7b1de250f1de0f5ecb628d73f579aaff33ac AS inspection-tools

RUN apt-get update && apt-get install -y --no-install-recommends llvm-18=1:18.1.3-1ubuntu1 \
    && rm -rf /var/lib/apt/lists/*

FROM ubuntu:24.04@sha256:68ee22004a9109b44973313b02ff7b1de250f1de0f5ecb628d73f579aaff33ac

ARG PIP_INDEX_URL=https://pypi.tuna.tsinghua.edu.cn/simple
ENV PIP_INDEX_URL=${PIP_INDEX_URL}

COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=inspection-tools /usr/lib/llvm-18/bin/llvm-readobj /usr/local/bin/llvm-readobj
RUN apt-get update && apt-get install -y --no-install-recommends binutils libllvm18=1:18.1.3-1ubuntu1 \
    && rm -rf /var/lib/apt/lists/* \
    && node --version && readelf --version && llvm-readobj --version

ENTRYPOINT ["node"]

ARG BUILD_IMAGE=golang:1.24.6-alpine@sha256:c8c5f95d64aa79b6547f3b626eb84b16a7ce18a139e3e9ca19a8c078b85ba80d
ARG RUNTIME_IMAGE=alibaba-cloud-linux-4-registry.cn-hangzhou.cr.aliyuncs.com/alinux4/alinux4:4.0.7.1@sha256:a22244642401fda36e13d792981b461a784c8c98e5d9ca6a6379de89868e2a8b

FROM --platform=$BUILDPLATFORM ${BUILD_IMAGE} AS builder

RUN apk add --no-cache make git

WORKDIR /src
COPY . .

ARG SDK_DIR=.
ARG TARGETOS
ARG TARGETARCH
ARG GOPROXY
ARG SOURCE_DATE_EPOCH=0

RUN make -C "$SDK_DIR" proxies \
    BIN_DIR=/out \
    GOOS="$TARGETOS" \
    GOARCH="$TARGETARCH"

FROM ${RUNTIME_IMAGE} AS cmaas-api-proxy

COPY --from=builder /out/ /usr/local/bin/

RUN useradd --system --uid 1000 --create-home appuser

USER appuser
WORKDIR /home/appuser
EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/cmaas-api-proxy", "--listen", "127.0.0.1:8080", "--no-prompt-in-transparency-report"]

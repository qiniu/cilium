# SPDX-License-Identifier: Apache-2.0
# Copyright Authors of Cilium
# Build from repository root: docker build -f contrib/vip-qos/Dockerfile -t vipq/controller:local .
FROM golang:1.25-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY vendor ./vendor
COPY contrib/vip-qos ./contrib/vip-qos
RUN CGO_ENABLED=0 go build -mod=vendor -trimpath -o /vip-qos ./contrib/vip-qos

FROM alpine:3.22
RUN apk add --no-cache nftables
COPY --from=build /vip-qos /usr/local/bin/vip-qos
ENTRYPOINT ["/usr/local/bin/vip-qos"]

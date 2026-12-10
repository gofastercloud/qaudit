# Multi-stage Dockerfile for the Multi-Protocol PQC Test Lab.
# Builds static pure-Go binaries for both the lab target simulator (qaudit-lab)
# and the scanner CLI (qaudit).

FROM golang:1.27.5-alpine AS builder

WORKDIR /src

ENV CGO_ENABLED=0 \
    GOPROXY=https://proxy.golang.org

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN go build -trimpath -ldflags="-s -w" -o /out/qaudit-lab ./lab/cmd/qaudit-lab && \
    go build -trimpath -ldflags="-s -w" -o /out/qaudit ./cmd/qaudit

# Minimal scratch image for the multi-protocol lab target simulator.
FROM scratch AS lab

COPY --from=builder /out/qaudit-lab /qaudit-lab

ENTRYPOINT ["/qaudit-lab"]

# Minimal scratch image for running qaudit scans directly inside the lab subnet.
FROM scratch AS scanner

COPY --from=builder /out/qaudit /qaudit

ENTRYPOINT ["/qaudit"]

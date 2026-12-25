FROM golang:1.26-alpine AS build
ARG VERSION=dev
ARG COMMIT=none
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath \
    -ldflags "-s -w -X github.com/TyrusRC/vigil/cmd/vigil/cmd.version=${VERSION} -X github.com/TyrusRC/vigil/cmd/vigil/cmd.commit=${COMMIT}" \
    -o /vigil ./cmd/vigil

# OWASP ZAP is part of every scan and runs on Java. This is Alpine with a JRE;
# the digest is that of 21-jre-alpine (amd64 and arm64) on 2026-12-25.
FROM eclipse-temurin:21-jre-alpine@sha256:5d7689f47d670aca766b9503a70bccc2d73b4eb9221ae8f714ae958313c4ce70
RUN apk add --no-cache ca-certificates
RUN adduser -D -u 1001 vigil
COPY --from=build /vigil /usr/local/bin/vigil
# Downloads the pinned release and fails unless its SHA-256 is the one in vigil.
ENV VIGIL_ZAP_DIR=/opt/zap
RUN vigil tools install zap --dir /opt/zap
USER vigil
ENTRYPOINT ["/usr/local/bin/vigil"]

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

FROM alpine:3.20
RUN apk add --no-cache ca-certificates
RUN adduser -D -u 1001 vigil
COPY --from=build /vigil /usr/local/bin/vigil
USER vigil
ENTRYPOINT ["/usr/local/bin/vigil"]

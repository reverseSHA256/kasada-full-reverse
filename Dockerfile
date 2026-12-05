# solve-api in a container: the API (api/) plus the VM child binary it runs.
# Build from the repo root:  docker compose up -d --build
FROM golang:1.27-alpine AS build
WORKDIR /src
ENV CGO_ENABLED=0
COPY go.mod go.sum ./
COPY api/go.mod api/go.sum api/
RUN go mod download && cd api && go mod download
COPY vm vm
COPY cmd/kasada cmd/kasada
COPY api api
RUN go build -trimpath -ldflags='-s -w' -o /out/kasada ./cmd/kasada \
 && cd api && go build -trimpath -ldflags='-s -w' -o /out/api/solve-api .

FROM alpine:3.22
RUN apk add --no-cache ca-certificates tzdata && adduser -D -u 10001 app
WORKDIR /app/api
COPY --from=build /out/kasada /app/kasada
COPY --from=build /out/api/solve-api /app/api/solve-api
COPY config/sso.json config/twitch.json /app/config/
USER app
ENV API_ADDR=0.0.0.0:8088 KASADA_BIN=/app/kasada CT_CONFIG=/app/config/sso.json TMPDIR=/tmp
EXPOSE 8088
HEALTHCHECK --interval=30s --timeout=3s CMD wget -qO- http://127.0.0.1:8088/health || exit 1
ENTRYPOINT ["/app/api/solve-api"]

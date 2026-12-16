FROM golang:1.27.5-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY cmd ./cmd
COPY README.md ./
COPY internal/contract ./internal/contract
COPY internal/control ./internal/control
COPY internal/tunnel ./internal/tunnel
COPY internal/web ./internal/web
RUN apk add --no-cache zip ca-certificates && go mod download && \
    mkdir -p /volume-root/app/data /downloads notices/Go notices/frp && \
    ln -s app/data /volume-root/data && \
    cp /usr/local/go/LICENSE notices/Go/ && \
    cp "$(go env GOPATH)"/pkg/mod/github.com/fatedier/frp@*/LICENSE notices/frp/ && \
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /portal ./cmd/portal && \
    CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o LinkPort-windows-amd64.exe ./cmd/desk && \
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o LinkPort-linux-amd64 ./cmd/desk && \
    zip -qr /downloads/LinkPort-windows-amd64.zip LinkPort-windows-amd64.exe README.md notices && \
    zip -qr /downloads/LinkPort-linux-amd64.zip LinkPort-linux-amd64 README.md notices

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /portal /portal
COPY --from=build /downloads /downloads
COPY --from=build /volume-root/ /
USER 65532:65532
ENV PORT=3000 LINKPORT_DATA=/app/data LINKPORT_DOMAIN_PREFIX=lp-
EXPOSE 3000
ENTRYPOINT ["/portal"]

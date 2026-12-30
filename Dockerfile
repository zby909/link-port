FROM golang:1.27.5-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY cmd ./cmd
COPY README.md LICENSE ./
COPY assets/banner.svg ./assets/banner.svg
COPY assets/preview.svg ./assets/preview.svg
COPY internal/contract ./internal/contract
COPY internal/control ./internal/control
COPY internal/credential ./internal/credential
COPY internal/desktop ./internal/desktop
COPY internal/tunnel ./internal/tunnel
COPY internal/web ./internal/web
RUN set -eu; \
    apk add --no-cache zip unzip ca-certificates; \
    go mod download; \
    mkdir -p /volume-root/app/data /downloads notices/Go notices/frp; \
    ln -s app/data /volume-root/data; \
    chown -R 65532:65532 /volume-root/app/data; \
    cp /usr/local/go/LICENSE notices/Go/; \
    cp "$(go env GOPATH)"/pkg/mod/github.com/fatedier/frp@*/LICENSE notices/frp/; \
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /portal ./cmd/portal; \
    CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w -H=windowsgui" -o LinkPort-windows-amd64.exe ./cmd/desk; \
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o LinkPort-linux-amd64 ./cmd/desk; \
    CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o LinkPort-darwin-arm64 ./cmd/desk; \
    CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o LinkPort-darwin-amd64 ./cmd/desk; \
    chmod 0755 LinkPort-linux-amd64 LinkPort-darwin-arm64 LinkPort-darwin-amd64; \
    sha256sum LinkPort-windows-amd64.exe LinkPort-linux-amd64 LinkPort-darwin-arm64 LinkPort-darwin-amd64 > SHA256SUMS.txt; \
    zip -qr /downloads/LinkPort-windows-amd64.zip LinkPort-windows-amd64.exe README.md LICENSE assets/banner.svg assets/preview.svg SHA256SUMS.txt notices; \
    zip -qr /downloads/LinkPort-linux-amd64.zip LinkPort-linux-amd64 README.md LICENSE assets/banner.svg assets/preview.svg SHA256SUMS.txt notices; \
    zip -qr /downloads/LinkPort-darwin-arm64.zip LinkPort-darwin-arm64 README.md LICENSE assets/banner.svg assets/preview.svg SHA256SUMS.txt notices; \
    zip -qr /downloads/LinkPort-darwin-amd64.zip LinkPort-darwin-amd64 README.md LICENSE assets/banner.svg assets/preview.svg SHA256SUMS.txt notices; \
    for spec in \
      "LinkPort-windows-amd64.zip:LinkPort-windows-amd64.exe" \
      "LinkPort-linux-amd64.zip:LinkPort-linux-amd64" \
      "LinkPort-darwin-arm64.zip:LinkPort-darwin-arm64" \
      "LinkPort-darwin-amd64.zip:LinkPort-darwin-amd64"; do \
      zfile="${spec%%:*}"; bin="${spec#*:}"; \
      entries="$(unzip -Z1 "/downloads/$zfile")"; \
      for req in "$bin" "README.md" "LICENSE" "assets/banner.svg" "assets/preview.svg" "SHA256SUMS.txt" "notices/Go/LICENSE" "notices/frp/LICENSE"; do \
        printf '%s\n' "$entries" | grep -Fxq "$req" || { echo "Missing $req in $zfile" >&2; exit 1; }; \
      done; \
    done; \
    VER="$(sed -n 's/^const Version = "\([^"]*\)"/\1/p' internal/contract/version.go)"; \
    test -n "$VER"; \
    WIN_SHA="$(sha256sum /downloads/LinkPort-windows-amd64.zip | awk '{print $1}')"; \
    WIN_SIZE="$(stat -c %s /downloads/LinkPort-windows-amd64.zip)"; \
    LIN_SHA="$(sha256sum /downloads/LinkPort-linux-amd64.zip | awk '{print $1}')"; \
    LIN_SIZE="$(stat -c %s /downloads/LinkPort-linux-amd64.zip)"; \
    MAC_ARM_SHA="$(sha256sum /downloads/LinkPort-darwin-arm64.zip | awk '{print $1}')"; \
    MAC_ARM_SIZE="$(stat -c %s /downloads/LinkPort-darwin-arm64.zip)"; \
    MAC_AMD_SHA="$(sha256sum /downloads/LinkPort-darwin-amd64.zip | awk '{print $1}')"; \
    MAC_AMD_SIZE="$(stat -c %s /downloads/LinkPort-darwin-amd64.zip)"; \
    printf '{"version":"%s","assets":{"windows-amd64":{"file":"LinkPort-windows-amd64.zip","binary":"LinkPort-windows-amd64.exe","sha256":"%s","size":%s},"linux-amd64":{"file":"LinkPort-linux-amd64.zip","binary":"LinkPort-linux-amd64","sha256":"%s","size":%s},"darwin-arm64":{"file":"LinkPort-darwin-arm64.zip","binary":"LinkPort-darwin-arm64","sha256":"%s","size":%s},"darwin-amd64":{"file":"LinkPort-darwin-amd64.zip","binary":"LinkPort-darwin-amd64","sha256":"%s","size":%s}}}\n' \
      "$VER" "$WIN_SHA" "$WIN_SIZE" "$LIN_SHA" "$LIN_SIZE" "$MAC_ARM_SHA" "$MAC_ARM_SIZE" "$MAC_AMD_SHA" "$MAC_AMD_SIZE" > /downloads/manifest.json; \
    chown -R 0:0 /portal /downloads; \
    chmod 0755 /portal /downloads; \
    chmod 0644 /downloads/*

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /portal /portal
COPY --from=build /downloads /downloads
COPY --from=build /volume-root/ /
USER 65532:65532
ENV PORT=3000 LINKPORT_DATA=/app/data LINKPORT_DOMAIN_PREFIX=lp-
EXPOSE 3000
ENTRYPOINT ["/portal"]

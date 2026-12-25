#!/usr/bin/env bash
# Native release work for ONE architecture, executed ON that architecture's
# server (netcup-bench = linux/amd64, oracle-quasar = linux/arm64). No QEMU:
# the release workflow pipes this file over SSH and the host builds its own
# bytes.
#
#   native-build.sh build-binary  <version> <sha> <arch>
#   native-build.sh emit-binary   <arch>
#   native-build.sh verify-binary <version> <arch>
#   native-build.sh build-image   <version> <sha> <arch> [<ghcr-owner> [<candidate-base>]]
#   native-build.sh journeys      <version> <arch> <image-ref>
#   native-build.sh admin-acl     <sha> <arch> <image-ref>
#   native-build.sh replay        <version> <arch> <image-ref>
#
# `build-image` with an owner reads the registry token from its first stdin
# line, logs in with a temporary DOCKER_CONFIG (removed on exit) and pushes
# `ghcr.io/eqproxy/eqproxy:<version>-candidate-<arch>`. Without an owner it
# builds the image locally, which is what a dry run exercises.
set -euo pipefail

mode="${1:?mode}"
root=/tmp/eqproxy-native
sudo=sudo
[ "$(id -u)" = "0" ] && sudo=

log() { printf '==> %s\n' "$*" >&2; }
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }

ensure_tree() {
    local sha="$1"
    local tree="$root/tree-$sha"
    mkdir -p "$root"
    if [ ! -d "$tree/.git" ]; then
        rm -rf "$tree"
        log "clone $sha"
        git clone --filter=blob:none --no-checkout https://github.com/EQProxy/EQProxy.git "$tree"
    fi
    log "checkout $sha"
    git -C "$tree" fetch --depth 1 origin "$sha"
    git -C "$tree" checkout -f "$sha"
    printf '%s\n' "$tree"
}

ensure_builder() {
    if ! docker buildx inspect eqrel-native >/dev/null 2>&1; then
        docker buildx create --name eqrel-native --driver docker-container >/dev/null
    fi
    docker buildx use eqrel-native >/dev/null
    docker buildx inspect eqrel-native --bootstrap >/dev/null 2>&1 ||
        docker buildx inspect eqrel-native --bootstrap
}

build_binary() {
    local version="$1" sha="$2" arch="$3"
    local tree out
    tree="$(ensure_tree "$sha")"
    ensure_builder
    out="$root/dist-$arch"
    rm -rf "$out"
    log "native build linux/$arch (binary) on $(uname -m)"
    docker buildx build --platform "linux/$arch" --file "$tree/docker/Dockerfile" \
        --target export --output "type=local,dest=$out" "$tree" >"$root/build-binary-$arch.log" 2>&1 ||
        { tail -30 "$root/build-binary-$arch.log" >&2; fail "buildx export linux/$arch"; }
    test -x "$out/eqproxy" || fail "buildx export produced no eqproxy"
    local got
    got="$("$out/eqproxy" --version)"
    [ "$got" = "eqproxy $version" ] || fail "--version printed '$got'"
    log "binary: $out/eqproxy ($got, sha256 $(sha256sum "$out/eqproxy" | cut -d' ' -f1))"
}

emit_binary() {
    local arch="$1"
    cat "$root/dist-$arch/eqproxy"
}

verify_binary() {
    local version="$1" arch="$2"
    local bin="$root/dist-$arch/eqproxy"
    local work
    work="$(mktemp -d)"
    trap 'rm -rf "${work:-}"' EXIT
    cat >"$work/good.toml" <<'EOF'
schema_version = 1
[listener.web]
listen = "127.0.0.1:0"
mode = "http"
backend = "api"
[backend.api]
server = "127.0.0.1:9"
EOF
    printf '%s' "$(cat "$work/good.toml")" | "$bin" config validate --config /dev/stdin |
        grep -q 'config OK: 1 listener(s), 1 backend(s)' || fail "validate happy path"
    log "validate: OK"
    "$bin" --version | grep -qx "eqproxy $version" || fail "--version"
    log "version: OK"

    cat >"$work/origin.py" <<'PY'
import http.server
import socketserver

BODY = b"native-binary-0101\n"


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", str(len(BODY)))
        self.end_headers()
        self.wfile.write(BODY)

    def log_message(self, *_args):
        pass


with socketserver.TCPServer(("127.0.0.1", 18080), Handler) as server:
    server.serve_forever()
PY
    python3 "$work/origin.py" >"$work/origin.log" 2>&1 &
    local origin=$!
    cat >"$work/live.toml" <<'EOF'
schema_version = 1
[listener.web]
listen = "127.0.0.1:18081"
mode = "http"
backend = "api"
[backend.api]
server = "127.0.0.1:18080"
EOF
    "$bin" run --config "$work/live.toml" >"$work/proxy.log" 2>&1 &
    local proxy=$!
    trap 'kill "${origin:-}" "${proxy:-}" 2>/dev/null || true; rm -rf "${work:-}"' EXIT
    local code="" body="$work/body"
    for _ in $(seq 1 100); do
        code=$(curl -s -o "$body" -w '%{http_code}' http://127.0.0.1:18081/ || true)
        [ "$code" = "200" ] && break
        sleep 0.1
    done
    [ "$code" = "200" ] || { cat "$work/proxy.log" >&2; fail "live traffic HTTP $code"; }
    grep -q 'native-binary-0101' "$body" || fail "live traffic body"
    log "live traffic: HTTP 200 with the origin body"
}

build_image() {
    local version="$1" sha="$2" arch="$3" owner="${4:-}" candidate="${5:-${version}-candidate}"
    local tree
    tree="$(ensure_tree "$sha")"
    ensure_builder
    local ts ref
    ts="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    ref="ghcr.io/eqproxy/eqproxy:${candidate}-${arch}"
    log "native build linux/$arch (image) on $(uname -m)"
    if [ -n "$owner" ]; then
        local token cfg
        # `read` returns 1 at EOF even when it read a token without a trailing
        # newline, and `set -e` would abort before the login. The empty check
        # is the actual contract: no token, no push.
        IFS= read -r token || true
        [ -n "$token" ] || fail "no registry token on stdin"
        cfg="$(mktemp -d)"
        trap 'rm -rf "${cfg:-}"' EXIT
        printf '%s' "$token" | DOCKER_CONFIG="$cfg" docker login ghcr.io -u "$owner" --password-stdin >/dev/null
        DOCKER_CONFIG="$cfg" docker buildx build --platform "linux/$arch" \
            --file "$tree/docker/Dockerfile" --target runtime \
            --build-arg VERSION="$version" --build-arg VCS_REF="$sha" \
            --build-arg BUILD_DATE="$ts" \
            --build-arg SOURCE_URL="https://github.com/EQProxy/EQProxy" \
            --provenance=mode=max --sbom=true \
            --tag "$ref" --push "$tree" >"$root/build-image-$arch.log" 2>&1 ||
            { tail -40 "$root/build-image-$arch.log" >&2; fail "buildx runtime linux/$arch"; }
        local digest
        digest="$(DOCKER_CONFIG="$cfg" docker buildx imagetools inspect --raw "$ref" | sha256sum | cut -d' ' -f1)"
        log "pushed $ref (index bytes sha256:$digest)"
        printf 'DIGEST %s sha256:%s\n' "$arch" "$digest"
    else
        docker buildx build --platform "linux/$arch" \
            --file "$tree/docker/Dockerfile" --target runtime \
            --build-arg VERSION="$version" --build-arg VCS_REF="$sha" \
            --build-arg BUILD_DATE="$ts" \
            --build-arg SOURCE_URL="https://github.com/EQProxy/EQProxy" \
            --tag "eqproxy-native:$version-$arch" --load "$tree" >"$root/build-image-$arch.log" 2>&1 ||
            { tail -40 "$root/build-image-$arch.log" >&2; fail "buildx runtime linux/$arch (dry)"; }
        log "built eqproxy-native:$version-$arch (dry run, not pushed)"
        printf 'IMAGE eqproxy-native:%s-%s\n' "$version" "$arch"
    fi
}

journeys() {
    local version="$1" arch="$2" image="$3"
    local work
    work="$(mktemp -d)"
    trap 'rm -rf "${work:-}"' EXIT
    local out
    out="$(docker run --rm "$image" --version)"
    [ "$out" = "eqproxy $version" ] || fail "--version printed '$out'"
    log "image --version: $out"

    local good='schema_version = 1
[listener.web]
listen = "127.0.0.1:0"
mode = "http"
backend = "api"
[backend.api]
server = "127.0.0.1:9"
'
    printf '%s' "$good" | docker run --rm -i "$image" config validate --config /dev/stdin |
        grep -q 'config OK: 1 listener(s), 1 backend(s)' || fail "image validate happy path"
    log "image validate: OK"

    local net="eqrel-journeys"
    docker network rm "$net" >/dev/null 2>&1 || true
    docker network create --subnet 172.23.0.0/24 "$net" >/dev/null
    trap 'docker rm -f eqrel-jour-back eqrel-jour-prox >/dev/null 2>&1 || true; docker network rm "${net:-}" >/dev/null 2>&1 || true; rm -rf "${work:-}"' EXIT
    docker run -d --network "$net" --ip 172.23.0.10 --name eqrel-jour-back nginx:alpine >/dev/null
    sleep 2
    cat >"$work/proxy.toml" <<'EOF'
schema_version = 1
[listener.web]
listen = "0.0.0.0:18082"
mode = "http"
backend = "api"
[backend.api]
server = "172.23.0.10:80"
EOF
    docker run -d --network "$net" --ip 172.23.0.20 --name eqrel-jour-prox \
        -p 18082:18082 -v "$work/proxy.toml:/c.toml:ro" "$image" run --config /c.toml >/dev/null
    local code=""
    for _ in $(seq 1 100); do
        code=$(curl -s -o "$work/body" -w '%{http_code}' http://127.0.0.1:18082/ || true)
        [ "$code" = "200" ] && break
        sleep 0.1
    done
    [ "$code" = "200" ] || { docker logs eqrel-jour-prox >&2 || true; fail "image live traffic HTTP $code"; }
    log "image live traffic: HTTP 200"
}

admin_acl() {
    local sha="$1" arch="$2" image="$3"
    local tree work
    tree="$(ensure_tree "$sha")"
    work="$(mktemp -d)"
    trap 'rm -rf "${work:-}"' EXIT
    docker create --name eqrel-acl "$image" >/dev/null
    docker cp eqrel-acl:/opt/eqproxy "$work/eqproxy" >/dev/null
    docker rm -f eqrel-acl >/dev/null
    chmod +x "$work/eqproxy"
    log "admin ACL E2E on $(uname -m) with $(sha256sum "$work/eqproxy" | cut -d' ' -f1)"
    $sudo env EQPROXY_BIN="$work/eqproxy" bash "$tree/.github/scripts/admin-unix-acl-e2e.sh"
    log "admin ACL E2E: OK"
}

replay() {
    local version="$1" arch="$2" image="$3"
    local work
    work="$(mktemp -d)"
    trap 'rm -rf "${work:-}"' EXIT
    log "replay $image on $(uname -m)"
    docker pull "$image" >/dev/null
    docker run --rm "$image" --version | grep -qx "eqproxy $version" || fail "replay --version"
    log "published image --version: eqproxy $version"

    # TLS ALPN contract of this line: h2 is accepted on an http listener and
    # h3 on the TCP table is refused with its cause.
    openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=localhost" \
        -keyout "$work/k.pem" -out "$work/c.pem" >/dev/null 2>&1
    chmod 0644 "$work/c.pem" "$work/k.pem"
    cat >"$work/h2.toml" <<'EOF'
schema_version = 1
[listener.web]
listen = "127.0.0.1:0"
mode = "http"
backend = "api"
[listener.web.tls]
cert = "/c.pem"
key = "/k.pem"
alpn = ["h2"]
[backend.api]
server = "127.0.0.1:9"
EOF
    local h2_out
    h2_out="$(docker run --rm -v "$work/h2.toml:/h2.toml:ro" \
        -v "$work/c.pem:/c.pem:ro" -v "$work/k.pem:/k.pem:ro" \
        "$image" config validate --config /h2.toml 2>&1)" ||
        fail "replay rejected alpn h2: $h2_out"
    case "$h2_out" in
        "config OK: 1 listener(s), 1 backend(s)"*) ;;
        *) fail "replay alpn h2 printed: $h2_out" ;;
    esac
    log "published image validate alpn h2: OK"

    sed 's/alpn = \["h2"\]/alpn = ["h3"]/' "$work/h2.toml" >"$work/h3.toml"
    set +e
    local h3_out
    h3_out="$(docker run --rm -v "$work/h3.toml:/h3.toml:ro" \
        -v "$work/c.pem:/c.pem:ro" -v "$work/k.pem:/k.pem:ro" \
        "$image" config validate --config /h3.toml 2>&1)"
    local h3_status=$?
    set -e
    [ "$h3_status" = "1" ] || fail "replay accepted alpn h3 on TCP (exit $h3_status)"
    case "$h3_out" in
        *'belongs to the QUIC endpoint'*) ;;
        *) fail "replay h3 rejection lacks the cause: $h3_out" ;;
    esac
    log "published image rejects alpn h3 on the TCP table: OK"

    cat >"$work/apply.toml" <<'EOF'
schema_version = 1
[listener.web]
listen = "127.0.0.1:0"
backend = "api"
[backend.api]
server = "127.0.0.1:9"
EOF
    local apply_out
    apply_out="$(docker run --rm -v "$work/apply.toml:/c.toml:ro" "$image" \
        config apply --config /c.toml)" || fail "replay config apply"
    case "$apply_out" in
        *applied:*) ;;
        *) fail "replay config apply printed: $apply_out" ;;
    esac
    log "published image config apply: OK"

    journeys "$version" "$arch" "$image"
}

cmd="${1:?mode}"; shift
case "$cmd" in
    build-binary) build_binary "$@" ;;
    emit-binary) emit_binary "$@" ;;
    verify-binary) verify_binary "$@" ;;
    build-image) build_image "$@" ;;
    journeys) journeys "$@" ;;
    admin-acl) admin_acl "$@" ;;
    replay) replay "$@" ;;
    *) fail "unknown mode $cmd" ;;
esac

#!/usr/bin/env bash
# Fixture tests for detect-golang-native-fips.sh.
#
# Run from anywhere:  bash tests/detect-golang-native-fips.test.sh
#
# The script inspects a container image, so the fixtures are images. Building
# them needs go, podman and skopeo; when any is missing the suite reports SKIP
# and exits 0 so `for t in tests/*.test.sh` still works on a bare checkout.
# No registry and no credentials are required: the fixtures are built locally
# and handed to the script as oci: layouts.
#
# The image path is where the two bugs this suite exists to catch were found:
#   - layers that do not unpack (gzip blobs, read-only directories) make every
#     image look like it ships no Go binaries;
#   - matching bare "fips140v1.26" matches an OpenSSL build too, because Go
#     lays string constants adjacently, so the dangerous state reads as clean.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT="${SCRIPT_DIR}/../detect-golang-native-fips.sh"

pass=0
fail=0

check() {
  local desc="$1" want="$2" got="$3"
  if [ "${want}" = "${got}" ]; then
    pass=$((pass + 1))
    printf 'ok   %s\n' "${desc}"
  else
    fail=$((fail + 1))
    printf 'FAIL %s\n     want: %s\n     got:  %s\n' "${desc}" "${want}" "${got}"
  fi
}

missing=""
for tool in go podman skopeo jq; do
  command -v "${tool}" >/dev/null 2>&1 || missing="${missing} ${tool}"
done
if [ -n "${missing}" ]; then
  printf 'SKIP detect-golang-native-fips: missing tool(s):%s\n' "${missing}"
  exit 0
fi

WORK="$(mktemp -d)"
trap 'chmod -R u+rwX "${WORK}" 2>/dev/null; rm -rf "${WORK}"' EXIT

run() { bash "${SCRIPT}" "$1"; }

# build_image <name> <dir>  -> oci layout at ${WORK}/oci-<name>
build_image() {
  local name="$1" ctx="${WORK}/ctx-${1}"
  mkdir -p "${ctx}"
  cp "${WORK}/app-${name}" "${ctx}/app"
  printf 'FROM scratch\nCOPY app /usr/bin/app\n' > "${ctx}/Dockerfile"
  ( cd "${ctx}" && podman build -q -t "local/app-${name}" . >/dev/null 2>&1 ) || return 1
  skopeo copy "containers-storage:localhost/local/app-${name}:latest" \
    "oci:${WORK}/oci-${name}:latest" >/dev/null 2>&1 || return 1
}

# ── fixtures ────────────────────────────────────────────────────────────────
# Two binaries from the same source, differing only in how FIPS was selected.
mkdir -p "${WORK}/src"
printf 'package main\n\nimport "fmt"\n\nfunc main() { fmt.Println("hi") }\n' > "${WORK}/src/main.go"
printf 'module fixture\ngo 1.24\n' > "${WORK}/src/go.mod"
( cd "${WORK}/src" && GOFIPS140=v1.26.0 CGO_ENABLED=0 go build -o "${WORK}/app-native" . ) || {
  printf 'SKIP detect-golang-native-fips: could not build the Go fixtures\n'; exit 0; }
( cd "${WORK}/src" && CGO_ENABLED=0 go build -o "${WORK}/app-plain" . ) || {
  printf 'SKIP detect-golang-native-fips: could not build the Go fixtures\n'; exit 0; }

# An image that ships no Go at all must not be counted as compliant.
mkdir -p "${WORK}/ctx-nogo"
printf 'FROM scratch\nCOPY app /usr/bin/notgo\n' > "${WORK}/ctx-nogo/Dockerfile"
printf 'not a go binary\n' > "${WORK}/ctx-nogo/app"
podman build -q -t local/app-nogo "${WORK}/ctx-nogo" >/dev/null 2>&1 || true

skopeo copy "containers-storage:localhost/local/app-nogo:latest" \
  "oci:${WORK}/oci-nogo:latest" >/dev/null 2>&1 || true

if ! build_image native || ! build_image plain; then
  printf 'SKIP detect-golang-native-fips: could not build the image fixtures\n'
  exit 0
fi

# ── native ──────────────────────────────────────────────────────────────────
out="$(run "oci:${WORK}/oci-native:latest")"
check "GOFIPS140 build is not affected" "false" "$(jq -r '.affected' <<<"${out}")"
check "GOFIPS140 build is severity info" "info" "$(jq -r '.severity' <<<"${out}")"
check "GOFIPS140 build has no hits" "0" "$(jq -r '.hits | length' <<<"${out}")"
check "native verdict names the module" "true" \
  "$(jq -r '.summary | test("native golang FIPS"; "i")' <<<"${out}")"
check "native verdict is machine-readable" "native" "$(jq -r '.verdict' <<<"${out}")"

# ── plain build: no FIPS marker either way ─────────────────────────────────
out="$(run "oci:${WORK}/oci-plain:latest")"
check "unqualified build is affected" "true" "$(jq -r '.affected' <<<"${out}")"
check "unqualified build reports one hit" "1" "$(jq -r '.hits | length' <<<"${out}")"
check "unqualified hit names the binary" "/usr/bin/app" \
  "$(jq -r '.hits[0].match | split(" ")[0]' <<<"${out}")"
check "unqualified hit says no FIPS marker" "true" \
  "$(jq -r '.hits[0].match | test("no FIPS marker")' <<<"${out}")"
check "unqualified hit carries the go version" "true" \
  "$(jq -r '.hits[0].match | test("go1\\.[0-9]+")' <<<"${out}")"
check "unqualified verdict is machine-readable" "unqualified" "$(jq -r '.verdict' <<<"${out}")"
check "affected result carries an implementation_spec" "true" \
  "$(jq -r '.implementation_spec | length > 0' <<<"${out}")"
check "implementation_spec names the real control point" "true" \
  "$(jq -r '.implementation_spec | test("ocp-build-data")' <<<"${out}")"
check "hit file is the image reference, not a path" "true" \
  "$(jq -r '.hits[0].file | startswith("oci:")' <<<"${out}")"
check "hit line is 0 for image scans" "0" "$(jq -r '.hits[0].line' <<<"${out}")"

# ── an image with no Go binaries is not a pass ─────────────────────────────
out="$(run "oci:${WORK}/oci-nogo:latest")"
check "image without Go binaries is not affected" "false" "$(jq -r '.affected' <<<"${out}")"
check "image without Go binaries says why" "true" \
  "$(jq -r '.summary | test("no Go binaries")' <<<"${out}")"
check "no-Go verdict carries no hits" "0" "$(jq -r '.hits | length' <<<"${out}")"
check "no-Go verdict is machine-readable" "no-go-binaries" "$(jq -r '.verdict' <<<"${out}")"

# ── the "component|pull spec" form must be accepted ───────────────────────
# The scan manifest stores "<component>|<pull spec>". The batch image scan
# splits the two, but the test-script path passes the pair through unchanged,
# so a script that assumes a bare reference reports "could not pull" for every
# image - which the UI shows as Not Affected.
out="$(run "component-name|oci:${WORK}/oci-plain:latest")"
check "component|pull-spec form is accepted" "true" "$(jq -r '.affected' <<<"${out}")"
check "the stripped reference is quoted in the summary" "true" \
  "$(jq -r '.summary | startswith("1 of 1")' <<<"${out}")"
check "the component prefix does not leak into the hit file" "true" \
  "$(jq -r '.hits[0].file | startswith("component-name|") | not' <<<"${out}")"


# build_dir_image <outdir> <layer.tar>...
#
# Assembles an OCI layout by hand so a fixture can describe overlay-merge
# behaviour (whiteouts, opaque directories) that a Dockerfile cannot express
# without a shell in the base image. No registry, no podman, no python.
build_dir_image() {
  local out="$1"; shift
  mkdir -p "${out}"
  local layers=() sizes=() d
  for t in "$@"; do
    d=$(sha256sum "${t}" | cut -d' ' -f1)
    cp "${t}" "${out}/${d}"
    layers+=("${d}")
    sizes+=("$(wc -c < "${t}" | tr -d ' ')")
  done
  printf '%s' '{"architecture":"amd64","os":"linux","config":{},"rootfs":{"type":"layers","diff_ids":[]},"history":[]}' > "${out}/cfg.json"
  local cfg; cfg=$(sha256sum "${out}/cfg.json" | cut -d' ' -f1)
  mv "${out}/cfg.json" "${out}/${cfg}"
  {
    printf '{"schemaVersion":2,"mediaType":"application/vnd.docker.distribution.manifest.v2+json",'
    printf '"config":{"mediaType":"application/vnd.docker.container.image.v1+json","size":%s,"digest":"sha256:%s"},' \
      "$(wc -c < "${out}/${cfg}" | tr -d ' ')" "${cfg}"
    printf '"layers":['
    local i first=1
    for i in "${!layers[@]}"; do
      [ "${first}" -eq 1 ] || printf ','
      first=0
      printf '{"mediaType":"application/vnd.docker.image.rootfs.diff.tar","size":%s,"digest":"sha256:%s"}' \
        "${sizes[$i]}" "${layers[$i]}"
    done
    printf ']}'
  } > "${out}/manifest.json"
}

mk_layer() { # mk_layer <dir> <out.tar>
  tar -C "$1" -cf "$2" .
}

# ── determinism: a dry run can be repeated and diffed ──────────────────────
check "two runs of the same image are byte-identical" "same" \
  "$([ "$(run "oci:${WORK}/oci-plain:latest")" = "$(run "oci:${WORK}/oci-plain:latest")" ] && echo same || echo different)"


# ── overlay semantics: a deleted binary is not a finding ──────────────────
# A layer cannot delete a file, it ships a whiteout marker. Extracting layers in
# order leaves the lower copy visible, which reports binaries an image no longer
# ships - and inflated the hit list for exactly the products that cleaned up
# their old tooling.
mkdir -p "${WORK}/ov/base/usr/bin" "${WORK}/ov/wh/usr/bin" "${WORK}/ov/opq/usr/bin"
cp "${WORK}/app-plain" "${WORK}/ov/base/usr/bin/keep-go"
cp "${WORK}/app-native" "${WORK}/ov/base/usr/bin/gone-go"
mk_layer "${WORK}/ov/base" "${WORK}/ov/base.tar"
touch "${WORK}/ov/wh/usr/bin/.wh.gone-go"
mk_layer "${WORK}/ov/wh" "${WORK}/ov/wh.tar"
cp "${WORK}/app-native" "${WORK}/ov/opq/usr/bin/fresh-go"
touch "${WORK}/ov/opq/usr/bin/.wh..wh..opq"
mk_layer "${WORK}/ov/opq" "${WORK}/ov/opq.tar"

build_dir_image "${WORK}/img-merged" "${WORK}/ov/base.tar"
build_dir_image "${WORK}/img-whiteout" "${WORK}/ov/base.tar" "${WORK}/ov/wh.tar"
build_dir_image "${WORK}/img-opaque" "${WORK}/ov/base.tar" "${WORK}/ov/opq.tar"

# The layer ships one unqualified and one native binary, so the merged image has
# two Go binaries and one hit; the whiteout image has one Go binary and one hit.
out="$(run "dir:${WORK}/img-merged")"
check "merged fixture counts both binaries" "true" \
  "$(jq -r '.summary | test("1 of 2")' <<<"${out}")"
out="$(run "dir:${WORK}/img-whiteout")"
check "whiteout removes the deleted binary from the count" "true" \
  "$(jq -r '.summary | test("1 of 1")' <<<"${out}")"
check "whiteout keeps the surviving binary" "/usr/bin/keep-go" \
  "$(jq -r '.hits[0].match | split(" ")[0]' <<<"${out}")"
out="$(run "dir:${WORK}/img-opaque")"
check "opaque directory drops the lower-layer binaries" "true" \
  "$(jq -r '.affected == false and (.summary | test("native golang FIPS"))' <<<"${out}")"

# ── buildinfo, not program text ───────────────────────────────────────────
# cmd/go ships the diagnostic "cannot use GOFIPS140 with GOEXPERIMENT=boringcrypto",
# and "go1.24" appears earlier in the file than the toolchain the binary was built
# with. A whole-file match therefore called the Go toolchain an OpenSSL build with
# the wrong version; the buildinfo blob is the only place these facts live.
toolchain_go="$(go env GOROOT)/bin/go"
if [ -x "${toolchain_go}" ]; then
  mkdir -p "${WORK}/toolchain/usr/bin"
  cp "${toolchain_go}" "${WORK}/toolchain/usr/bin/go"
  mk_layer "${WORK}/toolchain" "${WORK}/toolchain.tar"
  build_dir_image "${WORK}/img-toolchain" "${WORK}/toolchain.tar"
  out="$(run "dir:${WORK}/img-toolchain")"
  check "toolchain is not called an OpenSSL build" "false" \
    "$(jq -r '.hits[0].match | test("openssl")' <<<"${out}")"
  check "toolchain is reported as unqualified" "true" \
    "$(jq -r '.hits[0].match | test("no FIPS marker")' <<<"${out}")"
  want_ver="$(go version -m "${toolchain_go}" | head -1 | awk '{print $2}' | sed 's/-.*$//')"
  got_ver="$(jq -r '.hits[0].match | capture("\\((?<v>go1[^,)]*)").v' <<<"${out}")"
  check "toolchain hit reports the buildinfo version" "${want_ver}" "${got_ver}"
fi

# The same "first go1.x string in the file" bug could pick a dependency's version
# for an ordinary binary. Pin it against what the toolchain recorded.
want_ver="$(go version -m "${WORK}/app-plain" | head -1 | awk '{print $2}' | sed 's/-.*$//')"
out="$(run "oci:${WORK}/oci-plain:latest")"
got_ver="$(jq -r '.hits[0].match | capture("\\((?<v>go1[^,)]*)").v' <<<"${out}")"
check "plain build reports the buildinfo version" "${want_ver}" "${got_ver}"

# ── a symlink to a stream must not hang the scan ───────────────────────────
# Images ship symlinks to a stream (nginx: /var/log/nginx/access.log ->
# /dev/stdout). A recursive grep that follows that symlink opens a pipe with no
# writer and blocks forever; one real run sat on a single nginx image for 9+
# minutes at exactly that grep and stalled a whole chunk of the scan.
mkdir -p "${WORK}/stream/usr/bin" "${WORK}/stream/var/log/nginx"
cp "${WORK}/app-plain" "${WORK}/stream/usr/bin/app"
ln -sf /dev/stdout "${WORK}/stream/var/log/nginx/access.log"
mk_layer "${WORK}/stream" "${WORK}/stream.tar"
build_dir_image "${WORK}/img-stream" "${WORK}/stream.tar"
stream_start=$(date +%s)
out="$(run "dir:${WORK}/img-stream")"
stream_elapsed=$(( $(date +%s) - stream_start ))
check "a symlink to a stream does not hang the scan" "true" \
  "$([ "${stream_elapsed}" -lt 20 ] && echo true || echo false)"
check "the binary beside the symlink is still found" "true" \
  "$(jq -r '.affected' <<<"${out}")"

# ── uninspectable target: explain, never claim compliance ──────────────────
# It must also be machine-distinguishable from a real pass. Without the flag a
# failed scan is stored as affected=false and, in one aggregation path, even the
# summary is dropped - which is exactly how a failed dry run produced 26 silent
# "clear" results.
out="$(run "oci:${WORK}/does-not-exist:latest")"
check "unpullable image is not affected" "false" "$(jq -r '.affected' <<<"${out}")"
check "unpullable image is marked inconclusive" "true" "$(jq -r '.inconclusive // false' <<<"${out}")"
check "unpullable image carries an inconclusive verdict" "inconclusive" "$(jq -r '.verdict' <<<"${out}")"
check "unpullable image says it proves nothing about compliance" "true" \
  "$(jq -r '.summary | test("not evidence that the image is compliant")' <<<"${out}")"

# A conclusive pass must NOT be flagged inconclusive, or callers will treat
# every clean result as a failure.
out="$(run "oci:${WORK}/oci-native:latest")"
check "a native image is not marked inconclusive" "false" "$(jq -r '.inconclusive // false' <<<"${out}")"
out="$(run "oci:${WORK}/oci-nogo:latest")"
check "an image without Go binaries is not marked inconclusive" "false" "$(jq -r '.inconclusive // false' <<<"${out}")"

# ── contract completeness ──────────────────────────────────────────────────
for fixture in native plain nogo; do
  out="$(run "oci:${WORK}/oci-${fixture}:latest")"
  check "contract complete: ${fixture}" "true" \
    "$(jq -r '(.affected|type=="boolean") and (.summary|type=="string") and
              (.severity|type=="string") and (.hits|type=="array") and
              (.implementation_spec|type=="string")' <<<"${out}")"
done

printf '\n%d passed, %d failed\n' "${pass}" "${fail}"
[ "${fail}" -eq 0 ]

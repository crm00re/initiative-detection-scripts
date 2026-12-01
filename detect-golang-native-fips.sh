#!/usr/bin/env bash
# detect-golang-native-fips.sh
# Initiative Engine detection script for OCPSTRAT-4098
# "Build OCP 5.2 layered products with golang-native FIPS crypto"
#
# Type: image  (operates on a container image reference)
#
# Answers the requirement directly: were the Go binaries in this image built
# with the native golang FIPS crypto module (GOFIPS140=v1.26.0), or do they
# still link OpenSSL?
#
# WHY AN IMAGE SCAN
#   For OCP 5.2 layered products, the build pipeline that controls FIPS mode
#   varies: ART-managed components use the Doozer group and golang builder
#   shim; Konflux-built components set Go toolchain and build flags in their
#   Dockerfile or build configuration; other pipelines have their own
#   mechanism.  Regardless of which pipeline built the image, the only
#   authoritative evidence of FIPS mode is the shipped binary itself.
#   Grepping a repo for GOEXPERIMENT/GOFIPS cannot reliably answer the
#   question across all these build systems.
#
# HOW IT DECIDES
#   Pull the image with skopeo, unpack the layers, and find Go binaries by the
#   buildinfo magic they all carry ("Go buildinf:"). Then read the buildinfo
#   blob the toolchain embedded - and read it there, not from the whole file:
#     GOFIPS140=v1.26.0 / -tags=fips140v1.26 -> built with the native module
#     GOEXPERIMENT=strictfipsruntime or
#     GOEXPERIMENT=boringcrypto / -tags=...  -> built against OpenSSL
#   A binary with neither marker is an unqualified build and is reported as
#   such rather than assumed compliant.
#
#   Why the anchoring matters: the same strings appear in ordinary program
#   text. cmd/go, for instance, ships the message "cannot use GOFIPS140 with
#   GOEXPERIMENT=boringcrypto", so a whole-file grep classified the Go
#   toolchain itself as an OpenSSL build; and "go1.24" appears earlier in that
#   file than the "go1.26.11" the binary was built with. Settings and version
#   are therefore read only from the buildinfo blob, which the toolchain writes
#   and nothing else does.
#
#   Layer whiteouts are honoured: a layer that deletes a file (.wh.<name>) or
#   replaces a whole directory (.wh..wh..opq) removes the lower-layer content
#   instead of leaving it visible, so a binary that no longer ships is not
#   reported as if it did.
#
#   An image with no Go binaries at all is NOT a pass: it means this detection
#   has nothing to say about it, and it is reported separately so it never
#   silently inflates the compliant count.
#
# Every step that reads image content is bounded: a symlink to a stream or a
# pathological file must not consume the per-image budget silently.
#
# Emits the JSON contract documented in AGENTS.md. Always exits 0: the worker
# drops an image (counts it as clean) when the script fails or prints invalid
# JSON, which would hide exactly what this is looking for.
#
# Environment: bash, skopeo, tar, grep, jq (all present in the SCI worker).
# 5 minute timeout per image.

set -uo pipefail

IMAGE_REF="${1:-}"
IMAGE_TIMEOUT_SECONDS="${SCI_DETECTION_TIMEOUT:-240}"

# Stable ordering so two runs of the same image produce identical JSON.
export LC_ALL=C

debug() { echo "[DEBUG] $*" >&2; }

emit() {
  jq -n \
    --argjson affected "$1" \
    --arg     severity "$2" \
    --arg     summary  "$3" \
    --argjson hits     "$4" \
    --arg     spec     "$5" \
    --arg     verdict  "${6:-}" \
    '{affected: $affected, summary: $summary, severity: $severity,
      hits: $hits, implementation_spec: $spec}
     + (if $verdict == "" then {} else {verdict: $verdict} end)'
}

pass() { # pass <summary> <verdict>
  emit false info "$1" '[]' "" "${2:-}"
  exit 0
}

# inconclusive: the target was not inspected at all (unpullable, missing tools,
# no argument). This is NOT the same as "inspected and clean", and reporting it
# as a pass is how a failed scan becomes a silent green result: the caller stores
# affected=false and, in at least one aggregation path, drops the summary - so
# nothing distinguishes it from a real pass. The flag gives callers something
# machine-readable to count and surface.
inconclusive() { # inconclusive <summary>
  jq -n --arg summary "$1" \
    '{affected: false, summary: $summary, severity: "info",
      hits: [], implementation_spec: "", inconclusive: true,
      verdict: "inconclusive"}'
  exit 0
}

# Hits carry the image reference in "file" by convention: the worker rewrites
# that to the human-readable image name from the scan manifest. Per-binary
# detail therefore goes in "match" and "description".
add_hit() { # add_hit <match> <description> <suggestion>
  local match="$1" desc="$2" suggest="$3"
  HITS_JSON=$(printf '%s' "${HITS_JSON}" | jq \
    --arg image "${IMAGE_REF}" \
    --arg match "${match}" \
    --arg desc  "${desc}" \
    --arg suggest "${suggest}" \
    '. + [{file: $image, line: 0, match: $match,
           description: $desc, suggestion: $suggest}]')
}

HITS_JSON="[]"

if [ -z "${IMAGE_REF}" ]; then
  inconclusive "No image reference was supplied, so nothing could be inspected. Verify the scan manifest for this item."
fi

# The manifest stores "<component>|<pull spec>", and while the batch image scan
# splits the two, the test-script path passes the raw pair through. Only the
# right-hand side is a valid reference, and a pull spec never contains "|", so
# tolerate both shapes rather than reporting an unpullable image - which reads as
# "not affected" and hides everything.
case "${IMAGE_REF}" in
  *"|"*) IMAGE_REF="${IMAGE_REF##*|}" ;;
esac

# The worker's env handoff sources its variables without exporting them, and the
# test-script path does not re-export REGISTRY_AUTH_FILE the way the batch image
# scan does, so skopeo can end up unauthenticated even though the credentials are
# mounted - which fails every pull instantly and reports "not affected" for
# every image. Fall back to the documented mount point.
if [ -z "${REGISTRY_AUTH_FILE:-}" ] && [ -r /var/run/secrets/registry/auth.json ]; then
  export REGISTRY_AUTH_FILE=/var/run/secrets/registry/auth.json
  debug "REGISTRY_AUTH_FILE was unset; using /var/run/secrets/registry/auth.json"
fi

if ! command -v skopeo >/dev/null 2>&1; then
  inconclusive "skopeo is not available in this worker, so ${IMAGE_REF} could not be inspected. This is an environment fault, not a finding about the image."
fi

WORKDIR="$(mktemp -d)" || inconclusive "Could not create a working directory to inspect ${IMAGE_REF}."
trap 'rm -rf "${WORKDIR}"' EXIT

# ── 1. pull ─────────────────────────────────────────────────────────────────
IMG_DIR="${WORKDIR}/image"
ROOTFS="${WORKDIR}/rootfs"
mkdir -p "${ROOTFS}"

# Workers pass a bare pull spec; an explicit transport (oci:, dir:,
# containers-storage:, ...) is honoured so the script can be exercised against
# a locally built layout without a registry.
SRC_REF="${IMAGE_REF}"
case "${IMAGE_REF}" in
  docker://*|oci:*|dir:*|containers-storage:*|docker-archive:*) ;;
  *) SRC_REF="docker://${IMAGE_REF}" ;;
esac

debug "Pulling ${SRC_REF}..."
if ! timeout "${IMAGE_TIMEOUT_SECONDS}" skopeo copy --quiet --retry-times 2 \
    "${SRC_REF}" "dir:${IMG_DIR}" >/dev/null 2>"${WORKDIR}/pull.err"; then
  inconclusive "Could not pull ${IMAGE_REF} (registry unreachable, image removed, or credentials missing), so its FIPS mode was not determined. This is not evidence that the image is compliant."
fi

# ── 2. unpack ───────────────────────────────────────────────────────────────
# Layers are applied in manifest order, because a later layer overrides an
# earlier one. The dir: transport keeps each layer in its original compressed
# form and names the file by hex digest without the "sha256:" prefix, so the
# compression is detected from the magic bytes rather than assumed: gzip is the
# normal case, zstd appears on newer images, and skopeo also drops signature-*
# and a JSON config file next to the layers. Assuming plain tar here silently
# extracts nothing and every image then looks like it ships no Go binaries.
layer_magic() { head -c4 "$1" 2>/dev/null | od -An -tx1 | tr -d ' \n'; }

extract_layer() {
  local f="$1" magic
  # Keep the tree writable. Layers routinely ship read-only directories
  # (usr/bin is mode 555 in the OCP base images) and a later layer that adds a
  # file to one of them then fails to extract as an unprivileged user -- which
  # silently loses the very binaries this script is looking for.
  chmod -R u+rwX "${ROOTFS}" 2>/dev/null || true
  magic=$(layer_magic "${f}")
  case "${magic}" in
    1f8b*)                  gzip -dc "${f}" 2>/dev/null | tar -xf - -C "${ROOTFS}" 2>/dev/null || true ;;
    28b52ffd)               command -v zstd >/dev/null 2>&1 && \
                              zstd -dc "${f}" 2>/dev/null | tar -xf - -C "${ROOTFS}" 2>/dev/null || true ;;
    7b*)                   : ;;  # JSON (config blob / signatures), not a layer
    *)                      tar -xf "${f}" -C "${ROOTFS}" 2>/dev/null || true ;;
  esac
}

# list_layer_members prints a layer's member paths, one per line. Needed only for
# opaque directories, which are rare, so the second decompression is not on the
# common path.
list_layer_members() {
  local f="$1" magic
  magic=$(layer_magic "${f}")
  case "${magic}" in
    1f8b*)     gzip -dc "${f}" 2>/dev/null | tar -tf - 2>/dev/null ;;
    28b52ffd)  command -v zstd >/dev/null 2>&1 && zstd -dc "${f}" 2>/dev/null | tar -tf - 2>/dev/null ;;
    7b*)       : ;;
    *)         tar -tf "${f}" 2>/dev/null ;;
  esac
}

# apply_whiteouts removes the lower-layer content this layer deletes.
#
# Overlay semantics, not tar semantics: a layer cannot delete a file, it ships a
# marker that hides it. Extracting every layer in order therefore leaves deleted
# files visible in the merged tree, and a Go binary that was removed (or dropped
# in a rebuild) would be reported as a hit for an image that no longer ships it.
#
#   .wh.<name>       the sibling <name> is gone
#   .wh..wh..opq     the directory's lower-layer content is gone; only what this
#                    layer ships survives
#
# Markers are applied right after their layer is extracted. For a plain whiteout
# that is exact: the layer does not contain the file it hides. For an opaque
# directory the layer's own entries must be kept, so the member list tells them
# apart from the leftovers; when the list cannot be read the directory is left
# alone and named on stderr rather than silently mis-reported.
keep_only_layer_members() { # keep_only_layer_members <dir> <layer>
  local dir="$1" layer="$2" members rel_dir path rel
  members=$(mktemp) || return 1
  if ! list_layer_members "${layer}" | sed 's|^\./||; s|/$||' > "${members}" 2>/dev/null || [ ! -s "${members}" ]; then
    rm -f "${members}"
    debug "opaque directory ${dir#${ROOTFS}}: cannot list this layer's members; leaving it as extracted"
    return 0
  fi
  rel_dir="${dir#${ROOTFS}}"
  rel_dir="${rel_dir#/}"
  while IFS= read -r path; do
    rel="${path#${ROOTFS}/}"
    # Keep it when this layer shipped it (as the entry, or as a parent of a
    # member): grep for an exact line or a line starting with "<rel>/".
    if ! grep -Fq -e "${rel}" -e "${rel}/" "${members}" 2>/dev/null; then
      rm -rf -- "${path}"
    fi
  done < <(find "${dir}" -mindepth 1 -maxdepth 1 ! -name '.wh.*' 2>/dev/null)
  rm -f "${members}"
  return 0
}

apply_whiteouts() { # apply_whiteouts <layer>
  local layer="$1" marker dir base
  while IFS= read -r marker; do
    [ -n "${marker}" ] || continue
    dir=$(dirname "${marker}")
    base=$(basename "${marker}")
    case "${base}" in
      .wh..wh..opq) keep_only_layer_members "${dir}" "${layer}" ;;
      .wh.*)        rm -rf -- "${dir}/${base#.wh.}" ;;
      *)            ;;
    esac
    rm -f -- "${marker}"
  done < <(find "${ROOTFS}" -name '.wh.*' 2>/dev/null)
  return 0
}

layers_applied=0
if [ -f "${IMG_DIR}/manifest.json" ]; then
  while IFS= read -r digest; do
    [ -n "${digest}" ] || continue
    layer="${IMG_DIR}/${digest#sha256:}"
    [ -f "${layer}" ] || layer="${IMG_DIR}/${digest}"
    [ -f "${layer}" ] || continue
    extract_layer "${layer}"
    apply_whiteouts "${layer}"
    layers_applied=$((layers_applied + 1))
  done < <(jq -r '(.layers // [])[] | .digest' "${IMG_DIR}/manifest.json" 2>/dev/null)
fi

# Fall back to any remaining tarballs if the manifest could not be read.
if [ "${layers_applied}" -eq 0 ]; then
  for layer in "${IMG_DIR}"/*; do
    [ -f "${layer}" ] || continue
    extract_layer "${layer}"
    apply_whiteouts "${layer}"
  done
fi

debug "Applied ${layers_applied} layer(s)."


# ── buildinfo ───────────────────────────────────────────────────────────────
# Go writes one blob per binary: the 14-byte magic "\xff Go buildinf:", two
# layout bytes, then - after a varint length prefix - the GoVersion and the
# module/build settings as tab-separated lines:
#
#     go1.26.11
#     path	cmd/go
#     build	-tags=fips140v1.26
#     build	GOFIPS140=v1.26.0
#
# Everything is read from a window that starts at the magic. Grepping the whole
# file instead reads *program text*: cmd/go ships the diagnostic "cannot use
# GOFIPS140 with GOEXPERIMENT=boringcrypto", so the toolchain itself was
# classified as an OpenSSL build, and an unrelated "go1.24" string earlier in
# the file beat the real "go1.26.11".
buildinfo_window() { # buildinfo_window <binary>
  local bin="$1" off
  off=$(grep -aob -- 'Go buildinf:' "${bin}" 2>/dev/null | head -1 | cut -d: -f1)
  [ -n "${off}" ] || return 1
  # 256 KiB covers the dependency list of a large binary; the version and build
  # settings are the first lines. Non-printable bytes (layout, varint lengths)
  # become newlines so each field arrives as its own line.
  dd if="${bin}" bs=1 skip=$((off + 14)) count=262144 2>/dev/null \
    | tr -c '[:print:]\n\t' '\n'
}

# buildinfo_version prints the GoVersion the binary was built with, e.g.
# go1.26.11 (a "-X" suffix such as "-X:nodwarf5" is stripped). Empty when the
# blob cannot be read, or when it predates the settings format (Go < 1.18).
buildinfo_version() {
  # The field separator inside the blob is a tab, and the version is the first
  # field that looks like one; everything after it is module metadata.
  buildinfo_window "$1" 2>/dev/null \
    | awk '{ for (i = 1; i <= NF; i++) if ($i ~ /^go1\.[0-9]+/) {
               v = $i; sub(/-.*/, "", v); print v; exit } }'
}

# buildinfo_settings prints one build setting per line ("-tags=...",
# "GOFIPS140=...", "CGO_ENABLED=..."). This is what the toolchain recorded, so
# nothing a program merely mentions can be mistaken for a build setting.
buildinfo_settings() {
  buildinfo_window "$1" 2>/dev/null | awk -F'\t' '$1 == "build" && NF > 1 { print $2 }'
}

# setting_has exits 0 when a build setting with this key matches the value
# pattern, e.g. setting_has <bin> "-tags" "fips140v1.26".
setting_has() { # setting_has <binary> <key> <extended regex>
  local bin="$1" key="$2" pattern="$3"
  buildinfo_settings "${bin}" | grep -E "^${key}=" | grep -Eq -- "${pattern}" 2>/dev/null
}

# ── 3. find Go binaries ─────────────────────────────────────────────────────
# Every Go binary carries the buildinfo blob, whose magic is "\xff Go buildinf:".
# Matching the printable part avoids depending on binary-safe grep quirks.
#
# Scan regular files explicitly instead of `grep -r`: images routinely ship
# symlinks to a stream (nginx's /var/log/nginx/access.log -> /dev/stdout is the
# common one), and a recursive grep that follows such a symlink opens a pipe with
# no writer and blocks forever. One real run sat on a single nginx image for over
# nine minutes at exactly that grep, holding a whole chunk of the scan, until the
# per-image timeout killed it. `find -type f` never follows a symlink and skips
# FIFOs, sockets and device nodes; the size floor skips the many tiny files
# (certificates, configs) that cannot be a Go binary and only cost syscalls.
GO_BINARIES=$(find "${ROOTFS}" -type f -size +512k -print0 2>/dev/null \
  | xargs -0 -r timeout 60 grep -als -- 'Go buildinf:' 2>/dev/null \
  | sed "s|^${ROOTFS}||" | sort)
GO_COUNT=$(printf '%s' "${GO_BINARIES}" | grep -c . || true)

if [ "${GO_COUNT}" -eq 0 ]; then
  debug "No Go binaries found in ${IMAGE_REF}."
  pass "${IMAGE_REF} contains no Go binaries, so the golang FIPS migration does not apply to it. Nothing was learned either way about components that ship Go binaries." "no-go-binaries"
fi

debug "Found ${GO_COUNT} Go binary/binaries in ${IMAGE_REF}."

# ── 4. classify each binary ─────────────────────────────────────────────────
NATIVE=0
OPENSSL=0
UNQUALIFIED=0
NEEDS_BUMP=0
DETAIL=""

while IFS= read -r rel; do
  [ -n "${rel}" ] || continue
  bin="${ROOTFS}${rel}"
  go_ver=$(buildinfo_version "${bin}")
  [ -n "${go_ver}" ] || go_ver="unknown go version"

  # Decide from the recorded build settings only, and match whole keys. A bare
  # "fips140v1.26" appears in an OpenSSL build too (Go lays string constants out
  # adjacently), and the GOEXPERIMENT/boringcrypto pair appears in cmd/go's own
  # error text, which is how the toolchain got classified as an OpenSSL build.
  #
  # OpenSSL is tested first: it is the one state that must never be mistaken for
  # compliant.
  if setting_has "${bin}" 'GOEXPERIMENT' 'strictfipsruntime|boringcrypto' ||
     setting_has "${bin}" '-tags' 'strictfipsruntime|boringcrypto'; then
    state="openssl"
    OPENSSL=$((OPENSSL + 1))
    add_hit "${rel} (${go_ver}, openssl backend)" \
      "This binary was built against the OpenSSL-backed FIPS path (GOEXPERIMENT=strictfipsruntime or boringcrypto) rather than the native golang module. libopenssl is a runtime dependency of this image as a result." \
      "Build with Go >= 1.26.10 using GOFIPS140=v1.26.0 and GODEBUG=fips140=auto.  Remove any CGO_ENABLED=1 / strictfipsruntime / boringcrypto opt-in.  If this component is ART-managed, raise a request to the build group maintainer; if it is Konflux-built or uses its own pipeline, update the Dockerfile or build config directly.  Ensure the go.mod 'go' directive is >= 1.26."
  elif setting_has "${bin}" 'GOFIPS140' 'v1\.26' ||
       setting_has "${bin}" '-tags' 'fips140v1\.26'; then
    state="native"
    NATIVE=$((NATIVE + 1))
    # Go version floor: >= 1.26.10 is required for CNSA 2.0 compliance.
    if [[ "${go_ver}" =~ ^go([0-9]+)\.([0-9]+)(\.([0-9]+))?$ ]]; then
      _go_major="${BASH_REMATCH[1]}"
      _go_minor="${BASH_REMATCH[2]}"
      _go_patch="${BASH_REMATCH[4]:-0}"
      if [ "${_go_major}" -eq 1 ] && [ "${_go_minor}" -eq 26 ] && [ "${_go_patch}" -lt 10 ]; then
        state="native-needs-bump"
        NATIVE=$((NATIVE - 1))
        NEEDS_BUMP=$((NEEDS_BUMP + 1))
        add_hit "${rel} (${go_ver}, native but below go1.26.10)" \
          "This binary uses the native golang FIPS module but was built with ${go_ver}; Go >= 1.26.10 is required for CNSA 2.0 compliance and known FIPS fixes." \
          "Build with Go >= 1.26.10 using GOFIPS140=v1.26.0 and GODEBUG=fips140=auto.  Ensure the go.mod 'go' directive is >= 1.26."
      fi
    fi
  else
    state="unqualified"
    UNQUALIFIED=$((UNQUALIFIED + 1))
    add_hit "${rel} (${go_ver}, no FIPS marker)" \
      "This binary carries neither the native module marker (fips140v1.26) nor the OpenSSL marker (strictfipsruntime), so it was built without any FIPS configuration. It will not satisfy the FIPS requirement in either mode." \
      "Build with Go >= 1.26.10 using GOFIPS140=v1.26.0 and GODEBUG=fips140=auto.  If this component is ART-managed, raise a request to the build group maintainer; if it is Konflux-built or uses its own pipeline, update the Dockerfile or build config directly.  Ensure the go.mod 'go' directive is >= 1.26."
  fi
  DETAIL="${DETAIL}
  ${rel}: ${state}, ${go_ver}"
done <<< "${GO_BINARIES}"

debug "native=${NATIVE} openssl=${OPENSSL} unqualified=${UNQUALIFIED} needs_bump=${NEEDS_BUMP}"

SPEC="Every Go binary this image ships must be built with the golang-native FIPS module (Go >= 1.26.10, with GOFIPS140=v1.26.0 and GODEBUG=fips140=auto, rather than an OpenSSL-backed build using CGO_ENABLED=1 / strictfipsruntime).  For layered products the build pipeline varies: ART-managed components change via ocp-build-data; Konflux-built components update their Dockerfile or build configuration directly; other pipelines update their Go toolchain and build flags accordingly.  This evidence comes from the shipped binary, not the source repository: investigate how the Go toolchain is set before making changes, and do not edit generated Dockerfiles marked DO NOT EDIT.  Remove any explicit opt-in to the OpenSSL FIPS path (GOEXPERIMENT=strictfipsruntime or boringcrypto build tags) and ensure the Go module directive is >= 1.26 so GODEBUG defaults do not regress CNSA 2.0 key-exchange groups.  If this component does not require FIPS compliance for its Go binaries, document the rationale and close the tracker."

# ── 5. verdict ──────────────────────────────────────────────────────────────
if [ "${NATIVE}" -eq "${GO_COUNT}" ]; then
  pass "All ${GO_COUNT} Go binary/binaries in ${IMAGE_REF} were built with the native golang FIPS module (fips140v1.26).${DETAIL}" "native"
fi

if [ "${NEEDS_BUMP}" -gt 0 ] && [ "${OPENSSL}" -eq 0 ] && [ "${UNQUALIFIED}" -eq 0 ]; then
  SUMMARY="${NEEDS_BUMP} of ${GO_COUNT} Go binary/binaries in ${IMAGE_REF} use the native FIPS module but were built with Go < 1.26.10."
elif [ "${OPENSSL}" -gt 0 ] && [ "${UNQUALIFIED}" -eq 0 ] && [ "${NEEDS_BUMP}" -eq 0 ]; then
  SUMMARY="${OPENSSL} of ${GO_COUNT} Go binary/binaries in ${IMAGE_REF} were built against the OpenSSL-backed FIPS path."
elif [ "${UNQUALIFIED}" -gt 0 ] && [ "${OPENSSL}" -eq 0 ] && [ "${NEEDS_BUMP}" -eq 0 ]; then
  SUMMARY="${UNQUALIFIED} of ${GO_COUNT} Go binary/binaries in ${IMAGE_REF} were built with no FIPS configuration at all."
else
  parts=""
  [ "${OPENSSL}" -gt 0 ] && parts="${OPENSSL} on the OpenSSL backend"
  [ "${UNQUALIFIED}" -gt 0 ] && parts="${parts:+${parts}, }${UNQUALIFIED} with no FIPS configuration"
  [ "${NEEDS_BUMP}" -gt 0 ] && parts="${parts:+${parts}, }${NEEDS_BUMP} native but below go1.26.10"
  [ "${NATIVE}" -gt 0 ] && parts="${parts:+${parts}, }${NATIVE} native"
  SUMMARY="${GO_COUNT} Go binary/binaries in ${IMAGE_REF} are not fully FIPS-native: ${parts}."
fi

# Machine-readable verdict per image: the worker records one of these per image so
# an item can show which of its images is native, OpenSSL-backed, unqualified, or
# not applicable - the summary alone cannot be compared across images.
if [ "${OPENSSL}" -gt 0 ]; then VERDICT="openssl"
elif [ "${UNQUALIFIED}" -gt 0 ]; then VERDICT="unqualified"
elif [ "${NEEDS_BUMP}" -gt 0 ]; then VERDICT="native-needs-bump"
else VERDICT="mixed"
fi

HITS_JSON=$(printf '%s' "${HITS_JSON}" | jq 'sort_by(.match)')
emit true medium "${SUMMARY}" "${HITS_JSON}" "${SPEC}" "${VERDICT}"
exit 0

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
#   buildinfo magic they all carry ("Go buildinf:"). Then read the build
#   settings the toolchain embedded:
#     fips140v1.26 / GOFIPS140=v1.26.0 -> built with the native module
#     strictfipsruntime / boringcrypto -> built against OpenSSL
#   A binary with neither marker is an unqualified build and is reported as
#   such rather than assumed compliant.
#
#   An image with no Go binaries at all is NOT a pass: it means this detection
#   has nothing to say about it, and it is reported separately so it never
#   silently inflates the compliant count.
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
    '{affected: $affected, summary: $summary, severity: $severity,
      hits: $hits, implementation_spec: $spec}'
}

pass() { # pass <summary>
  emit false info "$1" '[]' ""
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
      hits: [], implementation_spec: "", inconclusive: true}'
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
extract_layer() {
  local f="$1" magic
  # Keep the tree writable. Layers routinely ship read-only directories
  # (usr/bin is mode 555 in the OCP base images) and a later layer that adds a
  # file to one of them then fails to extract as an unprivileged user -- which
  # silently loses the very binaries this script is looking for.
  chmod -R u+rwX "${ROOTFS}" 2>/dev/null || true
  magic=$(head -c4 "${f}" 2>/dev/null | od -An -tx1 | tr -d ' \n')
  case "${magic}" in
    1f8b*)                  gzip -dc "${f}" 2>/dev/null | tar -xf - -C "${ROOTFS}" 2>/dev/null || true ;;
    28b52ffd)               command -v zstd >/dev/null 2>&1 && \
                              zstd -dc "${f}" 2>/dev/null | tar -xf - -C "${ROOTFS}" 2>/dev/null || true ;;
    7b*)                   : ;;  # JSON (config blob / signatures), not a layer
    *)                      tar -xf "${f}" -C "${ROOTFS}" 2>/dev/null || true ;;
  esac
}

layers_applied=0
if [ -f "${IMG_DIR}/manifest.json" ]; then
  while IFS= read -r digest; do
    [ -n "${digest}" ] || continue
    layer="${IMG_DIR}/${digest#sha256:}"
    [ -f "${layer}" ] || layer="${IMG_DIR}/${digest}"
    [ -f "${layer}" ] || continue
    extract_layer "${layer}"
    layers_applied=$((layers_applied + 1))
  done < <(jq -r '(.layers // [])[] | .digest' "${IMG_DIR}/manifest.json" 2>/dev/null)
fi

# Fall back to any remaining tarballs if the manifest could not be read.
if [ "${layers_applied}" -eq 0 ]; then
  for layer in "${IMG_DIR}"/*; do
    [ -f "${layer}" ] || continue
    extract_layer "${layer}"
  done
fi

debug "Applied ${layers_applied} layer(s)."

# ── 3. find Go binaries ─────────────────────────────────────────────────────
# Every Go binary carries the buildinfo blob, whose magic is "\xff Go buildinf:".
# Matching the printable part avoids depending on binary-safe grep quirks.
GO_BINARIES=$(grep -rlas -- 'Go buildinf:' "${ROOTFS}" 2>/dev/null | sed "s|^${ROOTFS}||" | sort)
GO_COUNT=$(printf '%s' "${GO_BINARIES}" | grep -c . || true)

if [ "${GO_COUNT}" -eq 0 ]; then
  debug "No Go binaries found in ${IMAGE_REF}."
  pass "${IMAGE_REF} contains no Go binaries, so the golang FIPS migration does not apply to it. Nothing was learned either way about components that ship Go binaries."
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
  go_ver=$(grep -aoE 'go1\.[0-9]+(\.[0-9]+)?' "${bin}" 2>/dev/null | head -1)
  [ -n "${go_ver}" ] || go_ver="unknown go version"

  # Match whole build settings, never bare substrings. A bare "fips140v1.26"
  # appears in an OpenSSL build too - Go lays string constants out adjacently, so
  # "fips140" from a package path sits next to a "v1.26.0" constant - which
  # classified a real GOEXPERIMENT=strictfipsruntime binary as native. The
  # buildinfo writes "-tags=" and "GOFIPS140=" / "GOEXPERIMENT=" prefixed values,
  # and those are unambiguous.
  #
  # OpenSSL is tested first: it is the one state that must never be mistaken for
  # compliant.
  if grep -aqs -- 'GOEXPERIMENT=strictfipsruntime' "${bin}" 2>/dev/null ||
     grep -aqs -- '-tags=strictfipsruntime' "${bin}" 2>/dev/null ||
     grep -aqs -- 'GOEXPERIMENT=boringcrypto' "${bin}" 2>/dev/null ||
     grep -aqs -- '-tags=boringcrypto' "${bin}" 2>/dev/null; then
    state="openssl"
    OPENSSL=$((OPENSSL + 1))
    add_hit "${rel} (${go_ver}, openssl backend)" \
      "This binary was built against the OpenSSL-backed FIPS path (GOEXPERIMENT=strictfipsruntime or boringcrypto) rather than the native golang module. libopenssl is a runtime dependency of this image as a result." \
      "Build with Go >= 1.26.10 using GOFIPS140=v1.26.0 and GODEBUG=fips140=auto.  Remove any CGO_ENABLED=1 / strictfipsruntime / boringcrypto opt-in.  If this component is ART-managed, raise a request to the build group maintainer; if it is Konflux-built or uses its own pipeline, update the Dockerfile or build config directly.  Ensure the go.mod 'go' directive is >= 1.26."
  elif grep -aqs -- '-tags=fips140v1.26' "${bin}" 2>/dev/null ||
       grep -aqs -- 'GOFIPS140=v1.26' "${bin}" 2>/dev/null; then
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
  pass "All ${GO_COUNT} Go binary/binaries in ${IMAGE_REF} were built with the native golang FIPS module (fips140v1.26).${DETAIL}"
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

HITS_JSON=$(printf '%s' "${HITS_JSON}" | jq 'sort_by(.match)')
emit true medium "${SUMMARY}" "${HITS_JSON}" "${SPEC}"
exit 0

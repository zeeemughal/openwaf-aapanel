# SPDX-License-Identifier: Apache-2.0
# shellcheck shell=bash disable=SC2034
# Engine versions this plugin release installs by default: the versions CI builds and tests (tools/ci/e2e.sh sources
# this file too). Updating them = bump here + add the checksums; CI then builds and tests the new pair.
MODSEC_PIN=2.9.17
CRS_PIN=4.32.0

# sha256 of the release downloads (verified with `sha256sum -c` before anything is unpacked). The previous pins stay
# listed: CI installs them first to test the upgrade of an existing install.
#   https://github.com/owasp-modsecurity/ModSecurity/releases/download/v$MODSEC_PIN/modsecurity-v$MODSEC_PIN.tar.gz
#   https://github.com/coreruleset/coreruleset/releases/download/v$CRS_PIN/coreruleset-$CRS_PIN-minimal.tar.gz
SHA256SUMS="
cddb4e76b70287a028ea5613ea7dc1a96ac1650f00273db90cb07e1d2e04f976  modsecurity-v2.9.17.tar.gz
becbc0aee4c02ef34916127292805b6cc0fcb3f6335dbf1cfa82dbf8e0576f9c  coreruleset-4.32.0-minimal.tar.gz
4fae2d684672a24541607cb0b563d88b88eb4543b88cd090345149bb47309477  modsecurity-v2.9.15.tar.gz
70e8c32ea5b57962a9081c74b738a498dcd299b1fc32099de6444b8ca5cdd8f5  coreruleset-4.31.0-minimal.tar.gz
"

modsec_url() { echo "https://github.com/owasp-modsecurity/ModSecurity/releases/download/v$1/modsecurity-v$1.tar.gz"; }
crs_url() { echo "https://github.com/coreruleset/coreruleset/releases/download/v$1/coreruleset-$1-minimal.tar.gz"; }

# verify_sha256 FILE: check FILE against SHA256SUMS (by its base name), or against EXPECTED_SHA256 when set
verify_sha256() {
    local name sum
    name=$(basename "$1")
    sum=${EXPECTED_SHA256:-$(printf '%s\n' "$SHA256SUMS" | awk -v f="$name" '$2 == f {print $1}')}
    if [ -z "$sum" ]; then
        echo "no checksum known for $name" >&2
        return 1
    fi
    (cd "$(dirname "$1")" && printf '%s  %s\n' "$sum" "$name" | sha256sum -c -)
}

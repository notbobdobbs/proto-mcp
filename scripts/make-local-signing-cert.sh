#!/usr/bin/env bash
# Create the local code-signing identity "proto-mcp local signing".
#
# Why: Go's linker ad-hoc-signs every rebuild, so macOS Keychain treats
# each new binary as a different program. A stable identity lets
# "Always Allow" survive rebuilds. This certificate is for proto-mcp
# on this Mac only. It is not a Developer ID and is not for release.
#
# The script is a no-op when that certificate is already in the login
# Keychain. It never overwrites an existing identity.
#
# macOS may ask for your login password once (Keychain access for the
# partition list and, if needed, user-domain trust). The password is
# not taken on the command line.
#
# Remove the identity later with:
#   security delete-identity -c "proto-mcp local signing" \
#     ~/Library/Keychains/login.keychain-db
#
# Usage:
#   ./scripts/make-local-signing-cert.sh

set -euo pipefail

IDENTITY='proto-mcp local signing'
KEYCHAIN="${HOME}/Library/Keychains/login.keychain-db"
DAYS=3650

if ! command -v openssl >/dev/null 2>&1; then
	echo "error: openssl is required to create the local signing certificate." >&2
	exit 1
fi
if ! command -v security >/dev/null 2>&1; then
	echo "error: the macOS security tool is required (this script is for a Mac)." >&2
	exit 1
fi

identity_present() {
	# Omit -v: a self-signed identity is often untrusted and hidden by -v,
	# but it is still the identity we must not overwrite.
	if security find-identity -p codesigning 2>/dev/null | grep -F "\"${IDENTITY}\"" >/dev/null; then
		return 0
	fi
	if security find-certificate -c "${IDENTITY}" >/dev/null 2>&1; then
		return 0
	fi
	return 1
}

if identity_present; then
	echo "Identity \"${IDENTITY}\" already exists. Nothing to do."
	exit 0
fi

workdir="$(mktemp -d "${TMPDIR:-/tmp}/proto-mcp-local-sign.XXXXXX")"
chmod 700 "${workdir}"
cleanup() {
	rm -rf "${workdir}"
}
trap cleanup EXIT

key_pem="${workdir}/key.pem"
key_pkcs1="${workdir}/key.pkcs1.pem"
cert_pem="${workdir}/cert.pem"
cnf="${workdir}/openssl.cnf"

cat > "${cnf}" <<EOF
[req]
distinguished_name = dn
x509_extensions = ext
prompt = no

[dn]
CN = ${IDENTITY}

[ext]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = critical,codeSigning
subjectKeyIdentifier = hash
EOF

# Keep key generation off stdout so a terminal log cannot capture PEM.
openssl req -x509 -newkey rsa:2048 -sha256 -nodes \
	-keyout "${key_pem}" \
	-out "${cert_pem}" \
	-days "${DAYS}" \
	-config "${cnf}" \
	>/dev/null
chmod 600 "${key_pem}" "${cert_pem}"

# security import of a PEM private key wants traditional PKCS#1
# (BEGIN RSA PRIVATE KEY). OpenSSL 3 writes PKCS#8 unless asked otherwise.
if openssl rsa -in "${key_pem}" -traditional -out "${key_pkcs1}" >/dev/null 2>&1; then
	:
else
	openssl rsa -in "${key_pem}" -out "${key_pkcs1}" >/dev/null
fi
chmod 600 "${key_pkcs1}"

echo "Importing \"${IDENTITY}\" into the login Keychain."
echo "The private key is non-exportable. Only /usr/bin/codesign is trusted to use it without a prompt."
echo "macOS may ask for your login password once."

# Import key and certificate as PEM so no PKCS#12 wrapping password
# has to appear on a command line. -x marks the key non-extractable.
security import "${key_pkcs1}" \
	-k "${KEYCHAIN}" \
	-t priv \
	-f openssl \
	-x \
	-T /usr/bin/codesign
security import "${cert_pem}" \
	-k "${KEYCHAIN}" \
	-t cert \
	-f x509

# Partition list: codesign may use the key. No -k: if a password is
# required, macOS prompts rather than taking it on argv.
security set-key-partition-list \
	-S apple-tool:,apple:,codesign: \
	-s \
	-l "${IDENTITY}" \
	"${KEYCHAIN}" \
	>/dev/null

# User-domain trust so the identity is usable for local codesign.
# This does not make the certificate trusted on any other Mac.
if ! security add-trusted-cert -p codeSign -k "${KEYCHAIN}" "${cert_pem}"; then
	echo "warning: could not set user-domain trust for code signing." >&2
	echo "  If codesign cannot find the identity, open Keychain Access," >&2
	echo "  find \"${IDENTITY}\", and set Code Signing to Always Trust." >&2
fi

echo
echo "Created identity \"${IDENTITY}\" (valid ${DAYS} days)."
echo "Next: make all"
echo "Then rerun: protonmcp daemon install"
echo
echo "To remove it later:"
echo "  security delete-identity -c \"${IDENTITY}\" ${KEYCHAIN}"

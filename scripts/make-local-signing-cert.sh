#!/usr/bin/env bash
# Create the local code-signing identity "proto-mcp local signing".
#
# Why: Go's linker ad-hoc-signs every rebuild, so macOS Keychain treats
# each new binary as a different program. A stable identity lets
# "Always Allow" survive rebuilds. This certificate is for proto-mcp
# on this Mac only. It is not a Developer ID and is not for release.
#
# Lookup is an exact CN match in the login Keychain, keyed by the
# certificate SHA-1. A substring hit is ignored. This script never
# deletes or overwrites an existing certificate or identity.
#
# States:
#   * one paired identity: print its SHA-1 and exit 0
#   * exact-name certificate with no private key: print recovery,
#     including delete-certificate -Z <SHA-1>, and exit non-zero
#   * more than one exact-name identity: refuse and exit non-zero
#
# PKCS#12 import: openssl reads the wrapping passphrase from a file
# in the mode-700 temp dir (-passout file:). security import can take
# that passphrase only with -P. The value is a random throwaway, not
# the login password. Same-user processes can see it briefly in argv;
# the p12 and the password file are deleted when this script exits.
#
# macOS may ask for your login password once (partition list and
# trust). That password is not taken on the command line.
#
# Remove a leftover certificate by SHA-1:
#   security delete-certificate -Z <SHA-1> \
#     ~/Library/Keychains/login.keychain-db
# Remove a paired identity by SHA-1:
#   security delete-identity -Z <SHA-1> \
#     ~/Library/Keychains/login.keychain-db
#
# Usage:
#   ./scripts/make-local-signing-cert.sh

set -euo pipefail

IDENTITY='proto-mcp local signing'
KEYCHAIN="${HOME}/Library/Keychains/login.keychain-db"

if ! command -v openssl >/dev/null 2>&1; then
	echo "error: openssl is required to create the local signing certificate." >&2
	exit 1
fi
if ! command -v security >/dev/null 2>&1; then
	echo "error: the macOS security tool is required (this script is for a Mac)." >&2
	exit 1
fi

workdir=""
cleanup() {
	if [ -n "${workdir}" ]; then
		rm -rf "${workdir}"
	fi
}
trap cleanup EXIT

workdir="$(mktemp -d "${TMPDIR:-/tmp}/proto-mcp-local-sign.XXXXXX")"
chmod 700 "${workdir}"

openssl_quiet() {
	local err="${workdir}/openssl.err"
	if ! openssl "$@" >"${workdir}/openssl.out" 2>"${err}"; then
		echo "error: openssl $* failed." >&2
		# Progress and diagnostics only; never dump key or p12 bytes.
		if [ -s "${err}" ]; then
			grep -v -E 'BEGIN |PRIVATE KEY|Proc-Type:|DEK-Info:' "${err}" >&2 || true
		fi
		return 1
	fi
}

cert_sha1() {
	openssl x509 -in "$1" -noout -fingerprint -sha1 2>/dev/null \
		| sed 's/^.*=//;s/://g' \
		| tr '[:lower:]' '[:upper:]'
}

cert_cn() {
	# subject=CN = name   or   subject=/CN=name   or   subject=CN=name
	openssl x509 -in "$1" -noout -subject 2>/dev/null \
		| sed -n 's/^subject= *\/*CN *= *//p'
}

# Collect SHA-1 hashes of login-keychain certificates whose CN is
# exactly IDENTITY. find-certificate -c is a substring match, so each
# candidate is parsed and compared exactly.
list_exact_cert_hashes() {
	local raw="${workdir}/find-certs.txt"
	local pemdir="${workdir}/found-certs"
	mkdir -p "${pemdir}"
	rm -f "${pemdir}"/*.pem
	security find-certificate -a -c "${IDENTITY}" -Z -p "${KEYCHAIN}" >"${raw}" 2>/dev/null || true
	awk -v dir="${pemdir}" '
		/-----BEGIN CERTIFICATE-----/ { n++; f=sprintf("%s/c%d.pem", dir, n) }
		n > 0 { print > f }
		/-----END CERTIFICATE-----/ { if (f != "") close(f); f="" }
	' "${raw}"
	local pem cn hash
	for pem in "${pemdir}"/*.pem; do
		[ -f "${pem}" ] || continue
		cn="$(cert_cn "${pem}")"
		if [ "${cn}" = "${IDENTITY}" ]; then
			hash="$(cert_sha1 "${pem}")"
			if [ -n "${hash}" ]; then
				printf '%s\n' "${hash}"
			fi
		fi
	done
}

# Print SHA-1 hashes of identities whose quoted name is exactly IDENTITY.
# Pass -v as the first argument to require a valid codesigning identity.
list_exact_identity_hashes() {
	local valid_flag="${1:-}"
	local raw
	if [ "${valid_flag}" = "-v" ]; then
		raw="$(security find-identity -v -p codesigning "${KEYCHAIN}" 2>/dev/null || true)"
	else
		raw="$(security find-identity -p codesigning "${KEYCHAIN}" 2>/dev/null || true)"
	fi
	printf '%s\n' "${raw}" | awk -v want="${IDENTITY}" '
		{
			hash=""
			name=""
			if (match($0, /[0-9A-Fa-f]{40}/)) {
				hash=toupper(substr($0, RSTART, RLENGTH))
			}
			if (match($0, /"[^"]*"/)) {
				name=substr($0, RSTART+1, RLENGTH-2)
			}
			if (hash != "" && name == want) print hash
		}
	'
}

count_lines() {
	printf '%s\n' "$1" | awk 'NF { n++ } END { print n+0 }'
}

print_hashes() {
	printf '%s\n' "$1" | awk 'NF { print "  " $0 }'
}

refuse_multiple() {
	local hashes="$1"
	echo "error: more than one identity named \"${IDENTITY}\" is in the login Keychain." >&2
	echo "  Refusing to guess which one to use. SHA-1 hashes:" >&2
	print_hashes "${hashes}" >&2
	echo "  Remove extras by SHA-1, then re-run this script:" >&2
	printf '%s\n' "${hashes}" | awk -v kc="${KEYCHAIN}" 'NF {
		print "    security delete-identity -Z " $0 " " kc
	}' >&2
	exit 1
}

half_created() {
	local hashes="$1"
	echo "error: a certificate named \"${IDENTITY}\" is in the login Keychain," >&2
	echo "  but it has no paired private key. This script will not delete or overwrite it." >&2
	echo "  SHA-1 hash(es):" >&2
	print_hashes "${hashes}" >&2
	echo "  To remove that exact certificate, then re-run this script:" >&2
	printf '%s\n' "${hashes}" | awk -v kc="${KEYCHAIN}" 'NF {
		print "    security delete-certificate -Z " $0 " " kc
	}' >&2
	exit 1
}

days_until_plus_10_years() {
	local end now
	if date -v+10y +%s >/dev/null 2>&1; then
		end="$(date -v+10y +%s)"
	else
		end="$(date -d '+10 years' +%s)"
	fi
	now="$(date +%s)"
	# Round up so notAfter is at least the same calendar date ten years on.
	echo $(( (end - now + 86399) / 86400 ))
}

pubkey_hash() {
	local cert="$1"
	local pub="${workdir}/pub.pem"
	local der="${workdir}/pub.der"
	openssl x509 -in "${cert}" -noout -pubkey >"${pub}" 2>/dev/null
	if ! openssl pkey -pubin -in "${pub}" -outform DER -out "${der}" >/dev/null 2>&1; then
		openssl rsa -pubin -in "${pub}" -outform DER -out "${der}" >/dev/null 2>&1
	fi
	openssl dgst -sha1 "${der}" 2>/dev/null | awk '{ print toupper($NF) }'
}

key_label_for_hash() {
	local want="$1"
	local raw="${workdir}/find-key.txt"
	security find-key -a "${want}" -t private "${KEYCHAIN}" >"${raw}" 2>/dev/null || true
	# macOS stores the human label in "labl". Use whatever it actually set.
	sed -n 's/.*"labl"<blob>="\([^"]*\)".*/\1/p' "${raw}" | head -n 1
}

recovery_after_import() {
	local sha="$1"
	echo "error: the new identity did not verify." >&2
	echo "  This script will not delete anything automatically." >&2
	if [ -n "${sha}" ]; then
		echo "  If a leftover certificate remains, remove it by SHA-1:" >&2
		echo "    security delete-certificate -Z ${sha} ${KEYCHAIN}" >&2
		echo "    security delete-identity -Z ${sha} ${KEYCHAIN}" >&2
	fi
	echo "  Then re-run: scripts/make-local-signing-cert.sh" >&2
}

# ----- existing state -------------------------------------------------------

identity_hashes="$(list_exact_identity_hashes)"
identity_count="$(count_lines "${identity_hashes}")"
cert_hashes="$(list_exact_cert_hashes)"
cert_count="$(count_lines "${cert_hashes}")"

if [ "${identity_count}" -gt 1 ]; then
	refuse_multiple "${identity_hashes}"
fi

if [ "${identity_count}" -eq 1 ]; then
	sha="$(printf '%s\n' "${identity_hashes}" | awk 'NF { print; exit }')"
	echo "Identity \"${IDENTITY}\" already exists."
	echo "SHA-1: ${sha}"
	exit 0
fi

if [ "${cert_count}" -ge 1 ]; then
	half_created "${cert_hashes}"
fi

# ----- create ---------------------------------------------------------------

key_pem="${workdir}/key.pem"
cert_pem="${workdir}/cert.pem"
p12="${workdir}/identity.p12"
passfile="${workdir}/p12.pass"
cnf="${workdir}/openssl.cnf"
DAYS="$(days_until_plus_10_years)"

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

openssl_quiet req -x509 -newkey rsa:2048 -sha256 -nodes \
	-keyout "${key_pem}" \
	-out "${cert_pem}" \
	-days "${DAYS}" \
	-config "${cnf}"
chmod 600 "${key_pem}" "${cert_pem}"

# Random throwaway wrapping passphrase. openssl reads it from a file.
openssl rand -hex 24 >"${passfile}"
chmod 600 "${passfile}"

legacy_args=""
if openssl pkcs12 -help 2>&1 | grep -q -- '-legacy'; then
	legacy_args="-legacy"
fi

# PKCS#12 keeps the key and certificate together so macOS creates one identity.
# shellcheck disable=SC2086
openssl_quiet pkcs12 -export ${legacy_args} \
	-inkey "${key_pem}" \
	-in "${cert_pem}" \
	-name "${IDENTITY}" \
	-out "${p12}" \
	-passout "file:${passfile}"
chmod 600 "${p12}"

echo "Importing \"${IDENTITY}\" into the login Keychain."
echo "The private key is non-exportable. Only /usr/bin/codesign is trusted to use it without a prompt."
echo "macOS may ask for your login password once."
echo "The PKCS#12 wrapping passphrase is a random throwaway passed to security import with -P;"
echo "it is not the login password, and the p12 is deleted when this script exits."

p12pass="$(cat "${passfile}")"
# -P is required: security import has no file: form for the wrapping passphrase.
# This is the throwaway value only, never the login password.
security import "${p12}" \
	-k "${KEYCHAIN}" \
	-f pkcs12 \
	-P "${p12pass}" \
	-x \
	-T /usr/bin/codesign
p12pass=""

created_sha="$(cert_sha1 "${cert_pem}")"
app_label="$(pubkey_hash "${cert_pem}")"
key_label="$(key_label_for_hash "${app_label}")"
if [ -z "${key_label}" ]; then
	recovery_after_import "${created_sha}"
	echo "  Could not find the imported private key by its public-key hash." >&2
	exit 1
fi

# Partition list on that exact key. apple: is required for Apple-signed
# /usr/bin/codesign. No -k: security prompts for the keychain password.
if ! security set-key-partition-list \
	-S apple:,codesign: \
	-s \
	-t private \
	-l "${key_label}" \
	-a "${app_label}" \
	"${KEYCHAIN}" \
	>/dev/null; then
	recovery_after_import "${created_sha}"
	echo "  Could not set the partition list on the imported key." >&2
	exit 1
fi

if ! security add-trusted-cert -p codeSign -k "${KEYCHAIN}" "${cert_pem}"; then
	echo "warning: could not set user-domain trust for code signing." >&2
	echo "  If codesign cannot find the identity, open Keychain Access," >&2
	echo "  find \"${IDENTITY}\", and set Code Signing to Always Trust." >&2
fi

valid_hashes="$(list_exact_identity_hashes -v)"
valid_count="$(count_lines "${valid_hashes}")"
if [ "${valid_count}" -ne 1 ] || ! printf '%s\n' "${valid_hashes}" | grep -Fx "${created_sha}" >/dev/null; then
	recovery_after_import "${created_sha}"
	echo "  find-identity -v -p codesigning did not list exactly one identity with SHA-1 ${created_sha}." >&2
	exit 1
fi

probe="${workdir}/codesign-probe"
if [ -x /usr/bin/true ]; then
	cp /usr/bin/true "${probe}"
elif [ -x /bin/true ]; then
	cp /bin/true "${probe}"
else
	printf 'probe\n' >"${probe}"
fi
chmod 700 "${probe}"
if ! codesign --force --sign "${created_sha}" "${probe}" >/dev/null 2>"${workdir}/codesign.err"; then
	recovery_after_import "${created_sha}"
	echo "  Test codesign --sign ${created_sha} failed." >&2
	exit 1
fi

echo
echo "Created identity \"${IDENTITY}\" (valid until the same date in 10 years)."
echo "SHA-1: ${created_sha}"
echo "Next: make all"
echo "Then rerun: protonmcp daemon install"
echo
echo "To remove it later:"
echo "  security delete-identity -Z ${created_sha} ${KEYCHAIN}"

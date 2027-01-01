#!/usr/bin/env bash
# Sign a local proto-mcp build with "proto-mcp local signing" when that
# identity exists. Missing identity is not a build failure: print one
# warning and leave the binary as the compiler produced it.
#
# The identity is resolved to its certificate SHA-1 (exact CN, login
# Keychain, valid codesigning) and codesign is invoked with that hash.
# More than one exact match is refused rather than guessed. `make all`
# (--all) warns and leaves the build unsigned in that case.
#
# Usage:
#   scripts/sign-local.sh <binary> <identifier>
#   scripts/sign-local.sh --quiet-if-missing <binary> <identifier>
#   scripts/sign-local.sh --warn-if-missing
#   scripts/sign-local.sh --all

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
IDENTITY='proto-mcp local signing'
KEYCHAIN="${HOME}/Library/Keychains/login.keychain-db"
ENTITLEMENTS="${ROOT}/scripts/protonmcp.entitlements"

warn_missing() {
	echo "warning: code-signing identity \"${IDENTITY}\" was not found." >&2
	echo "  This build is unsigned (or only ad-hoc signed), so Keychain may" >&2
	echo "  treat the next rebuild as a new program and ask for your login password." >&2
	echo "  Do not click Always Allow for an unsigned build; each rebuild would ask again." >&2
	echo "  Create the identity once with: scripts/make-local-signing-cert.sh" >&2
}

warn_multiple() {
	echo "warning: more than one valid identity named \"${IDENTITY}\" is in the login Keychain." >&2
	echo "  Refusing to guess. This build is left unsigned." >&2
	echo "  List them with: security find-identity -v -p codesigning ${KEYCHAIN}" >&2
	echo "  Remove extras by SHA-1: security delete-identity -Z <SHA-1> ${KEYCHAIN}" >&2
}

fail_multiple() {
	echo "error: more than one valid identity named \"${IDENTITY}\" is in the login Keychain." >&2
	echo "  Refusing to guess which SHA-1 to sign with." >&2
	echo "  List them with: security find-identity -v -p codesigning ${KEYCHAIN}" >&2
	echo "  Remove extras by SHA-1: security delete-identity -Z <SHA-1> ${KEYCHAIN}" >&2
}

# Sets RESOLVED_SHA and returns:
#   0 one match
#   1 none
#   2 more than one
resolve_identity() {
	RESOLVED_SHA=""
	command -v security >/dev/null 2>&1 || return 1
	local raw hashes count
	raw="$(security find-identity -v -p codesigning "${KEYCHAIN}" 2>/dev/null || true)"
	hashes="$(printf '%s\n' "${raw}" | while IFS= read -r line; do
		if [[ "${line}" =~ ^[[:space:]]*[0-9]+\)[[:space:]]([0-9A-Fa-f]{40})[[:space:]]\"([^\"]+)\" ]]; then
			if [ "${BASH_REMATCH[2]}" = "${IDENTITY}" ]; then
				printf '%s\n' "${BASH_REMATCH[1]}" | tr '[:lower:]' '[:upper:]'
			fi
		fi
	done)"
	count="$(printf '%s\n' "${hashes}" | awk 'NF { n++ } END { print n+0 }')"
	if [ "${count}" -eq 0 ]; then
		return 1
	fi
	if [ "${count}" -gt 1 ]; then
		return 2
	fi
	RESOLVED_SHA="$(printf '%s\n' "${hashes}" | awk 'NF { print; exit }')"
	return 0
}

sign_one() {
	local bin="$1"
	local ident="$2"
	if [ ! -f "${bin}" ]; then
		echo "error: cannot sign missing binary: ${bin}" >&2
		exit 1
	fi
	if ! command -v codesign >/dev/null 2>&1; then
		echo "error: codesign is required to apply \"${IDENTITY}\"." >&2
		exit 1
	fi
	# No --timestamp and no --options=runtime: those belong to the
	# Developer ID release path. Local runs must keep working.
	codesign --force \
		--sign "${RESOLVED_SHA}" \
		--identifier "${ident}" \
		--entitlements "${ENTITLEMENTS}" \
		"${bin}"
}

sign_all() {
	sign_one "${ROOT}/bin/protonmcp" "zone.dort.protonmcp.cli"
	sign_one "${ROOT}/bin/protonmcpd" "zone.dort.protonmcp.daemon"
	sign_one "${ROOT}/bin/protonmcp-shim" "zone.dort.protonmcp.shim"
	sign_one "${ROOT}/helpers/touchid/protonmcp-touchid" "zone.dort.protonmcp.touchid"
	sign_one "${ROOT}/helpers/lockwatch/protonmcp-lockwatch" "zone.dort.protonmcp.lockwatch"
}

quiet=0
mode="sign"
case "${1:-}" in
	--warn-if-missing)
		mode="warn"
		;;
	--all)
		mode="all"
		;;
	--quiet-if-missing)
		quiet=1
		shift
		;;
esac

if [ "${mode}" = "warn" ]; then
	status=0
	resolve_identity || status=$?
	if [ "${status}" -eq 1 ]; then
		warn_missing
	elif [ "${status}" -eq 2 ]; then
		warn_multiple
	fi
	exit 0
fi

if [ "${mode}" = "all" ]; then
	status=0
	resolve_identity || status=$?
	if [ "${status}" -eq 1 ]; then
		warn_missing
		exit 0
	fi
	if [ "${status}" -eq 2 ]; then
		warn_multiple
		exit 0
	fi
	sign_all
	exit 0
fi

if [ "$#" -ne 2 ]; then
	echo "usage: $0 [--quiet-if-missing] <binary> <identifier>" >&2
	echo "       $0 --warn-if-missing" >&2
	echo "       $0 --all" >&2
	exit 2
fi

status=0
resolve_identity || status=$?
if [ "${status}" -eq 1 ]; then
	if [ "${quiet}" -eq 0 ]; then
		warn_missing
	fi
	exit 0
fi
if [ "${status}" -eq 2 ]; then
	fail_multiple
	exit 1
fi

sign_one "$1" "$2"

#!/usr/bin/env bash
# Sign a local proto-mcp build with "proto-mcp local signing" when that
# identity exists. Missing identity is not a build failure: print one
# warning and leave the binary as the compiler produced it.
#
# Usage:
#   scripts/sign-local.sh <binary> <identifier>
#   scripts/sign-local.sh --quiet-if-missing <binary> <identifier>
#   scripts/sign-local.sh --warn-if-missing
#   scripts/sign-local.sh --all

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
IDENTITY='proto-mcp local signing'
ENTITLEMENTS="${ROOT}/scripts/protonmcp.entitlements"

warn_missing() {
	echo "warning: code-signing identity \"${IDENTITY}\" was not found." >&2
	echo "  This build is unsigned (or only ad-hoc signed), so Keychain may" >&2
	echo "  treat the next rebuild as a new program and ask for your login password." >&2
	echo "  Create the identity once with: scripts/make-local-signing-cert.sh" >&2
}

have_identity() {
	command -v security >/dev/null 2>&1 || return 1
	security find-identity -p codesigning 2>/dev/null | grep -F "\"${IDENTITY}\"" >/dev/null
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
		--sign "${IDENTITY}" \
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
case "${1:-}" in
	--warn-if-missing)
		if ! have_identity; then
			warn_missing
		fi
		exit 0
		;;
	--all)
		if ! have_identity; then
			warn_missing
			exit 0
		fi
		sign_all
		exit 0
		;;
	--quiet-if-missing)
		quiet=1
		shift
		;;
esac

if [ "$#" -ne 2 ]; then
	echo "usage: $0 [--quiet-if-missing] <binary> <identifier>" >&2
	echo "       $0 --warn-if-missing" >&2
	echo "       $0 --all" >&2
	exit 2
fi

if ! have_identity; then
	if [ "${quiet}" -eq 0 ]; then
		warn_missing
	fi
	exit 0
fi

sign_one "$1" "$2"

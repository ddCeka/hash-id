#!/bin/sh
set -eu

TEST_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
SRC_DIR="$TEST_DIR/../src"
BIN="$TEST_DIR/hash-id-asan"
trap 'rm -f "$BIN"' EXIT

# Build with ASan and UBSan; fail immediately on any sanitizer error
${CC:-gcc} -Wall -Wextra -Werror -g -O1 -fsanitize=address,undefined -fno-omit-frame-pointer \
	"$SRC_DIR/main.c" "$SRC_DIR/select.c" -o "$BIN" -lreadline

export ASAN_OPTIONS="detect_leaks=1:halt_on_error=1"
export UBSAN_OPTIONS="halt_on_error=1"

fail() {
	printf 'FAIL: %s\n' "$1" >&2
	exit 1
}

assert_contains() {
	output="$1"
	expected="$2"
	label="$3"
	printf '%s' "$output" | grep -F -q -- "$expected" || fail "$label (missing '$expected')"
}

assert_not_contains() {
	output="$1"
	unexpected="$2"
	label="$3"
	if printf '%s' "$output" | grep -F -q -- "$unexpected"; then
		fail "$label (unexpected '$unexpected')"
	fi
}

# No arguments -> exits non-zero with usage
if "$BIN" >/dev/null 2>&1; then
	fail "no-args should exit non-zero"
fi

# Help (-h and --help) and version (-v)
out=$("$BIN" -h)
assert_contains "$out" "Usage: $BIN" "-h usage"

out=$("$BIN" --help)
assert_contains "$out" "Usage: $BIN" "--help usage"

out=$("$BIN" -v)
assert_contains "$out" "hash-id-v1.0" "-v version"

# List supported algorithms (-l)
out=$("$BIN" -l)
assert_contains "$out" "Whirlpool" "-l Whirlpool spelling"
assert_contains "$out" "APR1" "-l APR1 spelling"
assert_not_contains "$out" "ARP1" "-l old ARP1 typo"

# Direct positional hash checks (lookup + definite + charsets)
out=$("$BIN" "5d41402abc4b2a76b9719d911017c592")
assert_contains "$out" "Charset: " "MD5 output"
assert_contains "$out" "MD5 - " "MD5 match"

out=$("$BIN" '$2y$10$abcdefghijklmnopqrstuv')
assert_contains "$out" "PHP password_hash" "definite \$2y\$"

out=$("$BIN" "0x01004086CEB6BF932BC4151A1AF1F13CD17301D70816A8886908")
assert_contains "$out" "MSSQL 2005" "MSSQL 2005 charset d"

out=$("$BIN" "ab/DEF1234567")
assert_contains "$out" "DES Crypt" "DES Crypt charset priority"

out=$("$BIN" "$(printf '\377abc')")
assert_contains "$out" "Length:" "non-ASCII input"

# Scripting mode (-s): clean output, CRLF, empty lines, overlong line
long_line=$(printf '%02000d' 0)
script_input=$(printf '5d41402abc4b2a76b9719d911017c592\r\n\n%s\n$1$abcdefgh$1234567890123456789012\n' "$long_line")
out=$(printf '%s' "$script_input" | "$BIN" -s)
assert_contains "$out" "MD5 44.10" "-s MD5 score"
assert_contains "$out" "LanManager_Hash 25.67" "-s space replacement"
assert_contains "$out" "MD5_crypt(3) 100.00" "-s definite score"

# Interactive mode (-i) via stdin pipe + empty line skip + EOF
out=$(printf '\n5d41402abc4b2a76b9719d911017c592\n' | "$BIN" -i)
assert_contains "$out" "hash-id >" "-i prompt"
assert_contains "$out" "MD5 - " "-i MD5 match"
assert_not_contains "$out" "Length: [31m0" "-i skips empty input"

printf 'ALL TESTS PASSED (ASan + UBSan clean)\n'

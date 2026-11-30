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

# 1. No arguments -> exits non-zero with usage
if "$BIN" >/dev/null 2>&1; then
	fail "no-args should exit non-zero"
fi

# 2. Help (-h and --help) and version (-v)
out=$("$BIN" -h)
assert_contains "$out" "Usage: $BIN" "-h usage"

out=$("$BIN" --help)
assert_contains "$out" "Usage: $BIN" "--help usage"

out=$("$BIN" -v)
assert_contains "$out" "hash-id-v1.0" "-v version"

# 3. List supported algorithms (-l)
out=$("$BIN" -l)
assert_contains "$out" "Whirlpool" "-l Whirlpool spelling"
assert_contains "$out" "APR1" "-l APR1 spelling"
assert_contains "$out" "Argon2id" "-l Argon2id"
assert_contains "$out" "yescrypt" "-l yescrypt"
assert_contains "$out" "SHA3-256" "-l SHA3-256"
assert_contains "$out" "BLAKE3" "-l BLAKE3"
assert_not_contains "$out" "ARP1" "-l old ARP1 typo"

# 4. Direct positional hash checks (lookup + definite + charsets)
out=$("$BIN" "5d41402abc4b2a76b9719d911017c592")
assert_contains "$out" "Charset:" "MD5 output"
assert_contains "$out" "MD5 - " "MD5 match"

# Modern raw hex hashes (56, 64, 96, 128 chars)
out=$("$BIN" "6b4e03423667dbb73b6e15454f0eb1abd4597f9a1b078e3f5b5a6bc7")
assert_contains "$out" "SHA3-224 - " "56-char SHA3-224"
assert_contains "$out" "BLAKE2b-224 - " "56-char BLAKE2b-224"

out=$("$BIN" "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae")
assert_contains "$out" "SHA3-256 - " "64-char SHA3-256"
assert_contains "$out" "BLAKE3 - " "64-char BLAKE3"
assert_contains "$out" "Keccak-256 - " "64-char Keccak-256"

out=$("$BIN" "0c63a75b845e4f7d01107d852e4c2485c51a50aaaa94fc61995e71bbee983a2ac3713831264adb47fb6bd1e058d5f004")
assert_contains "$out" "SHA3-384 - " "96-char SHA3-384"
assert_contains "$out" "BLAKE2b-384 - " "96-char BLAKE2b-384"

out=$("$BIN" "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f")
assert_contains "$out" "SHA3-512 - " "128-char SHA3-512"
assert_contains "$out" "BLAKE2b-512 - " "128-char BLAKE2b-512"
assert_contains "$out" "Keccak-512 - " "128-char Keccak-512"

# Modern password & framework prefixes
out=$("$BIN" '$2y$10$abcdefghijklmnopqrstuv')
assert_contains "$out" "bcrypt (PHP password_hash)" "definite \$2y\$"

out=$("$BIN" '$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$RdescudvJCsgt3ub+b+dWRWJTmaaJObG')
assert_contains "$out" "Argon2id" "definite Argon2id"

out=$("$BIN" '$y$j9T$abcdefghijklmnopqrstuv$1234567890123456789012345678901234567890123')
assert_contains "$out" "yescrypt" "definite yescrypt"

out=$("$BIN" 'pbkdf2_sha256$600000$abcdefgh$1234567890123456789012345678901234567890123=')
assert_contains "$out" "PBKDF2-SHA256 (Django)" "Django PBKDF2 precedes trailing ="

out=$("$BIN" 'SCRAM-SHA-256$4096:c2FsdA==$c3RvcmVk:c2VydmVy')
assert_contains "$out" "SCRAM-SHA-256 (PostgreSQL)" "PostgreSQL SCRAM-SHA-256"

out=$("$BIN" '*2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19')
assert_contains "$out" "MySQL 4.1+ (mysql_native_password)" "MySQL 4.1+ native password"

out=$("$BIN" 'md55d41402abc4b2a76b9719d911017c592')
assert_contains "$out" "MD5 (PostgreSQL)" "PostgreSQL md5"

out=$("$BIN" "0x01004086CEB6BF932BC4151A1AF1F13CD17301D70816A8886908")
assert_contains "$out" "MSSQL 2005" "MSSQL 2005 charset d"

out=$("$BIN" "ab/DEF1234567")
assert_contains "$out" "DES Crypt" "DES Crypt charset priority"

out=$("$BIN" "$(printf '\377abc')")
assert_contains "$out" "Length:" "non-ASCII input"

# 5. Scripting mode (-s): clean output, CRLF, empty lines, overlong line
long_line=$(printf '%02000d' 0)
script_input=$(printf '5d41402abc4b2a76b9719d911017c592\r\n\n%s\n$1$abcdefgh$1234567890123456789012\n' "$long_line")
out=$(printf '%s' "$script_input" | "$BIN" -s)
assert_contains "$out" "MD5 44.10" "-s MD5 score"
assert_contains "$out" "LanManager_Hash 25.67" "-s space replacement"
assert_contains "$out" "MD5_crypt(3) 100.00" "-s definite score"

# 6. Interactive mode (-i) via stdin pipe + empty line skip + EOF
out=$(printf '\n5d41402abc4b2a76b9719d911017c592\n' | "$BIN" -i)
assert_contains "$out" "hash-id >" "-i prompt"
assert_contains "$out" "MD5 - " "-i MD5 match"

printf 'ALL TESTS PASSED (ASan + UBSan clean)\n'

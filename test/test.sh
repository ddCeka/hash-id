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

if "$BIN" >/dev/null 2>&1; then
	fail "no-args should exit non-zero"
fi

out=$("$BIN" -h)
assert_contains "$out" "Usage: $BIN" "-h usage"

out=$("$BIN" --help)
assert_contains "$out" "Usage: $BIN" "--help usage"

out=$("$BIN" -v)
assert_contains "$out" "hash-id-v1.0" "-v version"

out=$("$BIN" -l)
assert_contains "$out" "Whirlpool" "-l Whirlpool spelling"
assert_contains "$out" "APR1" "-l APR1 spelling"
assert_contains "$out" "Argon2id" "-l Argon2id listed"
assert_contains "$out" "yescrypt" "-l yescrypt listed"
assert_contains "$out" "SHA3-256" "-l SHA3-256 listed"
assert_contains "$out" "BLAKE3" "-l BLAKE3 listed"
assert_contains "$out" "Kerberos 5 TGS-REP" "-l Kerberos 5 TGS-REP listed"
assert_contains "$out" "NetNTLMv2" "-l NetNTLMv2 listed"
assert_not_contains "$out" "ARP1" "-l old ARP1 typo"

out=$("$BIN" "5d41402abc4b2a76b9719d911017c592")
assert_contains "$out" "Charset:" "MD5 output"
assert_contains "$out" "MD5 - " "MD5 match"

out=$("$BIN" "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532")
assert_contains "$out" "SHA3-256" "64-char SHA3-256"
assert_contains "$out" "BLAKE3" "64-char BLAKE3"
assert_contains "$out" "Keccak-256" "64-char Keccak-256"

out=$("$BIN" "0c0855b3852cd0c08877f83d954c29089f82655833d1e2b39a8e431234567890abcdef1234567890abcdef1234567890")
assert_contains "$out" "SHA3-384" "96-char SHA3-384"

out=$("$BIN" "1e2e9fc2002b002d75198b7503210c05a1baac4560916a3c6d93bcce3a50d7f00fd395bf1647b9abb8d1afcc9c76c289b0c9383ba386a956da4b38934417789e")
assert_contains "$out" "SHA3-512" "128-char SHA3-512"

out=$("$BIN" '$2y$10$abcdefghijklmnopqrstuv')
assert_contains "$out" "PHP password_hash / bcrypt" "definite \$2y\$"

out=$("$BIN" '$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$RdescudvJCsgt3ub+b+dWRWJTmaaJObG')
assert_contains "$out" "Argon2id" "definite Argon2id"

out=$("$BIN" '$y$j9T$abcdefghijklmnopqrstuv$1234567890123456789012345678901234567890123')
assert_contains "$out" "yescrypt" "definite yescrypt"

out=$("$BIN" 'pbkdf2_sha256$600000$abcdefgh$1234567890123456789012345678901234567890123=')
assert_contains "$out" "PBKDF2-SHA256 (Django)" "Django prefix beats trailing ="

out=$("$BIN" 'SCRAM-SHA-256$4096:c29tZXNhbHQ=$c3RvcmVkS2V5:c2VydmVyS2V5')
assert_contains "$out" "SCRAM-SHA-256 (PostgreSQL)" "PostgreSQL SCRAM-SHA-256"

out=$("$BIN" "md55d41402abc4b2a76b9719d911017c592")
assert_contains "$out" "MD5 (PostgreSQL)" "PostgreSQL md5"

out=$("$BIN" "*2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19")
assert_contains "$out" "MySQL 4.1+ / MariaDB" "MySQL 4.1+"

out=$("$BIN" '$krb5tgs$23$*user$realm$spn*$11223344556677889900aabbccddeeff$00112233445566778899aabbccddeeff')
assert_contains "$out" "Kerberos 5 TGS-REP" "Kerberos 5 TGS-REP"

out=$("$BIN" '$krb5asrep$23$user@REALM:11223344556677889900aabbccddeeff$00112233445566778899aabbccddeeff')
assert_contains "$out" "Kerberos 5 AS-REP" "Kerberos 5 AS-REP"

out=$("$BIN" "WPA*01*11223344556677889900aabbccddeeff*aabbccddeeff*112233445566*53534944***")
assert_contains "$out" "WPA/WPA2 PMKID" "WPA/WPA2 PMKID"

out=$("$BIN" "admin::CORP:1122334455667788:00112233445566778899aabbccddeeff0011223344556677:8899aabbccddeeff00112233445566778899aabbccddeeff")
assert_contains "$out" "NetNTLMv1" "NetNTLMv1"

out=$("$BIN" "admin::CORP:1122334455667788:00112233445566778899aabbccddeeff:010100000000000000000000000000008899aabbccddeeff")
assert_contains "$out" "NetNTLMv2" "NetNTLMv2"

out=$("$BIN" "0x01004086CEB6BF932BC4151A1AF1F13CD17301D70816A8886908")
assert_contains "$out" "MSSQL 2005" "MSSQL 2005 charset d"

out=$("$BIN" "ab/DEF1234567")
assert_contains "$out" "DES Crypt" "DES Crypt charset priority"

out=$("$BIN" "$(printf '\377abc')")
assert_contains "$out" "Length:" "non-ASCII input"

long_line=$(printf '%02000d' 0)
script_input=$(printf '5d41402abc4b2a76b9719d911017c592\r\n\n%s\n$1$abcdefgh$1234567890123456789012\n' "$long_line")
out=$(printf '%s' "$script_input" | "$BIN" -s)
assert_contains "$out" "MD5 44.10" "-s MD5 score"
assert_contains "$out" "LanManager_Hash 25.67" "-s space replacement"
assert_contains "$out" "MD5_crypt(3) 100.00" "-s definite score"

out=$(printf '5d41402abc4b2a76b9719d911017c592\n\n' | "$BIN" -i)
assert_contains "$out" "hash-id >" "-i prompt"
assert_contains "$out" "MD5 - " "-i MD5 match"

printf 'ALL TESTS PASSED (ASan + UBSan clean)\n'

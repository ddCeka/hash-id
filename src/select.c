#include <ctype.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "select.h"

/* Prints str with spaces replaced by underscores without heap allocation */
static void
print_clean(const char *str)
{
	for (size_t i = 0; str[i] != '\0'; i++) {
		putchar(str[i] == ' ' ? '_' : str[i]);
	}
}

static int
starts_with(const char *a, const char *b)
{
	return strncmp(a, b, strlen(b)) == 0;
}

static int
is_hex_span(const char *s, size_t len)
{
	for (size_t i = 0; i < len; i++) {
		if (!isxdigit((unsigned char)s[i]))
			return 0;
	}
	return 1;
}

/* Matches user::domain:challenge:response:blob structure */
static const char *
detect_netntlm(const char *s, size_t len)
{
	const char *colons[5];
	size_t count = 0;

	for (size_t i = 0; i < len; i++) {
		if (s[i] == ':') {
			if (count == 5)
				return NULL;
			colons[count++] = &s[i];
		}
	}

	if (count != 5 || colons[0] == s || colons[1] != colons[0] + 1)
		return NULL;

	size_t chal_len = (size_t)(colons[3] - (colons[2] + 1));
	size_t resp_len = (size_t)(colons[4] - (colons[3] + 1));
	size_t blob_len = (size_t)((s + len) - (colons[4] + 1));

	if (chal_len != 16 || !is_hex_span(colons[2] + 1, chal_len))
		return NULL;
	if (!is_hex_span(colons[3] + 1, resp_len) || !is_hex_span(colons[4] + 1, blob_len))
		return NULL;

	if (resp_len == 48 && blob_len == 48)
		return "NetNTLMv1";
	if (resp_len == 32 && blob_len > 32)
		return "NetNTLMv2";

	return NULL;
}

static void
dprint(const char *name, int clean_out)
{
	if (!clean_out) {
		printf("[" RED "+" RESET "] Definite identification: "
		       RED "%s" RESET "\n", name);
	} else {
		print_clean(name);
		printf(" 100.00\n");
	}
}

static const struct {
	const char *prefix;
	const char *name;
} definite_prefixes[] = {
	{"$argon2id$",         "Argon2id"},
	{"$argon2i$",          "Argon2i"},
	{"$argon2d$",          "Argon2d"},
	{"argon2$",            "Argon2 (Django)"},
	{"$2b$",               "bcrypt"},
	{"$2a$",               "bcrypt"},
	{"$2x$",               "bcrypt"},
	{"$2y$",               "PHP password_hash / bcrypt"},
	{"bcrypt$$2b$",        "bcrypt (Django)"},
	{"bcrypt_sha256$$2b$", "bcrypt-SHA256 (Django)"},
	{"$y$",                "yescrypt"},
	{"$7$",                "scrypt"},
	{"$scrypt$",           "scrypt (PHC)"},
	{"scrypt:",            "scrypt (Werkzeug)"},
	{"$pbkdf2-sha256$",    "PBKDF2-SHA256"},
	{"$pbkdf2-sha512$",    "PBKDF2-SHA512"},
	{"pbkdf2_sha256$",     "PBKDF2-SHA256 (Django)"},
	{"pbkdf2_sha1$",       "PBKDF2-SHA1 (Django)"},
	{"pbkdf2:sha256:",     "PBKDF2-SHA256 (Werkzeug)"},
	{"SCRAM-SHA-256$",     "SCRAM-SHA-256 (PostgreSQL)"},
	{"$krb5tgs$",          "Kerberos 5 TGS-REP"},
	{"$krb5asrep$",        "Kerberos 5 AS-REP"},
	{"$krb5pa$",           "Kerberos 5 Pre-Auth"},
	{"WPA*01*",            "WPA/WPA2 PMKID"},
	{"WPA*02*",            "WPA/WPA2 EAPOL"},
	{"$cram_md5$",         "CRAM-MD5"},
	{"$P",                 "Wordpress hash"},
	{"$1$",                "MD5 crypt(3)"},
	{"$4$",                "SHA256 crypt (Cisco)"},
	{"$5$",                "SHA256 crypt(3)"},
	{"$6$",                "SHA512 crypt(3)"},
	{"$8$",                "SHA512 crypt (Cisco)"},
	{"$9$",                "scrypt (Cisco)"},
	{"$apr1$",             "APR1"},
	{"$H$",                "phpBB"},
	{"$S$",                "Drupal 7"},
	{"$A$",                "MariaDB ed25519"},
	{"sha1$",              "SHA1 Django"},
	{"{SSHA256}",          "Salted SHA-256 (LDAP)"},
	{"{SSHA512}",          "Salted SHA-512 (LDAP)"},
	{"{SSHA}",             "Salted SHA-1 (LDAP)"},
	{"{SHA}",              "SHA-1 (LDAP)"},
	{"{PBKDF2",            "PBKDF2 (LDAP)"},
};

#define NDEFINITE (sizeof(definite_prefixes) / sizeof(definite_prefixes[0]))

/* charsets:
 * a = numbers & lowercase letters only
 * b = includes '$'
 * c = includes '/'
 * d = begins with '0x0'
 * e = includes uppercase letters */
static const struct {
	const char *name;
	size_t length;
	char charset;
	double likelihood;
} hashes[] = {
	{"CRC16",                   4,   'a', 100},

	{"CRC32b",                  8,   'a', 56.84},
	{"CRC32",                   8,   'a', 22.96},
	{"ADLER32",                 8,   'a', 21.43},

	{"MD5 (half)",              16,  'a', 79.15},
	{"MySQL 3.2.3",             16,  'a', 20.85},

	{"MD5",                     32,  'a', 44.1},
	{"LanManager Hash",         32,  'a', 25.67},
	{"Windows NT-Hash",         32,  'a', 5.93},
	{"RIPEMD128",               32,  'a', 4.81},
	{"MD4",                     32,  'a', 3.16},
	{"MD2",                     32,  'a', 2.56},
	{"Tiger128,4",              32,  'a', 2.13},
	{"Tiger128,3",              32,  'a', 2.13},
	{"HAVAL128,3",              32,  'a', 2.12},
	{"MD4 HMAC",                32,  'a', 1.90},
	{"HAVAL128,4",              32,  'a', 1.89},
	{"HAVAL128,5",              32,  'a', 1.88},
	{"DomainCachedCredentials", 32,  'a', 1.34},
	{"MD5 HMAC",                32,  'a', 0.33},

	{"SHA1",                    40,  'a', 45.86},
	{"HAVAL160,4",              40,  'a', 13.83},
	{"Tiger160,3",              40,  'a',  8.99},
	{"Tiger160,4",              40,  'a',  8.81},
	{"RIPEMD160",               40,  'a',  8.18},
	{"HAVAL160,3",              40,  'a',  8.08},
	{"HAVAL160,5",              40,  'a',  6.21},

	{"Tiger192,4",              48,  'a', 31.14},
	{"Tiger192,3",              48,  'a', 19.84},
	{"HAVAL192,5",              48,  'a', 18.29},
	{"HAVAL192,4",              48,  'a', 17.67},
	{"HAVAL192,3",              48,  'a', 13.05},

	{"SHA224",                  56,  'a', 24.50},
	{"HAVAL224,4",              56,  'a', 21.00},
	{"HAVAL224,3",              56,  'a', 18.00},
	{"HAVAL224,5",              56,  'a', 17.50},
	{"SHA3-224",                56,  'a',  9.00},
	{"BLAKE2b-224",             56,  'a',  6.00},
	{"SHA-512/224",             56,  'a',  4.00},

	{"SHA256",                  64,  'a', 48.00},
	{"SHA3-256",                64,  'a',  9.50},
	{"BLAKE2b-256",             64,  'a',  7.50},
	{"BLAKE2s-256",             64,  'a',  6.50},
	{"BLAKE3",                  64,  'a',  6.00},
	{"Keccak-256",              64,  'a',  5.50},
	{"GOST Hash",               64,  'a',  4.00},
	{"Snefru-128",              64,  'a',  3.50},
	{"RIPEMD256",               64,  'a',  3.00},
	{"HAVAL256,5",              64,  'a',  2.00},
	{"HAVAL256,3",              64,  'a',  2.00},
	{"SM3",                     64,  'a',  1.50},
	{"SHA-512/256",             64,  'a',  1.00},

	{"RIPEMD320",               80,  'a', 100},

	{"SHA384",                  96,  'a', 72.00},
	{"SHA3-384",                96,  'a', 16.00},
	{"BLAKE2b-384",             96,  'a', 12.00},

	{"Whirlpool",               128, 'a', 42.00},
	{"SHA512",                  128, 'a', 24.00},
	{"SHA3-512",                128, 'a', 14.00},
	{"BLAKE2b-512",             128, 'a', 12.00},
	{"Keccak-512",              128, 'a',  8.00},

	{"FreeBSD nthash",          36,  'b', 100},

	{"CRYPT16",                 24,  'c', 100},

	{"MSSQL 2005",              54,  'd', 70.16},
	{"MSSQL 2000",              94,  'd', 29.84},
	{"MSSQL 2012+",             142, 'd', 100},

	{"DES Crypt",               13,  'e', 100},
};

#define NHASHES (sizeof(hashes) / sizeof(hashes[0]))

static int
matchcmp(const void *p0, const void *p1)
{
	double a = hashes[*(const size_t *)p0].likelihood;
	double b = hashes[*(const size_t *)p1].likelihood;

	/* Avoid double-to-int truncation on fractional differences */
	return (a < b) - (a > b);
}

void
sel(size_t length, char charset, int clean_out)
{
	size_t nmatch = 0;
	size_t matches[NHASHES];

	for (size_t i = 0; i < NHASHES; i++) {
		if (hashes[i].length == length && hashes[i].charset == charset) {
			matches[nmatch++] = i;
		}
	}

	qsort(matches, nmatch, sizeof(*matches), matchcmp);

	if (!clean_out) printf("Possible results:\n\n");

	for (size_t i = 0; i < nmatch; i++) {
		if (!clean_out) {
			printf("[" RED "%zu" RESET "] %s - " RED "%.2f%%" RESET "\n",
			       i + 1, hashes[matches[i]].name,
			       hashes[matches[i]].likelihood);
		} else {
			print_clean(hashes[matches[i]].name);
			printf(" %.2f\n", hashes[matches[i]].likelihood);
		}
	}
}

void
definite(const char *string, size_t length, int co)
{
	if (length == 0)
		return;

	for (size_t i = 0; i < NDEFINITE; i++) {
		if (starts_with(string, definite_prefixes[i].prefix)) {
			dprint(definite_prefixes[i].name, co);
			return;
		}
	}

	const char *ntlm = detect_netntlm(string, length);
	if (ntlm != NULL) {
		dprint(ntlm, co);
		return;
	}

	if (length == 35 && starts_with(string, "md5") && is_hex_span(string + 3, 32))
		dprint("MD5 (PostgreSQL)", co);
	else if (length == 41 && string[0] == '*' && is_hex_span(string + 1, 40))
		dprint("MySQL 4.1+ / MariaDB", co);
	else if (length == 65 && string[32] == ':')
		dprint("MD5 Joomla (pass:salt)", co);
	else if (string[length - 1] == '=')
		dprint("Base64 or Base32", co);
}

void
list(void)
{
	printf("\nHash-id supports:\n\n");
	for (size_t i = 0; i < NHASHES; i++) {
		puts(hashes[i].name);
	}
	for (size_t i = 0; i < NDEFINITE; i++) {
		puts(definite_prefixes[i].name);
	}
	puts("NetNTLMv1");
	puts("NetNTLMv2");
	puts("MD5 (PostgreSQL)");
	puts("MySQL 4.1+ / MariaDB");
	puts("MD5 Joomla (pass:salt)");
	puts("Base64 or Base32");
}

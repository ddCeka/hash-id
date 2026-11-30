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
	{"$P",     "Wordpress hash"},
	{"$1$",    "MD5 crypt(3)"},
	{"$5$",    "SHA256 crypt(3)"},
	{"$6$",    "SHA512 crypt(3)"},
	{"$apr1$", "APR1"},
	{"$H$",    "phpBB"},
	{"sha1$",  "SHA1 Django"},
	{"$2y$",   "PHP password_hash"},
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

	{"SHA224",                  56,  'a', 27.79},
	{"HAVAL224,4",              56,  'a', 27.18},
	{"HAVAL224,3",              56,  'a', 22.81},
	{"HAVAL224,5",              56,  'a', 22.20},

	{"SHA256",                  64,  'a', 66.07},
	{"GOST Hash",               64,  'a', 8.32},
	{"Snefru-128",              64,  'a', 7.52},
	{"RIPEMD256",               64,  'a', 6.48},
	{"HAVAL256,5",              64,  'a', 5.81},
	{"HAVAL256,3",              64,  'a', 5.77},

	{"RIPEMD320",               80,  'a', 100},

	{"SHA384",                  96,  'a', 100},

	{"Whirlpool",               128, 'a', 80.2},
	{"SHA512",                  128, 'a', 19.8},

	{"FreeBSD nthash",          36,  'b', 100},

	{"CRYPT16",                 24,  'c', 100},

	{"MSSQL 2005",              54,  'd', 70.16},
	{"MSSQL 2000",              94,  'd', 29.84},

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

	if (string[length - 1] == '=')
		dprint("Base64 or Base32", co);
	else if (length == 65 && string[32] == ':')
		dprint("MD5 Joomla (pass:salt)", co);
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
	puts("Base64 or Base32");
	puts("MD5 Joomla (pass:salt)");
}

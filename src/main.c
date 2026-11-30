#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <readline/history.h>
#include <readline/readline.h>
#include "select.h"

#define VERSION "1.0"
#define BUFFER_SIZE 1024

static int
hasUpper(const char ch[])
{
	for (int i = 0; ch[i] != '\0'; i++) {
		/* Cast prevents UB on negative char values */
		if (isupper((unsigned char)ch[i])) return 1;
	}

	return 0;
}

static void
banner(void)
{
	printf("Hash-id - Hash Identification Program - Version %s\n\n", VERSION);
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

static void
definite(const char string[], int length, int co)
{
	if (length == 0)
		return;

	if (starts_with(string, "$P"))
		dprint("Wordpress hash", co);
	else if (starts_with(string, "$1$"))
		dprint("MD5 crypt(3)", co);
	else if (starts_with(string, "$5$"))
		dprint("SHA256 crypt(3)", co);
	else if (starts_with(string, "$6$"))
		dprint("SHA512 crypt(3)", co);
	else if (string[length - 1] == '=')
		dprint("Base64 or Base32", co);
	else if (starts_with(string, "$apr1$"))
		dprint("APR1", co);
	else if (starts_with(string, "$H$"))
		dprint("phpBB", co);
	else if (starts_with(string, "sha1$"))
		dprint("SHA1 Django", co);
	else if (length == 65 && string == ':')
		dprint("MD5 Joomla (pass:salt)", co);
	else if (starts_with(string, "$2y$"))
		dprint("PHP password_hash", co);
}

static const char *
charset(const char string[])
{
	/* Check structured prefixes ('$', '0x0') before broad character classes */
	if (strchr(string, '$') != NULL)
		return "b";
	else if (starts_with(string, "0x0"))
		return "d";
	else if (hasUpper(string) == 1)
		return "e";
	else if (strchr(string, '/') != NULL)
		return "c";
	else
		return "a";
}

static void
help(const char *exename)
{
	printf("If your hash includes a dollar sign ($) or other\n"
	       "special symbols, make sure you place it in between\n"
	       "quotes.\n\n"
	       "  -i   use interactive shell\n"
	       "  -s   use scripting mode\n"
	       "  -l   list supported hashing algorithms\n"
	       "  -h   display this panel and exit\n"
	       "  -v   print version and exit\n"
	       "\nUsage: %s [HASH] [-h|-v|-l] [-i] [-s]\n",
	       exename);
}

static void
driver(const char *hash, int clean_out)
{
	int len = strlen(hash);
	const char *chars = charset(hash);

	if (!clean_out) {
		printf("Hash: " RED "%s" RESET "\n", hash);
		printf("Length: " RED "%d" RESET "\n", len);
		printf("Charset: " RED "%s" RESET "\n\n", chars);
	}

	sel(len, chars, clean_out);
	definite(hash, len, clean_out);

	printf("\n");
}

int
main(int argc, char *argv[])
{
	if (argc == 1) {
		banner();
		printf("Usage: %s [HASH] [-h|-v|-l] [-i] [-s]\n", argv);
		return EXIT_FAILURE;
	}

	if (strcmp(argv, "-h") == 0 || strcmp(argv, "--help") == 0) {
		banner();
		help(argv);
	} else if (strcmp(argv, "-l") == 0) {
		banner();
		list();
	} else if (strcmp(argv, "-i") == 0) {
		banner();
		using_history();
		rl_bind_key('\t', rl_complete);
		while (1) {
			char *hash = readline("hash-id > ");
			if (!hash) break;

			add_history(hash);
			driver(hash, 0);
			printf("--------------------------\n");
			free(hash);
		}
	} else if (strcmp(argv, "-s") == 0) {
		char buffer[BUFFER_SIZE];
		while (fgets(buffer, sizeof(buffer), stdin) != NULL) {
			size_t len = strcspn(buffer, "\r\n");
			if (buffer[len] == '\0' && !feof(stdin)) {
				/* Discard overlong line remainder instead of splitting it */
				int ch;
				while ((ch = getchar()) != '\n' && ch != EOF)
					;
				continue;
			}
			buffer[len] = '\0';
			driver(buffer, 1);
		}
	} else if (strcmp(argv, "-v") == 0) {
		printf("hash-id-v%s\n", VERSION);
	} else {
		banner();
		driver(argv, 0);
	}

	return EXIT_SUCCESS;
}

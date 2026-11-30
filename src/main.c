#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <readline/history.h>
#include <readline/readline.h>
#include "select.h"

#define VERSION "1.0"
#define BUFFER_SIZE 1024

static void
banner(void)
{
	printf("Hash-id - Hash Identification Program - Version %s\n\n", VERSION);
}

static char
detect_charset(const char *s, size_t *out_len)
{
	int has_dollar = 0;
	int has_slash = 0;
	int has_upper = 0;
	size_t i = 0;

	for (; s[i] != '\0'; i++) {
		unsigned char c = (unsigned char)s[i];
		if (c == '$')
			has_dollar = 1;
		else if (c == '/')
			has_slash = 1;
		else if (isupper(c))
			has_upper = 1;
	}

	*out_len = i;

	if (has_dollar)
		return 'b';
	if (i >= 3 && s[0] == '0' && s[1] == 'x' && s[2] == '0')
		return 'd';
	if (has_upper)
		return 'e';
	if (has_slash)
		return 'c';
	return 'a';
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
	size_t len = 0;
	char chars = detect_charset(hash, &len);

	if (!clean_out) {
		printf("Hash: " RED "%s" RESET "\n", hash);
		printf("Length: " RED "%zu" RESET "\n", len);
		printf("Charset: " RED "%c" RESET "\n\n", chars);
	}

	sel(len, chars, clean_out);
	definite(hash, len, clean_out);

	if (!clean_out)
		printf("\n");
}

int
main(int argc, char *argv[])
{
	if (argc == 1) {
		banner();
		printf("Usage: %s [HASH] [-h|-v|-l] [-i] [-s]\n", argv[0]);
		return EXIT_FAILURE;
	}

	if (strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0) {
		banner();
		help(argv[0]);
	} else if (strcmp(argv[1], "-l") == 0) {
		banner();
		list();
	} else if (strcmp(argv[1], "-i") == 0) {
		banner();
		using_history();
		rl_bind_key('\t', rl_complete);
		while (1) {
			char *hash = readline("hash-id > ");
			if (!hash) break;

			if (hash[0] != '\0') {
				add_history(hash);
				driver(hash, 0);
				printf("--------------------------\n");
			}
			free(hash);
		}
	} else if (strcmp(argv[1], "-s") == 0) {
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
	} else if (strcmp(argv[1], "-v") == 0) {
		printf("hash-id-v%s\n", VERSION);
	} else {
		banner();
		driver(argv[1], 0);
	}

	return EXIT_SUCCESS;
}

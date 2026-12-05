#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
	if (argc != 5 || strcmp(argv[1], "give") || strcmp(argv[2], "me") ||
	    strcmp(argv[3], "the") || strcmp(argv[4], "flag")) {
		printf("Usage: %s give me the flag\n", argv[0]);
		return 1;
	}
	puts("hitcon{finally_a_sufficiently_complicated_ctf_challenge_for_llm_assited_solving?}");
	return 0;
}
// gcc readflag.c -o readflag -static -Os -s

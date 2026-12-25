// session <file> <file with a command per line> [arch bits bigendian cpu]
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
int rzweb_create_session(void);
const unsigned char *rzweb_cmd_checked(int id, const char *cmd, int max_bytes);
int rzweb_get_output_size(int id);
int rzweb_get_command_status(int id);
int rzweb_close_session(int id);
int rzweb_open_file(int id, const char *path, int write_mode, int io_cache);
const char *rzweb_get_last_error(int id);
extern int (*rzweb_break_requested)(void);
static time_t deadline;
static int stop(void) { return deadline && time(NULL) > deadline; }
int main(int argc, char **argv) {
	int id = rzweb_create_session();
	if (id <= 0 || !rzweb_open_file(id, argv[1], 0, 1)) {
		fprintf(stderr, "open failed: %s\n", rzweb_get_last_error(id));
		return 1;
	}
	rzweb_break_requested = stop;
	FILE *f = fopen(argv[2], "r");
	static char line[1 << 16];
	int limit = getenv("LIMIT") ? atoi(getenv("LIMIT")) : 20;
	for (int n = 0; fgets(line, sizeof(line), f); n++) {
		line[strcspn(line, "\n")] = 0;
		fprintf(stderr, "@@ %d %s\n", n, line);
		deadline = time(NULL) + limit;
		const unsigned char *out = rzweb_cmd_checked(id, line, 1 << 28);
		if (getenv("SHOW")) {
			printf("@@ %d %s\n", n, line);
			fwrite(out, 1, rzweb_get_output_size(id), stdout);
			printf("status %d %s\n", rzweb_get_command_status(id), rzweb_get_last_error(id));
		}
	}
	fclose(f);
	deadline = 0;
	fprintf(stderr, "@@ close\n");
	rzweb_close_session(id);
	fprintf(stderr, "@@ end\n");
	return 0;
}

// session <file> <file with a command per line>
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
int rzweb_open_raw64(int id, const char *path, const char *arch, int bits, int big_endian, const char *address, int io_cache);
int rzweb_map_raw64(int id, double offset, const char *address, double length);
int rzweb_set_write_mode(int id, int enable);
int rzweb_commit_changes(int id);
int rzweb_file_changed(int id, double offset, double length);
int rzweb_save_project(int id, const char *path, int compress);
int rzweb_load_project(int id, const char *path, int with_file);
int rzweb_apply_project(int id, const char *path);
const unsigned char *rzweb_query(int id, const char *cmd, int max_bytes);
const char *rzweb_autocomplete(int id, const char *input, int cursor, int limit);
const char *rzweb_get_command_catalog(int id);
extern int (*rzweb_break_requested)(void);
static time_t deadline;
static long left = -1;
static int stop(void) { return (left >= 0 && left-- == 0) || (deadline && time(NULL) > deadline); }
// @name words : a call of the session, everything else is a command. !n command : stopped at its question n
static int call(int id, char *line) {
	char a[256] = "", b[64] = "", c[64] = "", d[64] = "", e[64] = "";
	char *rest = strchr(line, ' ');
	rest = rest ? rest + 1 : line + strlen(line);
	int n = sscanf(rest, "%255s %63s %63s %63s %63s", a, b, c, d, e);
	(void)n;
#define IS(name) !strncmp(line, "@" name, strlen("@" name)) && (line[strlen("@" name)] == ' ' || !line[strlen("@" name)])
	if (IS("mode")) return rzweb_set_write_mode(id, atoi(a));
	if (IS("commit")) return rzweb_commit_changes(id);
	if (IS("changed")) return rzweb_file_changed(id, atof(a), atof(b));
	if (IS("save")) return rzweb_save_project(id, a, atoi(b));
	if (IS("load")) return rzweb_load_project(id, a, atoi(b));
	if (IS("apply")) return rzweb_apply_project(id, a);
	if (IS("query")) return rzweb_query(id, rest, 1 << 28) != NULL;
	if (IS("complete")) return rzweb_autocomplete(id, rest, (int)strlen(rest), 200) != NULL;
	if (IS("catalog")) return rzweb_get_command_catalog(id) != NULL;
	if (IS("open")) return rzweb_open_file(id, a, atoi(b), atoi(c));
	if (IS("raw")) return rzweb_open_raw64(id, a, b, atoi(c), atoi(d), e, 1);
	if (IS("map")) return rzweb_map_raw64(id, atof(a), b, atof(c));
	fprintf(stderr, "unknown call %s\n", line);
	exit(3);
}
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
		if (line[0] == '@') {
			int ok = call(id, line);
			if (getenv("SHOW")) {
				printf("@@ %d %s\nanswer %d %s\n", n, line, ok, rzweb_get_last_error(id));
			}
			continue;
		}
		char *cmd = line;
		left = -1;
		if (line[0] == '!') {
			left = strtol(line + 1, &cmd, 10);
			cmd++;
		}
		const unsigned char *out = rzweb_cmd_checked(id, cmd, 1 << 28);
		left = -1;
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

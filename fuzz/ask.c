// ask : a session like that of the package in any native build of the engine, in the folder it is started in. a line of the input is one step:
// ":command", "o<file>" opens a file, "w<file>" opens it to write into it, "p<file>" a project, "f<file>" answers with what the file holds now, "c" closes the session. each answers "<status> <bytes> <milliseconds>" and its output.
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <rz_util/rz_file.h>
#include <rz_util/rz_interrupt.h>

int rzweb_create_session(void);
int rzweb_close_session(int id);
int rzweb_open_file(int id, const char *path, int write_mode, int io_cache);
int rzweb_load_project(int id, const char *path, int with_file);
const unsigned char *rzweb_cmd_checked(int id, const char *cmd, int max_bytes);
int rzweb_get_output_size(int id);
int rzweb_get_command_status(int id);
extern int (*rzweb_break_requested)(void);

static double deadline;

static double now(void) {
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return t.tv_sec + t.tv_nsec / 1e9;
}

static int stop(void) {
	return now() > deadline;
}

#ifdef UNPATCHED
// see native-session.c
bool __real_rz_interrupt_is_breaked(RzInterrupt *intr);
bool __wrap_rz_interrupt_is_breaked(RzInterrupt *intr) {
	if (intr && intr->cb_break) {
		intr->cb_break(intr->user);
	}
	return __real_rz_interrupt_is_breaked(intr);
}
#endif

int main(int argc, char **argv) {
	const double seconds = argc > 1 ? atof(argv[1]) : 5;
	const int limit = 1 << 26;
	char *line = NULL;
	size_t room = 0;
	ssize_t length;
	char *contents = NULL;
	int id = 0;
	rzweb_break_requested = stop;
	while ((length = getline(&line, &room, stdin)) > 0) {
		line[strcspn(line, "\n")] = 0;
		const char *output = "";
		int size = 0, status = 0;
		double start = now();
		deadline = start + seconds;
		if (line[0] == 'c') {
			status = !rzweb_close_session(id);
			id = 0;
		} else {
			if (!id) {
				id = rzweb_create_session();
			}
			if (line[0] == 'o') {
				status = !rzweb_open_file(id, line + 1, 0, 1);
			} else if (line[0] == 'w') {
				status = !rzweb_open_file(id, line + 1, 1, 0);
			} else if (line[0] == 'f') {
				size_t length = 0;
				free(contents);
				contents = rz_file_slurp(line + 1, &length);
				output = contents;
				size = length > limit ? -1 : (int)length;
			} else if (line[0] == 'p') {
				status = !rzweb_load_project(id, line + 1, 0);
			} else {
				output = (const char *)rzweb_cmd_checked(id, line + 1, limit);
				size = rzweb_get_output_size(id);
				status = rzweb_get_command_status(id);
			}
		}
		if (!output || size < 0 || size > limit) {
			output = "";
			size = 0;
			status = 9;
		}
		printf("%d %d %d\n", status, size, (int)((now() - start) * 1000));
		fwrite(output, 1, size, stdout);
		fflush(stdout);
	}
	free(contents);
	free(line);
	return 0;
}

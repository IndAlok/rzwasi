// Fixture runner for the same C adapter linked into the browser distribution.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <rz_build_version.h>
#include <rz_util/rz_interrupt.h>

int rzweb_create_session(void);
const unsigned char *rzweb_cmd_checked(int id, const char *cmd, int max_bytes);
int rzweb_get_output_size(int id);
int rzweb_get_command_status(int id);
int rzweb_close_session(int id);
int rzweb_open_file(int id, const char *path, int write_mode, int io_cache);
int rzweb_apply_project(int id, const char *path);
const char *rzweb_autocomplete(int id, const char *input, int cursor, int limit);
const char *rzweb_get_last_error(int id);
extern int (*rzweb_break_requested)(void);

// --break N lets the first command pass N checks for ctrl-c.
static long checks_left = -1;

static int out_of_checks(void) {
	if (checks_left > 0) {
		checks_left--;
		return 0;
	}
	return !checks_left;
}

// rizin never calls cb_break by itself. patches/series adds that to the package, the linker to this program.
bool __real_rz_interrupt_is_breaked(RzInterrupt *intr);
bool __wrap_rz_interrupt_is_breaked(RzInterrupt *intr) {
	if (intr && intr->cb_break) {
		intr->cb_break(intr->user);
	}
	return __real_rz_interrupt_is_breaked(intr);
}

// Compare a fixed set of handler outcomes with the browser. The length
// prefix preserves UTF-8, embedded NULs, and output cut inside a character.
static int command_contract(int id) {
	static const struct {
		const char *cmd;
		int limit;
	} cases[] = {
		{ "echo café", 64 },
		{ "echo hé世界", 5 },
		{ "echo done", 0 },
		{ "e asm.bytes=false", 64 },
		{ "zznotarealcommand", 64 },
		{ "pd fake_nonumm", 64 },
		{ "pr 9 @ 0x400000", 64 },
		{ "s", 64 }
	};
	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		const unsigned char *output = rzweb_cmd_checked(id, cases[i].cmd, cases[i].limit);
		int size = rzweb_get_output_size(id);
		int code = rzweb_get_command_status(id);
		if (!output || size < 0 || code < 0) {
			return 1;
		}
		size_t n = size < cases[i].limit ? size : cases[i].limit;
		if (printf("%d %d %zu\n", code, size, n) < 0 || fwrite(output, 1, n, stdout) != n) {
			return 1;
		}
	}
	return fflush(stdout) != 0;
}

// frame multiline reports and empty answers without a delimiter in the data.
static int run(int id, const char *step, int with_status) {
	const int limit = 1 << 26;
	const char *output;
	int size, status = 0;
	if (!strncmp(step, "@complete ", 10)) {
		output = rzweb_autocomplete(id, step + 10, (int)strlen(step + 10), 1 << 20);
		size = (int)strlen(output);
	} else {
		output = (const char *)rzweb_cmd_checked(id, step, limit);
		size = rzweb_get_output_size(id);
		status = rzweb_get_command_status(id);
	}
	if (!output || size < 0 || size > limit) {
		fprintf(stderr, "Incomplete answer to %s\n", step);
		return 0;
	}
	return (!with_status || printf("%d ", status) > 0) &&
		printf("%d\n", size) > 0 && fwrite(output, 1, size, stdout) == (size_t)size && !fflush(stdout);
}

int main(int argc, char **argv) {
	const char *project = NULL;
	int contract = 0, with_status = 0, at = 3;
	long checks = -1;
	for (; at < argc && !strncmp(argv[at], "--", 2); at++) {
		if (!strcmp(argv[at], "--command-contract")) {
			contract = 1;
		} else if (!strcmp(argv[at], "--status")) {
			with_status = 1;
		} else if (!strcmp(argv[at], "--resume") && at + 1 < argc) {
			project = argv[++at];
		} else if (!strcmp(argv[at], "--break") && at + 1 < argc) {
			checks = strtol(argv[++at], NULL, 10);
		} else {
			break;
		}
	}
	if (argc < 4 || strcmp(argv[1], RZ_VERSION) || contract != (at == argc) || (!contract && !strncmp(argv[at], "--", 2))) {
		fprintf(stderr, "Usage: %s " RZ_VERSION " FILE --command-contract\n"
			"       %s " RZ_VERSION " FILE [--status] [--resume PROJECT] [--break N] STEP...\n", argv[0], argv[0]);
		return 2;
	}
	int id = rzweb_create_session();
	if (id <= 0) {
		return 1;
	}
	int status = 1;
	if (!rzweb_open_file(id, argv[2], 0, 0)) {
		fprintf(stderr, "Fixture open failed: %s\n", rzweb_get_last_error(id));
		goto done;
	}
	if (contract) {
		status = command_contract(id);
		goto done;
	}
	if (project && !rzweb_apply_project(id, project)) {
		fprintf(stderr, "Project load failed: %s\n", rzweb_get_last_error(id));
		goto done;
	}
	rzweb_break_requested = out_of_checks;
	for (int i = at; i < argc; i++) {
		checks_left = i == at ? checks : -1;
		if (!run(id, argv[i], with_status)) {
			goto done;
		}
	}
	status = 0;
done:
	return rzweb_close_session(id) ? status : 1;
}

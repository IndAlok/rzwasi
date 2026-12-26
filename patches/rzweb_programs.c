// the same call in the native reference: there the program is a process of its own, see rzweb_programs.js.
#include <rz_util.h>
#include <rz_util/rz_subprocess.h>
#include "rzweb_programs.h"

int rzweb_program_run(const char *name, int count, const char *const *words, const ut8 *input, size_t size, ut8 **output, size_t *output_size, char **errors) {
	*output = NULL;
	*output_size = 0;
	*errors = NULL;
	int code = -1;
	// the folder may have moved since the build, so it is found from the running program
	char *self = rz_sys_pid_to_path(rz_sys_getpid());
	char *folder = self ? rz_file_dirname(self) : NULL;
	char *path = folder ? rz_str_newf("%s/../share/rizin/plugins/%s", folder, name) : NULL;
	RzSubprocess *program = NULL;
	RzSubprocessOutput *answer = NULL;
	if (!path || !rz_file_exists(path) || !rz_subprocess_init()) {
		*errors = rz_str_newf("%s does not run", rz_str_get(path));
		goto end;
	}
	program = rz_subprocess_start(path, (const char **)words, count, NULL, NULL, 0);
	if (program && (!size || rz_subprocess_stdin_write(program, input, size) == (ssize_t)size)) {
		rz_subprocess_wait(program, UT64_MAX);
		answer = rz_subprocess_drain(program);
	}
	if (!answer) {
		*errors = rz_str_newf("%s does not run", path);
		goto end;
	}
	code = answer->ret;
	*output = answer->out;
	*output_size = answer->out_len;
	*errors = (char *)answer->err;
	answer->out = answer->err = NULL;
	rz_subprocess_output_free(answer);
end:
	rz_subprocess_free(program);
	free(path);
	free(folder);
	free(self);
	return code;
}

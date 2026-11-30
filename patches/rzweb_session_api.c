#include <rz_cmd.h>
#include <rz_cons.h>
#include <rz_core.h>
#include <rz_project.h>
#include <rz_types.h>
#include <rz_util.h>

#ifdef __EMSCRIPTEN__
#include <emscripten/emscripten.h>
#else
#define EMSCRIPTEN_KEEPALIVE
#endif

#include <limits.h>
#include <stdio.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

typedef struct rzweb_session_t {
	RzCore *core;
	char *last_output;
	char *last_error;
	char *logged_error;
	char *last_completion;
	char *last_command_catalog;
	char *program; ///< path of the open program
	int handle;
	int command_status;
	int output_size;
	char file_size[21];
	bool io_cache;
	bool unused; ///< no call has asked for the core since it was made
} RzwebSession;

// rizin's console and other process globals belong to one live core. the
// browser gives each tab its own module. never let a stale handle reach a
// newer session in the same module.
static RzwebSession active_session;
#ifndef RZWEB_LAST_HANDLE
#define RZWEB_LAST_HANDLE 0
#endif
static int last_handle = RZWEB_LAST_HANDLE;
static const char *creation_error = "";

#ifdef __EMSCRIPTEN__
// linked with --wrap. rizin mostly answers a failed allocation with a shorter list, so end the call here.
// a request of 1 gib or more is left to rizin: it comes from a damaged file, or from an answer that is too large anyway.
static void *rzweb_allocated(void *block, size_t size) {
	if (!block && size && size < 1u << 30) {
		EM_ASM({ throw new Error('out of memory'); });
	}
	return block;
}

void *__real_malloc(size_t size);
void *__real_calloc(size_t count, size_t size);
void *__real_realloc(void *block, size_t size);

void *__wrap_malloc(size_t size) {
	return rzweb_allocated(__real_malloc(size), size);
}

void *__wrap_calloc(size_t count, size_t size) {
	size_t total;
	bool fits = !__builtin_mul_overflow(count, size, &total);
	return rzweb_allocated(__real_calloc(count, size), fits ? total : SIZE_MAX);
}

void *__wrap_realloc(void *block, size_t size) {
	return rzweb_allocated(__real_realloc(block, size), size);
}
#endif

EMSCRIPTEN_KEEPALIVE int rzweb_abi_version(void) {
	return 2;
}

static void rzweb_set_string(char **slot, const char *value) {
	char *copy = rz_str_dup(value ? value : "");
	free(*slot);
	*slot = copy;
}

// a file that is opened first gets the core the session came with.
static RzwebSession *opening_session(int session_id) {
	return session_id > 0 && session_id == active_session.handle ? &active_session : NULL;
}

static RzwebSession *rzweb_get_session(int session_id) {
	RzwebSession *session = opening_session(session_id);
	if (session) {
		session->unused = false;
	}
	return session;
}

// a command status only says that it failed. rizin logs the reason.
static void rzweb_log(const char *output, const char *function, const char *file, ut32 line,
	RzLogLevel level, const char *tag, const char *format, ...) {
	size_t length = strlen(output);
	fputs(output, stderr);
	if (!length || output[length - 1] != '\n') {
		fputc('\n', stderr);
	}
	if (level >= RZ_LOGLVL_ERROR && !active_session.logged_error) {
		const char *text = strstr(output, ": ");
		text = text ? text + 2 : output;
		size_t size = strcspn(text, "\n");
		active_session.logged_error = size ? rz_str_ndup(text, size) : NULL;
	}
}

static int rzweb_fail(RzwebSession *session, const char *message) {
	if (session) {
		rzweb_set_string(&session->last_error, message);
	}
	return 0;
}

static void rzweb_clear_error(RzwebSession *session) {
	if (session) {
		rzweb_set_string(&session->last_error, "");
	}
}

// rizin skips every region of more than 10 mib when it looks for strings while a file opens. older projects name 100 mib.
static void widen_string_scan(RzCore *core) {
	const ut64 limit = rz_config_get_i(core->config, "search.str.max_region_size");
	if (limit == 10 << 20 || limit == 100 << 20) {
		rz_config_set_i(core->config, "search.str.max_region_size", 512 << 20);
	}
}

#ifdef __EMSCRIPTEN__
EM_JS(int, break_requested, (double written), {
	return Module['breakRequested'] ? +Module['breakRequested'](written) : 0;
});

// from the output-limit patch, the console of the reference keeps everything.
static void limit_output(RzConsContext *output, size_t limit) {
	output->limit = limit;
}

static ut64 dropped_output(const RzConsContext *output) {
	return output->dropped;
}

// text that a filter or a file takes is no answer yet
static double written_output(const RzConsContext *output) {
	return output->limit ? (double)output->buffer_len + output->dropped : 0;
}
#else
int (*rzweb_break_requested)(void);
static int break_requested(double written) {
	return rzweb_break_requested ? rzweb_break_requested() : 0;
}

static void limit_output(RzConsContext *output, size_t limit) {}

static ut64 dropped_output(const RzConsContext *output) {
	return 0;
}

static double written_output(const RzConsContext *output) {
	return 0;
}
#endif

// ctrl-c for a thread that cannot receive signals. rizin asks here wherever it checks for one.
static void poll_break(void *user) {
	RzCore *core = user;
	RzInterrupt *intr = core->intr;
	if (!intr->is_breaked && break_requested(core->cons ? written_output(core->cons->context) : 0)) {
		rz_interrupt_raise(intr);
	}
}

static void rzweb_apply_defaults(RzCore *core) {
	char *result = rz_core_cmd_str(core,
		"e scr.color=0;"
		"e scr.interactive=false;"
		"e scr.prompt=false;"
		"e scr.utf8=false;"
		"e scr.utf8.curvy=false;"
		"e scr.pager=");
	free(result);
	// a view that waits for a key would never return.
	rz_config_set_readonly(core->config, "scr.interactive", true);
}

// `o` and `op` make another file the current one, the program stays the one that the session opened.
static RzCoreFile *program_file(const RzwebSession *session) {
	RzCore *core = session->core;
	RzListIter *it;
	RzCoreFile *file;
	rz_list_foreach (core->files, it, file) {
		const RzIODesc *desc = rz_io_desc_get(core->io, file->fd);
		if (desc && session->program && !strcmp(desc->uri, session->program)) {
			return file;
		}
	}
	return NULL;
}

// a project stores the i/o settings of the session that saved it. they would let a read-only session keep writes.
static void keep_io_settings(RzwebSession *session) {
	RzCore *core = session->core;
	const RzCoreFile *program = program_file(session);
	const RzIODesc *desc = program ? rz_io_desc_get(core->io, program->fd) : NULL;
	rz_config_set_b(core->config, "io.cache", session->io_cache && desc && (desc->perm & RZ_PERM_W));
	// this also turns io.va on.
	rz_config_set_b(core->config, "cfg.debug", false);
}

// a `cmd.depth` below 1 refuses every later command, also the one that takes it back.
static void keep_commands(RzCore *core) {
	RzConsContext *context = core->cons->context;
	context->cmd_depth = RZ_MAX(context->cmd_depth, 1);
}

// only an engine with plugins has it.
extern void rzweb_plugin_note(const char *file, const char *reason) __attribute__((weak));

// the plugins that a person put where rizin looks for them. one can bring a file format, so they come before every file.
static void open_own_plugins(RzCore *core) {
	char *folder = &rzweb_plugin_note ? rz_path_home_prefix(RZ_PLUGINS) : NULL;
	RzList *files = folder && rz_file_is_directory(folder) ? rz_sys_dir(folder) : NULL;
	if (!files) {
		free(folder);
		return;
	}
	rz_list_sort(files, (RzListComparator)strcmp, NULL);
	// `oc` comes here too, and what it logged is for the one who typed it.
	char *logged = active_session.logged_error;
	active_session.logged_error = NULL;
	RzListIter *it;
	const char *name;
	rz_list_foreach (files, it, name) {
		if (!rz_str_endswith(name, "." RZ_LIB_EXT)) {
			continue;
		}
		char *path = rz_file_path_join(folder, name);
		RZ_FREE(active_session.logged_error);
		// what stays when it ends the engine.
		rzweb_plugin_note(name, "It stopped the engine while it was loaded.");
		const bool loaded = rz_lib_open(core->lib, path);
		rzweb_plugin_note(name, loaded ? "" : active_session.logged_error ? active_session.logged_error : "Rizin has no use for a plugin of this kind.");
		free(path);
	}
	free(active_session.logged_error);
	active_session.logged_error = logged;
	rz_list_free(files);
	free(folder);
}

// a bit rizin does not use. a new configuration comes without it.
#define SETTINGS_DONE 0x10000

// `oc` starts the core over and `e-` the settings, and then none of this is left.
static void prepare_core(RzwebSession *session) {
	RzCore *core = session->core;
	keep_commands(core);
	if (core->intr->cb_break != poll_break) {
		core->intr->cb_break = poll_break;
		rz_lib_open_linked(core->lib);
		open_own_plugins(core);
	}
	RzConfigNode *mark = rz_config_node_get(core->config, "scr.interactive");
	if (mark && !(mark->flags & SETTINGS_DONE)) {
		mark->flags |= SETTINGS_DONE;
		rzweb_apply_defaults(core);
		keep_io_settings(session);
	}
	// `Po` brings the limit of the official program back.
	widen_string_scan(core);
}

static bool rzweb_reset_core(RzwebSession *session) {
	if (!session) {
		return false;
	}
	if (session->unused) {
		session->unused = false;
		return true;
	}
	if (session->core) {
		rz_core_task_sync_end(&session->core->tasks);
		rz_core_free(session->core);
		session->core = NULL;
	}
	session->core = rz_core_new();
	if (!session->core) {
		rzweb_set_string(&session->last_error, "Failed to allocate Rizin core");
		return false;
	}
	// the commands of a session run as the main task, as those of the program do.
	rz_core_task_sync_begin(&session->core->tasks);
	free(session->last_output);
	session->last_output = NULL;
	session->command_status = -1;
	session->output_size = 0;
	prepare_core(session);
	rzweb_clear_error(session);
	return true;
}

static const char *rzweb_empty_completion_json(RzwebSession *session) {
	const char *payload = "{\"start\":0,\"end\":0,\"endString\":\"\",\"options\":[]}";
	if (!session) {
		return payload;
	}
	rzweb_set_string(&session->last_completion, payload);
	return session->last_completion ? session->last_completion : payload;
}

static bool rzweb_add_command_catalog_entry(RzCmd *cmd, const RzCmdDesc *desc, void *user) {
	return !desc->help || rz_cmd_get_help_json(cmd, desc, user);
}

EMSCRIPTEN_KEEPALIVE int rzweb_create_session(void) {
	RzwebSession *session = &active_session;
	if (session->handle) {
		creation_error = "A session is already active in this module";
		return 0;
	}
	if (last_handle == INT_MAX) {
		creation_error = "Session handles exhausted. Reload the module";
		return 0;
	}
	// a second registration would print every message twice.
	rz_log_del_callback(rzweb_log);
	rz_log_add_callback(rzweb_log);
	if (!rzweb_reset_core(session)) {
		creation_error = "Failed to initialize Rizin";
		free(session->last_error);
		free(session->logged_error);
		memset(session, 0, sizeof(*session));
		return 0;
	}
	creation_error = "";
	session->command_status = -1;
	session->unused = true;
	session->handle = ++last_handle;
	return session->handle;
}

EMSCRIPTEN_KEEPALIVE int rzweb_close_session(int session_id) {
	RzwebSession *session = rzweb_get_session(session_id);
	if (!session) {
		return 0;
	}

	if (session->core) {
		rz_core_task_sync_end(&session->core->tasks);
		rz_core_free(session->core);
	}
	free(session->last_output);
	free(session->last_error);
	free(session->logged_error);
	free(session->last_completion);
	free(session->last_command_catalog);
	free(session->program);
	memset(session, 0, sizeof(*session));
	return 1;
}

EMSCRIPTEN_KEEPALIVE const char *rzweb_get_last_error(int session_id) {
	RzwebSession *session = rzweb_get_session(session_id);
	if (!session) {
		return session_id == 0 ? creation_error : "Invalid or closed session";
	}
	return session->last_error ? session->last_error : "";
}

// UT64_MAX keeps the base the file asks for.
static int open_file(RzwebSession *session, const char *file_path, int write_mode, int io_cache, ut64 base) {
	if (!session || !file_path || !*file_path) {
		return rzweb_fail(session, "Missing file path");
	}
	if (!rzweb_reset_core(session)) {
		return 0;
	}
	rzweb_set_string(&session->program, file_path);

	session->io_cache = io_cache != 0;
	char *io_cache_result = rz_core_cmd_str(session->core, write_mode && io_cache ? "e io.cache=true" : "e io.cache=false");
	free(io_cache_result);

	// match the Linux x86-64 reference for headerless input. recognized
	// formats override this fallback during bin load.
	rz_config_set(session->core->config, "asm.arch", "x86");
	rz_config_set_i(session->core->config, "asm.bits", 64);
	rz_config_set(session->core->config, "asm.cpu", "x86");
	// match the CLI descriptor flags so headerless maps participate in analysis.
	const int perms = write_mode ? RZ_PERM_RWX : RZ_PERM_RX;
	const bool opened = base == UT64_MAX
		? rz_core_file_open_load(session->core, file_path, 0, perms, write_mode != 0)
		: rz_core_file_open(session->core, file_path, perms, 0) && rz_core_bin_load(session->core, file_path, base);
	if (!opened) {
		return rzweb_fail(session, "Failed to open and load binary");
	}

	// binary loaders can leave the symbols flag space selected. the CLI
	// clears it before running user commands (librz/main/rizin.c).
	rz_flag_space_set(session->core->flags, NULL);

	// follow the CLI startup seek, including objects without entry0.
	RzBinObject *obj = rz_bin_cur_object(session->core->bin);
	if (obj && !obj->regstate) {
		const RzFlagItem *entry = rz_flag_get(session->core->flags, "entry0");
		rz_core_seek(session->core, entry ? entry->offset : rz_bin_get_first_entrypoint(obj), true);
	}
	rzweb_clear_error(session);
	return 1;
}

EMSCRIPTEN_KEEPALIVE int rzweb_open_file(int session_id, const char *file_path, int write_mode, int io_cache) {
	return open_file(opening_session(session_id), file_path, write_mode, io_cache, UT64_MAX);
}

// the start options of the official program that reach into opening a file, one in each line: its letter and then its value.
typedef struct start_options_t {
	RzList /*<char *>*/ *lines;
	const char *arch;
	const char *bits;
	const char *os;
	const char *endian;
	const char *seek;
	ut64 base; ///< UT64_MAX keeps the base the file asks for
	ut64 map;
	int raw; ///< -n, or -nn when it is 2
	int no_strings;
	bool whole;
	int perms;
} StartOptions;

static int refuse_option(RzwebSession *session, const char *line, const char *reason) {
	char *message = rz_str_newf("-%c %s: %s", *line, line + 1, reason);
	rzweb_fail(session, message ? message : reason);
	free(message);
	return 0;
}

static bool set_option(RzwebSession *session, const char *line, const char *name, const char *value) {
	if (rz_config_node_get(session->core->config, name) && rz_config_set(session->core->config, name, value)) {
		return true;
	}
	return refuse_option(session, line, "Rizin does not take this value");
}

static bool set_line(RzwebSession *session, const char *line) {
	const char *is = strchr(line, '=');
	char *name = is ? rz_str_ndup(line + 1, is - line - 1) : NULL;
	const bool set = name ? set_option(session, line, name, is + 1) : refuse_option(session, line, "write it as name=value");
	free(name);
	return set;
}

// librz/main/rizin.c, the loop over the arguments.
static bool read_options(RzwebSession *session, StartOptions *o) {
	RzCore *core = session->core;
	RzListIter *iter;
	const char *line;
	rz_list_foreach (o->lines, iter, line) {
		const char *value = line + 1;
		switch (*line) {
		case '\0': break; // no options at all are one empty line
		case 'a': o->arch = line; break;
		case 'b': o->bits = line; break;
		case 'k': o->os = line; break;
		case 'E': o->endian = line; break;
		case 's': o->seek = line; break;
		case 'f': o->whole = true; break;
		case 'z': o->no_strings++; break;
		case 'u': rz_config_set_b(core->config, "bin.filter", false); break;
		case 'X': rz_config_set_b(core->config, "bin.usextr", false); break;
		case 'M': rz_config_set_b(core->config, "bin.demangle", false); break;
		case 'e':
			if (!set_line(session, line)) {
				return false;
			}
			break;
		case 'B':
		case 'm':
			if (!rz_num_math_ut64_checked(core->num, value, *line == 'B' ? &o->base : &o->map)) {
				return refuse_option(session, line, "this is no address");
			}
			if (*line == 'm') {
				o->seek = line;
				rz_config_set_i(core->config, "file.offset", o->map);
			}
			break;
		case 'n':
			o->raw = RZ_MIN(o->raw + 1, 2);
			rz_config_set_b(core->config, "file.info", false);
			break;
		case 'x':
			o->perms &= ~RZ_PERM_X;
			rz_config_set_b(core->config, "io.exec", false);
			break;
		case 'I':
		case 'F':
			break;
		default:
			return refuse_option(session, line, "unknown option");
		}
	}
	rz_list_foreach (o->lines, iter, line) {
		if (*line == 'I' && (!rz_file_exists(line + 1) || !rz_core_run_script(core, line + 1))) {
			return refuse_option(session, line, "cannot run this script");
		}
	}
	rz_list_foreach (o->lines, iter, line) {
		if (*line == 'F') {
			if (!ht_sp_find(core->bin->plugins, line + 1, NULL)) {
				return refuse_option(session, line, "Rizin has no loader of this name");
			}
			rz_bin_force_plugin(core->bin, line + 1);
		}
	}
	if (o->no_strings == 1) {
		rz_config_set_b(core->config, "bin.strings", false);
	}
	return true;
}

// before the file is loaded and again after it, because a loader sets its own.
static bool set_target(RzwebSession *session, const StartOptions *o) {
	RzConfig *config = session->core->config;
	if (o->arch) {
		rz_config_set(config, "asm.arch", o->arch + 1);
	}
	if (o->bits) {
		rz_config_set(config, "asm.bits", o->bits + 1);
	}
	// a processor of 4 bits is refused until its size is set.
	if (o->arch && strcmp(rz_config_get(config, "asm.arch"), o->arch + 1)) {
		return refuse_option(session, o->arch, "Rizin has no processor of this name");
	}
	if (o->bits) {
		// rizin also takes 77 for a processor of 64, because one bit is the same.
		const int bits = atoi(o->bits + 1);
		if (bits < 1 || bits & (bits - 1) || rz_config_get_i(config, "asm.bits") != bits) {
			return refuse_option(session, o->bits, "the processor does not have this size");
		}
	}
	if (o->os && !set_option(session, o->os, "asm.os", o->os + 1)) {
		return false;
	}
	if (o->endian) {
		rz_config_set_b(config, "cfg.bigendian", !strcmp(o->endian + 1, "big"));
	}
	return true;
}

static bool set_again(RzwebSession *session, const StartOptions *o) {
	RzListIter *iter;
	const char *line;
	rz_list_foreach (o->lines, iter, line) {
		if (*line == 'e' && !set_line(session, line)) {
			return false;
		}
	}
	return true;
}

// librz/main/rizin.c from the first file argument to the last seek.
static bool open_started(RzwebSession *session, const char *path, StartOptions *o) {
	RzCore *core = session->core;
	RzCoreFile *file = rz_core_file_open(core, path, o->perms, o->map);
	RzIODesc *desc = file ? rz_io_desc_get(core->io, file->fd) : NULL;
	if (!desc) {
		return rzweb_fail(session, "Failed to open and load binary");
	}
	desc->perm |= o->perms & RZ_PERM_X;
	if (!o->raw) {
		rz_core_bin_load(core, desc->name, o->base);
	} else {
		RzIOMap *map = rz_io_map_new(core->io, desc->fd, o->perms, 0, o->map, rz_io_desc_size(desc));
		// a write session looks for the maps of the file there.
		if (!map || !rz_pvector_push(&file->maps, map)) {
			return rzweb_fail(session, "-m: the file does not fit at this address");
		}
		if (o->raw == 2) {
			rz_core_bin_load_structs(core, desc->name);
		}
	}
	if (o->map && rz_config_get_b(core->config, "file.info")) {
		RzIODesc *current = rz_io_desc_get(core->io, rz_io_fd_get_current(core->io));
		if (current) {
			RzBinOptions opt;
			opt.sz = 1024 * 1024;
			rz_core_bin_options_init(core, &opt, current->fd, o->map, 0);
			rz_core_bin_apply_all_info(core, rz_bin_open_io(core->bin, &opt));
		}
	}
	if (o->map) {
		rz_core_seek(core, o->map, true);
	}
	if (!set_target(session, o) || !set_again(session, o)) {
		return false;
	}
	RzBinObject *obj = rz_bin_cur_object(core->bin);
	if (obj && !obj->regstate) {
		const RzFlagItem *entry = rz_flag_get(core->flags, "entry0");
		rz_core_seek(core, entry ? entry->offset : rz_bin_get_first_entrypoint(obj), true);
	}
	if (o->seek) {
		ut64 seek;
		if (!rz_num_math_ut64_checked(core->num, o->seek + 1, &seek)) {
			return refuse_option(session, o->seek, "there is no such address or name in this file");
		}
		rz_core_seek(core, seek, true);
	}
	if (o->whole) {
		rz_core_block_size(core, rz_io_desc_size(desc));
	}
	if (!set_again(session, o)) {
		return false;
	}
	rz_flag_space_set(core->flags, NULL);
	if (o->perms & RZ_PERM_W) {
		void **it;
		rz_pvector_foreach (rz_io_maps(core->io), it) {
			((RzIOMap *)*it)->perm |= RZ_PERM_W;
		}
	}
	rz_core_block_read(core);
	return true;
}

// opens a file as the official program does with these options.
EMSCRIPTEN_KEEPALIVE int rzweb_open_with(int session_id, const char *file_path, const char *options, int write_mode, int io_cache) {
	RzwebSession *session = opening_session(session_id);
	if (!session || !file_path || !*file_path || !options) {
		return rzweb_fail(session, "Missing file path");
	}
	if (!rzweb_reset_core(session)) {
		return 0;
	}
	rzweb_set_string(&session->program, file_path);
	session->io_cache = io_cache != 0;
	RzConfig *config = session->core->config;
	rz_config_set_b(config, "io.cache", write_mode && io_cache);
	// the defaults of the linux x86-64 reference.
	rz_config_set(config, "asm.arch", "x86");
	rz_config_set_i(config, "asm.bits", 64);
	rz_config_set(config, "asm.cpu", "x86");
	char *text = rz_str_dup(options);
	StartOptions o = {
		.lines = text ? rz_str_split_list(text, "\n", 0) : NULL,
		.base = UT64_MAX,
		.perms = write_mode ? RZ_PERM_RWX : RZ_PERM_RX
	};
	const bool opened = o.lines && read_options(session, &o) && set_target(session, &o) && open_started(session, file_path, &o);
	rz_list_free(o.lines);
	free(text);
	if (opened) {
		rzweb_clear_error(session);
	}
	return opened;
}

// parse the entire literal. reject signed values, expressions and overflow.
static bool parse_address(const char *s, ut64 *value) {
	if (!s || !*s) {
		return false;
	}
	int radix = 10;
	if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
		radix = 16;
		s += 2;
	}
	if (!*s) {
		return false;
	}
	ut64 n = 0;
	for (; *s; s++) {
		int d = *s >= '0' && *s <= '9' ? *s - '0'
			: *s >= 'a' && *s <= 'f' ? *s - 'a' + 10
			: *s >= 'A' && *s <= 'F' ? *s - 'A' + 10 : -1;
		if (d < 0 || d >= radix || n > (UT64_MAX - d) / radix) {
			return false;
		}
		n = n * radix + d;
	}
	*value = n;
	return true;
}

static bool exact_number(double n) {
	return n >= 0 && n <= 9007199254740991.0 && (double)(ut64)n == n;
}

// equivalent to the CLI's -n, -m, -a and -b options.
static int open_raw(RzwebSession *session, const char *file_path, const char *arch, int bits, int big_endian, ut64 base, int io_cache, ut64 limit) {
	if (!session || !file_path || !*file_path || !arch || !*arch || base >= limit) {
		return rzweb_fail(session, "Invalid raw input or base");
	}
	if (!rzweb_reset_core(session)) {
		return 0;
	}
	rzweb_set_string(&session->program, file_path);
	RzCore *core = session->core;
	session->io_cache = io_cache != 0;
	rz_config_set_b(core->config, "io.cache", false);
	rz_config_set_b(core->config, "io.va", true);
	const int perms = RZ_PERM_RX;
	RzCoreFile *file = rz_core_file_open(core, file_path, perms, base);
	if (!file) {
		return rzweb_fail(session, "Cannot open raw input");
	}
	RzIODesc *desc = rz_io_desc_get(core->io, file->fd);
	ut64 size = desc ? rz_io_desc_size(desc) : 0;
	RzIOMap *map = size && size <= limit - base
		? rz_io_map_new(core->io, file->fd, perms, 0, base, size) : NULL;
	if (!map || !rz_pvector_push(&file->maps, map)) {
		return rzweb_fail(session, "Cannot map raw input at this address");
	}
	// a processor of 4 bits is refused until its size is set, so only the result counts.
	rz_config_set(core->config, "asm.arch", arch);
	rz_config_set_i(core->config, "asm.bits", bits);
	rz_config_set_b(core->config, "cfg.bigendian", big_endian != 0);
	if (strcmp(rz_config_get(core->config, "asm.arch"), arch) ||
		rz_config_get_i(core->config, "asm.bits") != bits ||
		rz_config_get_b(core->config, "cfg.bigendian") != (big_endian != 0)) {
		return rzweb_fail(session, "Unsupported raw target");
	}
	rz_core_seek(core, base, true);
	rzweb_clear_error(session);
	return 1;
}

EMSCRIPTEN_KEEPALIVE int rzweb_open_raw(int session_id, const char *file_path, const char *arch, int bits, int big_endian, double address, int io_cache) {
	RzwebSession *session = opening_session(session_id);
	if (!exact_number(address)) {
		return rzweb_fail(session, "Expected an exact base");
	}
	return open_raw(session, file_path, arch, bits, big_endian, (ut64)address, io_cache, 9007199254740991ULL);
}

// an empty architecture loads the detected format at this base, like the cli's -B.
EMSCRIPTEN_KEEPALIVE int rzweb_open_raw64(int session_id, const char *file_path, const char *arch, int bits, int big_endian, const char *address, int io_cache) {
	RzwebSession *session = opening_session(session_id);
	ut64 base;
	if (!parse_address(address, &base) || base == UT64_MAX) {
		return rzweb_fail(session, "Invalid uint64 base");
	}
	if (arch && !*arch) {
		return open_file(session, file_path, 0, io_cache, base);
	}
	return open_raw(session, file_path, arch, bits, big_endian, base, io_cache, UT64_MAX);
}

// the initial descriptor owns the first map at file offset zero. append
// additional file-backed spans before loading a project or enabling writes.
static int map_raw(RzwebSession *session, double offset, ut64 address, double length, ut64 limit) {
	if (!session || !session->core || !session->core->file ||
		!exact_number(offset) || !exact_number(length) || length == 0 ||
		(ut64)offset + (ut64)length > 9007199254740991ULL || (ut64)length > limit - address) {
		return rzweb_fail(session, "Invalid raw region");
	}
	RzCore *core = session->core;
	RzCoreFile *file = core->file;
	RzIODesc *desc = rz_io_desc_get(core->io, file->fd);
	if (!desc || (ut64)offset + (ut64)length > rz_io_desc_size(desc)) {
		return rzweb_fail(session, "Raw region extends beyond file");
	}
	if (!offset) {
		RzIOMap *first = rz_pvector_len(&file->maps) == 1 ? rz_pvector_at(&file->maps, 0) : NULL;
		if (!first || first->itv.addr != address || !rz_io_map_resize(core->io, first->id, (ut64)length)) {
			return rzweb_fail(session, "Cannot resize initial region");
		}
	} else {
		RzIOMap *map = rz_io_map_new(core->io, file->fd, RZ_PERM_RX, (ut64)offset, address, (ut64)length);
		if (!map || !rz_pvector_push(&file->maps, map)) {
			return rzweb_fail(session, "Cannot add raw region");
		}
	}
	rz_core_block_read(core);
	rzweb_clear_error(session);
	return 1;
}

EMSCRIPTEN_KEEPALIVE int rzweb_map_raw(int session_id, double offset, double address, double length) {
	RzwebSession *session = rzweb_get_session(session_id);
	if (!exact_number(address)) {
		return rzweb_fail(session, "Expected an exact address");
	}
	return map_raw(session, offset, (ut64)address, length, 9007199254740991ULL);
}

EMSCRIPTEN_KEEPALIVE int rzweb_map_raw64(int session_id, double offset, const char *address, double length) {
	RzwebSession *session = rzweb_get_session(session_id);
	ut64 base;
	if (!parse_address(address, &base)) {
		return rzweb_fail(session, "Invalid uint64 region address");
	}
	return map_raw(session, offset, base, length, UT64_MAX);
}

// binary editing helpers. patching itself goes through rzweb_cmd (wx/wa/w).

// relocated files are read through a view of the same size. what is written to it reaches the file.
static bool relocated_view(const RzIODesc *desc) {
	return !strcmp(desc->plugin->name, "vfile") && rz_str_endswith(desc->uri, "/patched");
}

// reopen the descriptor in place. the core-level oo path discards bin info
// and in 0.9.1 returns the loadbin result even when no reload was requested.
EMSCRIPTEN_KEEPALIVE int rzweb_set_write_mode(int session_id, int enable) {
	RzwebSession *session = rzweb_get_session(session_id);
	if (!session || !session->core) {
		return 0;
	}
	RzCore *core = session->core;
	RzCoreFile *program = program_file(session);
	const int current = rz_io_fd_get_current(core->io);
	if (!program || !rz_io_reopen(core->io, program->fd, enable ? RZ_PERM_RWX : RZ_PERM_RX, 0)) {
		return rzweb_fail(session, "Cannot reopen file with requested permissions");
	}
	RzIODesc *desc = rz_io_desc_get(core->io, program->fd);
	if (!desc || !!(desc->perm & RZ_PERM_W) != !!enable) {
		return rzweb_fail(session, "File permissions did not change");
	}
	// the file does not list the map of a headerless image.
	void **it;
	rz_pvector_foreach (rz_io_maps(core->io), it) {
		RzIOMap *map = *it;
		RzIODesc *target = rz_io_desc_get(core->io, map->fd);
		if (!target || (target != desc && !(relocated_view(target) && rz_pvector_contains(&program->maps, map)))) {
			continue;
		}
		if (enable) {
			map->perm |= RZ_PERM_W;
			target->perm |= RZ_PERM_W;
		} else {
			map->perm &= ~RZ_PERM_W;
			target->perm &= ~RZ_PERM_W;
		}
	}
	// going back to the program looks for its virtual files by their permissions and opens those again that differ.
	rz_pvector_foreach (&program->extra_files, it) {
		RzIODesc *extra = *it;
		if (!strcmp(extra->plugin->name, "vfile")) {
			extra->perm = desc->perm;
		}
	}
	rz_io_use_fd(core->io, current);
	rz_config_set_b(core->config, "io.cache", enable && session->io_cache);
	rz_core_block_read(core);
	rzweb_clear_error(session);
	return 1;
}

// read file bytes up to the end of one map. a relocated view would show other bytes.
static int read_saved(const RzwebSession *session, ut64 at, ut8 *bytes, ut64 size) {
	const RzCore *core = session->core;
	RzIO *io = core->io;
	if (!io->va) {
		return rz_io_fd_read_at(io, core->file->fd, at, bytes, size);
	}
	const RzSkylineItem *part = rz_skyline_get_item(&io->map_skyline, at);
	const RzIOMap *map = part ? part->user : NULL;
	const RzIODesc *desc = map ? rz_io_desc_get(io, map->fd) : NULL;
	if (!desc) {
		return 0;
	}
	size = RZ_MIN(size, part->itv.size - (at - part->itv.addr));
	const RzCoreFile *program = relocated_view(desc) ? program_file(session) : NULL;
	return rz_io_fd_read_at(io, program ? program->fd : map->fd, at - map->itv.addr + map->delta, bytes, size);
}

// compare the visible part of each cached write with what the file kept.
static bool changes_saved(const RzwebSession *session, ut64 *lost) {
	RzCore *core = session->core;
	const int va = core->io->va;
	bool saved = true;
	const RzSkylineItem *part;
	rz_vector_foreach (&core->io->cache_skyline.v, part) {
		const RzIOCache *entry = part->user;
		ut8 kept[1024];
#ifdef __EMSCRIPTEN__
		core->io->va = entry->va; // from the cached-edits patch
#endif
		for (ut64 done = 0; saved && done < part->itv.size;) {
			const ut64 at = part->itv.addr + done;
			const int count = read_saved(session, at, kept, RZ_MIN(part->itv.size - done, sizeof(kept)));
			saved = count > 0;
			*lost = at;
			for (int i = 0; saved && i < count; i++) {
				saved = kept[i] == entry->data[at - entry->itv.addr + i];
				*lost = at + i;
			}
			done += count;
		}
		if (!saved) {
			break;
		}
	}
	core->io->va = va;
	return saved;
}

// commit cached writes to the file (wci). needs the file open read-write.
// bytes the file cannot hold are dropped, or they would fail every later commit.
EMSCRIPTEN_KEEPALIVE int rzweb_commit_changes(int session_id) {
	RzwebSession *session = rzweb_get_session(session_id);
	if (!session || !session->core) {
		return 0;
	}
	RzIO *io = session->core->io;
	ut64 lost = 0;
	rz_io_cache_commit(io, 0, UT64_MAX);
	const bool complete = changes_saved(session, &lost);
	// a later physical edit must not be shadowed or replayed by an old entry.
	rz_io_cache_reset(io, io->cached);
	rz_core_block_read(session->core);
	if (!complete) {
		char message[48];
		snprintf(message, sizeof(message), "Cannot write at 0x%" PFMT64x, lost);
		return rzweb_fail(session, message);
	}
	rzweb_clear_error(session);
	return 1;
}

// the page wrote to the open file. send the event that an engine write sends.
EMSCRIPTEN_KEEPALIVE int rzweb_file_changed(int session_id, double offset, double length) {
	RzwebSession *session = rzweb_get_session(session_id);
	if (!session || !session->core || !exact_number(offset) || !exact_number(length)) {
		return rzweb_fail(session, "Invalid file range");
	}
	// the length of an event has 32 bits.
	const ut64 end = (ut64)offset + (ut64)length;
	for (ut64 at = (ut64)offset; at < end; at += 1 << 30) {
		RzEventIOWrite change = { at, NULL, RZ_MIN(1 << 30, end - at) };
		rz_event_send(session->core->io->event, RZ_EVENT_IO_WRITE, &change);
	}
	rz_core_block_read(session->core);
	rzweb_clear_error(session);
	return 1;
}

static ut64 descriptor_size(RzwebSession *session) {
	const RzCoreFile *program = session && session->core ? program_file(session) : NULL;
	if (!program) {
		return UT64_MAX;
	}
	RzIODesc *desc = rz_io_desc_get(session->core->io, program->fd);
	return desc ? rz_io_desc_size(desc) : UT64_MAX;
}

EMSCRIPTEN_KEEPALIVE int rzweb_get_file_size(int session_id) {
	ut64 size = descriptor_size(rzweb_get_session(session_id));
	return size <= INT_MAX ? (int)size : 0;
}

EMSCRIPTEN_KEEPALIVE const char *rzweb_get_file_size64(int session_id) {
	RzwebSession *session = rzweb_get_session(session_id);
	ut64 size = descriptor_size(session);
	if (size == UT64_MAX) {
		rzweb_fail(session, "File size unavailable");
		return "";
	}
	snprintf(session->file_size, sizeof(session->file_size), "%" PFMT64u, size);
	rzweb_clear_error(session);
	return session->file_size;
}

// only an engine with plugins has it.
extern bool rzweb_plugin_failed __attribute__((weak));

static const char *status_message(RzCmdStatus status) {
	switch (status) {
	case RZ_CMD_STATUS_OK: return "";
	case RZ_CMD_STATUS_WRONG_ARGS: return "Wrong command arguments";
	case RZ_CMD_STATUS_ERROR: return "Command failed";
	case RZ_CMD_STATUS_INVALID: return "Invalid command";
	case RZ_CMD_STATUS_NONEXISTINGCMD: return "Unknown command";
	case RZ_CMD_STATUS_EXIT: return "Command requested exit";
	default: return "Unexpected Rizin status";
	}
}

// mirror core_cmd_raw from rizin but preserve RzCmdStatus and the raw
// byte length. the console keeps one byte more than the cap and counts the rest.
// a loop that only prints ends there, so the size of a cut output is a lower bound.
// the caller must decode at most min(size, max_bytes).
static const unsigned char *run_command(int session_id, const char *command, int max_bytes, bool typed) {
	RzwebSession *session = rzweb_get_session(session_id);
	if (!session) {
		return NULL;
	}
	session->output_size = 0;
	session->command_status = -1;
	if (!session->core || !command || max_bytes < 0) {
		rzweb_fail(session, "Invalid command request");
		return NULL;
	}
	RzCore *core = session->core;
	RZ_FREE(session->logged_error);
	rz_interrupt_set_breaked(core->intr, false);
	rz_cons_push(core->cons);
	if (!core->cons->is_html) {
		// html is made from the whole text
		limit_output(core->cons->context, (size_t)max_bytes + 1);
	}
	if (&rzweb_plugin_failed) {
		rzweb_plugin_failed = false;
	}
	RzCmdStatus last_status = core->last_cmd_status;
	RzCmdStatus status = rz_core_cmd_rzshell(core, command, typed);
	if (status == RZ_CMD_STATUS_OK && &rzweb_plugin_failed && rzweb_plugin_failed) {
		status = RZ_CMD_STATUS_ERROR;
	}
	if (!typed) {
		// `_s` tells of the last command that was asked for
		core->last_cmd_status = last_status;
	}
	char *warning;
	while ((warning = rz_list_pop_head(core->warnings_after))) {
		RZ_LOG_WARN("%s", warning);
		free(warning);
	}
	const ut64 dropped = dropped_output(core->cons->context);
	if (!dropped) {
		rz_cons_filter(core->cons);
	}
	const char *buffer = rz_cons_get_buffer(core->cons);
	int size = buffer ? (int)RZ_MIN(rz_cons_get_buffer_len(core->cons) + dropped, (ut64)INT_MAX) : 0;
	int count = size < max_bytes ? size : max_bytes;
	char *output = count >= 0 ? malloc((size_t)count + 1) : NULL;
	if (output) {
		if (count) {
			memcpy(output, buffer, count);
		}
		output[count] = 0;
	}
	RzConsContext *context = core->cons->context;
	if (typed && size > 0 && size <= max_bytes && context->lastEnabled) {
		// the console keeps it for `_` when it prints, and nothing is printed here
		free(context->lastOutput);
		context->lastOutput = rz_str_newlen(buffer, size);
		context->lastLength = context->lastOutput ? size : 0;
	}
	rz_cons_pop(core->cons);
	rz_cons_echo(core->cons, NULL);
	prepare_core(session);
	free(session->last_output);
	session->last_output = output;
	if (!output) {
		rzweb_fail(session, "Cannot copy command output");
		return NULL;
	}
	session->command_status = (int)status;
	session->output_size = size;
	rzweb_set_string(&session->last_error, session->logged_error ? session->logged_error : status_message(status));
	return (const unsigned char *)output;
}

EMSCRIPTEN_KEEPALIVE const unsigned char *rzweb_cmd_checked(int session_id, const char *command, int max_bytes) {
	return run_command(session_id, command, max_bytes, true);
}

// decoding an address with a bits or architecture hint switches the whole session to it, and the views need
// virtual addresses. run a read without leaving either behind.
EMSCRIPTEN_KEEPALIVE const unsigned char *rzweb_query(int session_id, const char *command, int max_bytes) {
	RzwebSession *session = rzweb_get_session(session_id);
	if (!session || !session->core) {
		return run_command(session_id, command, max_bytes, false);
	}
	RzConfig *config = session->core->config;
	const ut64 bits = rz_config_get_i(config, "asm.bits");
	const bool va = rz_config_get_b(config, "io.va");
	char *arch = rz_str_dup(rz_config_get(config, "asm.arch"));
	if (!va) {
		rz_config_set_b(config, "io.va", true);
	}
	const unsigned char *output = run_command(session_id, command, max_bytes, false);
	if (arch && strcmp(arch, rz_config_get(config, "asm.arch"))) {
		rz_config_set(config, "asm.arch", arch);
	}
	free(arch);
	if (rz_config_get_i(config, "asm.bits") != bits) {
		rz_config_set_i(config, "asm.bits", bits);
	}
	if (!va) {
		rz_config_set_b(config, "io.va", false);
	}
	return output;
}

EMSCRIPTEN_KEEPALIVE int rzweb_get_command_status(int session_id) {
	RzwebSession *session = rzweb_get_session(session_id);
	return session ? session->command_status : -1;
}

EMSCRIPTEN_KEEPALIVE int rzweb_get_output_size(int session_id) {
	RzwebSession *session = rzweb_get_session(session_id);
	return session && session->command_status >= 0 ? session->output_size : -1;
}

EMSCRIPTEN_KEEPALIVE const char *rzweb_cmd(int session_id, const char *command) {
	const unsigned char *bytes = rzweb_cmd_checked(session_id, command ? command : "", INT_MAX);
	int status = rzweb_get_command_status(session_id);
	return bytes && (status == RZ_CMD_STATUS_OK || status == RZ_CMD_STATUS_EXIT) ? (const char *)bytes : "";
}

EMSCRIPTEN_KEEPALIVE const char *rzweb_get_seek(int session_id) {
	const unsigned char *seek = run_command(session_id, "s", INT_MAX, false);
	return seek ? (const char *)seek : "";
}

EMSCRIPTEN_KEEPALIVE const char *rzweb_autocomplete(int session_id, const char *input, int cursor_pos, int max_results) {
	RzwebSession *session = rzweb_get_session(session_id);
	if (!session || !session->core) {
		return "{\"start\":0,\"end\":0,\"endString\":\"\",\"options\":[]}";
	}
	// RzLineBuffer offsets are bytes. refuse a split UTF-8 character or
	// overlong input instead of completing a truncated command.
	if (!input || cursor_pos <= 0 || cursor_pos >= RZ_LINE_BUFSIZE) {
		return rzweb_empty_completion_json(session);
	}
	size_t length = strnlen(input, RZ_LINE_BUFSIZE);
	if (length >= RZ_LINE_BUFSIZE || (size_t)cursor_pos > length ||
		((unsigned char)input[cursor_pos] & 0xc0) == 0x80) {
		return rzweb_empty_completion_json(session);
	}

	if (max_results <= 0) {
		max_results = 12;
	}

	RzLineBuffer buf = { 0 };
	memcpy(buf.data, input, length + 1);
	buf.length = (int)length;
	buf.index = cursor_pos;

	RzLineNSCompletionResult *res = rz_core_autocomplete_rzshell(session->core, &buf, RZ_LINE_PROMPT_DEFAULT);
	PJ *j = pj_new();
	if (!j) {
		if (res) {
			rz_line_ns_completion_result_free(res);
		}
		return rzweb_empty_completion_json(session);
	}

	pj_o(j);
	pj_ki(j, "start", res ? (int)res->start : 0);
	pj_ki(j, "end", res ? (int)res->end : 0);
	pj_ks(j, "endString", res && res->end_string ? res->end_string : "");
	pj_ka(j, "options");
	if (res) {
		size_t count = rz_pvector_len(&res->options);
		if (count > (size_t)max_results) {
			count = (size_t)max_results;
		}
		for (size_t i = 0; i < count; i++) {
			const char *option = (const char *)rz_pvector_at(&res->options, i);
			if (option && *option) {
				pj_s(j, option);
			}
		}
	}
	pj_end(j);
	pj_end(j);

	char *json = pj_drain(j);
	if (res) {
		rz_line_ns_completion_result_free(res);
	}
	if (!json) {
		return rzweb_empty_completion_json(session);
	}

	rzweb_set_string(&session->last_completion, json);
	free(json);
	return session->last_completion ? session->last_completion : "";
}

EMSCRIPTEN_KEEPALIVE const char *rzweb_get_command_catalog(int session_id) {
	RzwebSession *session = rzweb_get_session(session_id);
	if (!session || !session->core || !session->core->rcmd) {
		return "{}";
	}

	PJ *j = pj_new();
	if (!j) {
		rzweb_set_string(&session->last_command_catalog, "{}");
		return session->last_command_catalog ? session->last_command_catalog : "{}";
	}

	pj_o(j);
	rz_cmd_foreach_cmdname(session->core->rcmd, NULL, rzweb_add_command_catalog_entry, j);
	pj_end(j);

	char *json = pj_drain(j);
	if (!json) {
		rzweb_set_string(&session->last_command_catalog, "{}");
		return session->last_command_catalog ? session->last_command_catalog : "{}";
	}

	rzweb_set_string(&session->last_command_catalog, json);
	free(json);
	return session->last_command_catalog ? session->last_command_catalog : "";
}

EMSCRIPTEN_KEEPALIVE int rzweb_save_project(int session_id, const char *project_path, int compress) {
	RzwebSession *session = rzweb_get_session(session_id);
	if (!session || !session->core || !project_path || !*project_path) {
		return 0;
	}

	RzProjectErr err = rz_project_save_file(session->core, project_path, compress != 0);
	if (err != RZ_PROJECT_ERR_SUCCESS) {
		return rzweb_fail(session, rz_project_err_message(err));
	}

	rzweb_clear_error(session);
	return 1;
}

static int rzweb_read_project(RzwebSession *session, const char *path, bool load_bin_io) {
	RzSerializeResultInfo *info = rz_serialize_result_info_new();
	if (!info) {
		return rzweb_fail(session, "Failed to allocate project diagnostics");
	}
	RzCore *core = session->core;
	RzProjectErr err = rz_project_load_file(core, path, load_bin_io, info);
	if (load_bin_io) {
		const RzIODesc *desc = core->file ? rz_io_desc_get(core->io, core->file->fd) : NULL;
		rzweb_set_string(&session->program, desc ? desc->uri : "");
	}
	keep_io_settings(session);
	keep_commands(session->core);
	if (err != RZ_PROJECT_ERR_SUCCESS) {
		const char *detail = rz_list_first_val(info);
		const char *reason = rz_project_err_message(err);
		char *message = detail ? rz_str_newf("%s: %s", reason, detail) : NULL;
		rzweb_fail(session, message ? message : reason);
		free(message);
	} else {
		widen_string_scan(session->core);
		rzweb_clear_error(session);
	}
	rz_serialize_result_info_free(info);
	return err == RZ_PROJECT_ERR_SUCCESS;
}

EMSCRIPTEN_KEEPALIVE int rzweb_load_project(int session_id, const char *project_path, int load_bin_io) {
	RzwebSession *session = opening_session(session_id);
	if (!session || !project_path || !*project_path) {
		return 0;
	}
	if (!rzweb_reset_core(session)) {
		return 0;
	}

	return rzweb_read_project(session, project_path, load_bin_io != 0);
}

// unlike rzweb_load_project this does not reset the core, so MEMFS bytes already
// opened with rzweb_open_file stay mapped.
EMSCRIPTEN_KEEPALIVE int rzweb_apply_project(int session_id, const char *project_path) {
	RzwebSession *session = rzweb_get_session(session_id);
	if (!session || !session->core || !project_path || !*project_path) {
		return 0;
	}

	return rzweb_read_project(session, project_path, false);
}

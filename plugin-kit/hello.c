// a plugin with one command, `hello <name>`. it says where the cursor is and how many functions rizin knows.
#include <rz_core.h>

static RzCmdStatus hello(RzCore *core, int argc, const char **argv) {
	rz_cons_printf(core->cons, "hello %s, 0x%08" PFMT64x ", %d functions\n", argv[1], core->offset, (int)rz_list_length(rz_analysis_function_list(core->analysis)));
	return RZ_CMD_STATUS_OK;
}

static const RzCmdDescArg args[] = { { .name = "name", .type = RZ_CMD_ARG_TYPE_STRING }, { 0 } };
static const RzCmdDescHelp help = { .summary = "Say hello", .args = args };

static bool start(RzCore *core, void **command) {
	return (*command = rz_core_plugin_cmd_desc_argv_new(core, "hello", hello, &help));
}

static bool stop(RzCore *core, void *command) {
	return rz_core_plugin_cmd_desc_remove(core, command);
}

static RzCorePlugin plugin = {
	.name = "hello",
	.desc = "An example",
	.license = "MIT",
	.author = "you",
	.version = "1.0",
	.init = start,
	.fini = stop,
};

RZ_API RzLibStruct rizin_plugin = { .type = RZ_LIB_TYPE_CORE, .data = &plugin, .version = RZ_VERSION };

#include <rz_core.h>

static RzCmdStatus hello(RzCore *core, int argc, const char **argv) {
	rz_cons_printf(core->cons, "hello from 0x%08" PFMT64x ", %d functions, %.3f\n", core->offset, (int)rz_list_length(rz_analysis_function_list(core->analysis)), 1.5);
	return RZ_CMD_STATUS_OK;
}

static const RzCmdDescArg no_args[] = { { 0 } };
static const RzCmdDescHelp hello_help = { .summary = "says hello", .args = no_args };

static bool hello_init(RzCore *core, void **priv) {
	return rz_cmd_desc_argv_new(core->rcmd, rz_cmd_get_root(core->rcmd), "hello", hello, &hello_help);
}

static RzCorePlugin plugin = { .name = "hello", .desc = "an example", .license = "MIT", .author = "me", .version = "1", .init = hello_init };

RZ_API RzLibStruct rizin_plugin = { .type = RZ_LIB_TYPE_CORE, .data = &plugin, .version = RZ_VERSION };

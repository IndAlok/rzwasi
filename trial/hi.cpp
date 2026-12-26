#include <rz_core.h>
#include <map>
#include <string>
#include <sstream>

static RzCmdStatus hi(RzCore *core, int argc, const char **argv) {
	std::map<std::string, int> seen;
	for (const char *at = argc > 1 ? argv[1] : ""; *at; at++) {
		seen[std::string(1, *at)]++;
	}
	std::ostringstream text;
	for (const auto &[name, count] : seen) {
		text << name << ' ' << count << '\n';
	}
	rz_cons_print(core->cons, text.str().c_str());
	return RZ_CMD_STATUS_OK;
}

static const RzCmdDescArg args[] = { { .name = "word", .type = RZ_CMD_ARG_TYPE_STRING }, { 0 } };
static const RzCmdDescHelp help = { .summary = "counts letters", .args = args };

static bool start(RzCore *core, void **) {
	return rz_cmd_desc_argv_new(core->rcmd, rz_cmd_get_root(core->rcmd), "letters", hi, &help);
}

static RzCorePlugin plugin = { .name = "letters", .desc = "counts letters", .license = "MIT", .author = "me", .version = "1", .init = start };

extern "C" RZ_API RzLibStruct rizin_plugin = { .type = RZ_LIB_TYPE_CORE, .data = &plugin, .version = RZ_VERSION };

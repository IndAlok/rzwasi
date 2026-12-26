// a plugin in c++ with one command, `letters <word>`. it counts the letters of the word.
#include <rz_core.h>
#include <map>
#include <string>
#include <sstream>

static RzCmdStatus letters(RzCore *core, int argc, const char **argv) {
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
static const RzCmdDescHelp help = { .summary = "Count letters", .args = args };

static bool start(RzCore *core, void **) {
	return rz_cmd_desc_argv_new(core->rcmd, rz_cmd_get_root(core->rcmd), "letters", letters, &help);
}

static RzCorePlugin plugin = { .name = "letters", .desc = "An example in c++", .license = "MIT", .author = "you", .version = "1.0", .init = start };

extern "C" RZ_API RzLibStruct rizin_plugin = { .type = RZ_LIB_TYPE_CORE, .data = &plugin, .version = RZ_VERSION };

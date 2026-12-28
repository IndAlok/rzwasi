// dlopen and its family for plugins, and the files of plugins that are read at their first use, see rzweb_plugins.js.
#include <dlfcn.h>
#include <rz_util.h>

extern const char rzweb_plugin_names[];
extern const void *const rzweb_plugin_addresses[];
extern void *rzweb_plugin_open(const char *path, const char *names, const void *const *addresses);
extern void *rzweb_plugin_later(const char *plugin, const char *names, const void *const *addresses);
extern void *rzweb_plugin_find(void *plugin, const char *name);
extern char *rzweb_plugin_error(void);
extern void rzweb_plugin_tell(const char *file, const char *reason);
// dlerror is the one of the c library.
extern void __dl_seterr(const char *format, ...);

// a command that needed such a file did not do its work.
bool rzweb_plugin_failed;

static void *checked(void *found) {
	if (!found) {
		char *reason = rzweb_plugin_error();
		__dl_seterr("%s", reason ? reason : "not enough memory");
		free(reason);
	}
	return found;
}

void *dlopen(const char *path, int flags) {
	return checked(rzweb_plugin_open(path, rzweb_plugin_names, rzweb_plugin_addresses));
}

void *dlsym(void *plugin, const char *name) {
	return checked(rzweb_plugin_find(plugin, name));
}

int dlclose(void *plugin) {
	return 0;
}

void *rzweb_later(const char *plugin, const char *name) {
	// a disassembler asks for each instruction. one attempt and one message are enough for a command.
	static const char *missing;
	if (rzweb_plugin_failed && missing && !strcmp(missing, plugin)) {
		return NULL;
	}
	void *file = checked(rzweb_plugin_later(plugin, rzweb_plugin_names, rzweb_plugin_addresses));
	void *found = file ? dlsym(file, name) : NULL;
	if (!found) {
		RZ_LOG_ERROR("%s cannot be used: %s\n", plugin, dlerror());
		rzweb_plugin_failed = true;
		missing = plugin;
	}
	return found;
}

// module.ownPlugins says of each file in the plugin folder why it was not loaded, or nothing when it was.
void rzweb_plugin_note(const char *file, const char *reason) {
	rzweb_plugin_tell(file, reason);
}

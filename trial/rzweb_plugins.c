// dlopen and its family for plugins, see rzweb_plugins.js. dlerror is the one of the c library.
#include <dlfcn.h>
#include <stdlib.h>

extern const char rzweb_plugin_names[];
extern const void *const rzweb_plugin_addresses[];
extern void *rzweb_plugin_open(const char *path, const char *names, const void *const *addresses);
extern void *rzweb_plugin_find(void *plugin, const char *name);
extern char *rzweb_plugin_error(void);
extern void __dl_seterr(const char *format, ...);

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

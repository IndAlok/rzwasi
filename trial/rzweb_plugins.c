// dlopen and its family for plugins, see rzweb_plugins.js.
extern const char rzweb_plugin_names[];
extern const void *const rzweb_plugin_addresses[];
extern void *rzweb_plugin_open(const char *path, const char *names, const void *const *addresses);
extern void *rzweb_plugin_find(void *plugin, const char *name);
extern char *rzweb_plugin_error(void);

void *dlopen(const char *path, int flags) {
	return rzweb_plugin_open(path, rzweb_plugin_names, rzweb_plugin_addresses);
}

void *dlsym(void *plugin, const char *name) {
	return rzweb_plugin_find(plugin, name);
}

int dlclose(void *plugin) {
	return 0;
}

char *dlerror(void) {
	return rzweb_plugin_error();
}

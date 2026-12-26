#include <cstdlib>
#include <cstring>
#include <exception>
#include <iostream>
#include <map>
#include <string>
#include <sys/wait.h>
#include <unistd.h>
#include "swift/Demangling/Demangle.h"
extern "C" char *libdemangle_handler_swift(const char *symbol, unsigned opts);

static std::string plugin_here(const std::string &name) {
	try {
		std::string said = swift::Demangle::demangleSymbolAsString(name.compare(0, 2, "__") ? name : name.substr(1));
		return said == name || (name.compare(0, 2, "__") == 0 && said == name.substr(1)) ? "" : said;
	} catch (const std::exception &e) {
		return std::string("throws ") + e.what();
	}
}

// in a process of its own, because it aborts on some names.
static std::string plugin(const std::string &name) {
	int ends[2];
	if (pipe(ends)) abort();
	pid_t child = fork();
	if (!child) {
		close(ends[0]);
		fclose(stderr);
		std::string said = plugin_here(name);
		for (size_t at = 0; at < said.size();) at += write(ends[1], said.data() + at, said.size() - at);
		_exit(0);
	}
	close(ends[1]);
	std::string said;
	char part[4096];
	for (ssize_t got; (got = read(ends[0], part, sizeof part)) > 0;) said.append(part, got);
	close(ends[0]);
	int status;
	waitpid(child, &status, 0);
	return WIFEXITED(status) ? said : "ends the program";
}

int main() {
	std::map<std::string, int> count;
	std::string line;
	std::cout << std::unitbuf;
	while (std::getline(std::cin, line)) {
		std::string kind = line.substr(0, line.find('\t')), name = line.substr(line.find('\t') + 1);
		std::string theirs = plugin(name);
		char *said = libdemangle_handler_swift(name.c_str(), 0);
		std::string own = said ? said : "";
		free(said);
		std::string how = own == theirs ? (own.empty() ? "both nothing" : "same") : theirs == "ends the program" ? "plugin ends the program" : theirs.compare(0, 7, "throws ") == 0 ? "plugin throws" : own.empty() ? "only plugin" : theirs.empty() ? "only rizin" : "differ";
		count[kind + " " + how]++;
		if (own != theirs) {
			std::cout << kind << '\t' << how << '\t' << name << "\n\trizin  " << own << "\n\tplugin " << theirs << '\n';
		}
	}
	for (auto &item : count) {
		std::cout << item.first << ": " << item.second << '\n';
	}
}

#include <cstdlib>
#include <cstring>
#include <exception>
#include <iostream>
#include <map>
#include <string>
#include "swift/Demangling/Demangle.h"
extern "C" char *libdemangle_handler_swift(const char *symbol, unsigned opts);

static std::string plugin(const std::string &name) {
	try {
		std::string said = swift::Demangle::demangleSymbolAsString(name.compare(0, 2, "__") ? name : name.substr(1));
		return said == name || (name.compare(0, 2, "__") == 0 && said == name.substr(1)) ? "" : said;
	} catch (const std::exception &e) {
		return std::string("throws ") + e.what();
	}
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
		std::string how = own == theirs ? (own.empty() ? "both nothing" : "same") : theirs.compare(0, 7, "throws ") == 0 ? "plugin throws" : own.empty() ? "only plugin" : theirs.empty() ? "only rizin" : "differ";
		count[kind + " " + how]++;
		if (own != theirs) {
			std::cout << kind << '\t' << how << '\t' << name << "\n\trizin  " << own << "\n\tplugin " << theirs << '\n';
		}
	}
	for (auto &item : count) {
		std::cout << item.first << ": " << item.second << '\n';
	}
}

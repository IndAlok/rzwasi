// SPDX-License-Identifier: LGPL-3.0-only
// retdec as a program: what rizin knows comes in as json, the tokens of the code and the functions go out.
// settings.h has decompiler-config.json of retdec as `settings`.
#include <iostream>
#include <iterator>
#include <sstream>
#include <rapidjson/document.h>
#include <rapidjson/stringbuffer.h>
#include <rapidjson/writer.h>
#include <retdec/config/config.h>
#include <retdec/retdec/retdec.h>
#include "settings.h"

using namespace rapidjson;

int main() {
	try {
		const std::string text{ std::istreambuf_iterator<char>(std::cin), {} };
		Document asked, all;
		asked.Parse(text.c_str());
		all.Parse(settings);
		if (!asked.IsObject() || !all.IsObject()) {
			throw std::runtime_error("the request cannot be read");
		}
		auto &memory = all.GetAllocator();
		for (const char *key : { "functions", "globals" }) {
			all.RemoveMember(key);
			all.AddMember(StringRef(key), Value(asked[key], memory), memory);
		}
		StringBuffer buffer;
		Writer<StringBuffer> writer(buffer);
		all.Accept(writer);
		auto config = retdec::config::Config::fromJsonString(buffer.GetString());
		auto &p = config.parameters;
		p.setInputFile(asked["file"].GetString());
		p.setOutputFormat("json-human");
		p.setIsMaxMemoryLimitHalfRam(false);
		if (asked.HasMember("ranges")) {
			for (auto &range : asked["ranges"].GetArray()) {
				p.selectedRanges.insert(retdec::common::AddressRange(range["start"].GetUint64(), range["end"].GetUint64()));
			}
			p.setIsSelectedDecodeOnly(true);
		}
		std::string code;
		// the libraries of retdec write what they do to the standard output, which has to stay clean.
		std::ostringstream talk;
		auto *out = std::cout.rdbuf(talk.rdbuf());
		const auto failed = retdec::decompile(config, &code);
		std::cout.rdbuf(out);
		Document answer;
		answer.Parse(code.c_str());
		if (failed || !answer.IsObject()) {
			throw std::runtime_error("no code came out of this function");
		}
		Value functions(kArrayType);
		for (const auto &f : config.functions) {
			if (!f.getStart().isDefined()) {
				continue; // functions of the llvm code itself
			}
			Value one(kObjectType);
			one.AddMember("name", Value(f.getName().c_str(), answer.GetAllocator()), answer.GetAllocator());
			one.AddMember("start", Value(uint64_t(f.getStart().getValue())), answer.GetAllocator());
			one.AddMember("end", Value(uint64_t(f.isDynamicallyLinked() ? f.getStart().getValue() : f.getEnd().getValue())), answer.GetAllocator());
			functions.PushBack(one, answer.GetAllocator());
		}
		answer.AddMember("functions", functions, answer.GetAllocator());
		StringBuffer said;
		Writer<StringBuffer> to(said);
		answer.Accept(to);
		std::cout << said.GetString() << std::flush;
		return 0;
	} catch (const std::exception &e) {
		std::cerr << e.what() << std::endl;
		return 1;
	}
}

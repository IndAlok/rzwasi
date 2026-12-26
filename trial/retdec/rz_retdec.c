// SPDX-FileCopyrightText: 2020 Avast Software
// SPDX-License-Identifier: LGPL-3.0-only
// the commands of rz-retdec for a retdec that is a program of its own beside rizin.

#include <rz_cmd.h>
#include <rz_cons.h>
#include <rz_core.h>
#include <rz_lib.h>
#include <rz_type.h>
#include <rz_util/rz_annotated_code.h>
#include <sys/stat.h>
#include "rzweb_programs.h"

// what a second command for the same function shows again: request and answer.
static char *last_request, *last_answer;

static const char *const conventions[][2] = {
	{ "arm32", "arm_default" }, { "arm64", "arm64_default" }, { "n32", "mips_default" }, { "o32", "mips_default" }, { "n64", "mips64_default" },
	{ "powerpc-32", "powerpc_default" }, { "powerpc-64", "powerpc64_default" }, { "amd64", "x64_os_default" }, { "ms", "x64_os_default" },
	{ "borland", "pascal" }, { "cdecl", "cdecl" }, { "cdecl-thiscall-ms", "thiscall" }, { "fastcall", "fastcall" }, { "pascal", "pascal" },
	{ "stdcall", "stdcall" }, { "watcom", "watcom" }
};

static const struct {
	const char *kind;
	RSyntaxHighlightType type;
} colours[] = {
	{ "i_var", RZ_SYNTAX_HIGHLIGHT_TYPE_GLOBAL_VARIABLE }, { "i_lab", RZ_SYNTAX_HIGHLIGHT_TYPE_KEYWORD },
	{ "i_fnc", RZ_SYNTAX_HIGHLIGHT_TYPE_FUNCTION_NAME }, { "i_arg", RZ_SYNTAX_HIGHLIGHT_TYPE_FUNCTION_PARAMETER },
	{ "keyw", RZ_SYNTAX_HIGHLIGHT_TYPE_KEYWORD }, { "type", RZ_SYNTAX_HIGHLIGHT_TYPE_DATATYPE },
	{ "preproc", RZ_SYNTAX_HIGHLIGHT_TYPE_KEYWORD }, { "inc", RZ_SYNTAX_HIGHLIGHT_TYPE_COMMENT },
	{ "l_bool", RZ_SYNTAX_HIGHLIGHT_TYPE_CONSTANT_VARIABLE }, { "l_int", RZ_SYNTAX_HIGHLIGHT_TYPE_CONSTANT_VARIABLE },
	{ "l_fp", RZ_SYNTAX_HIGHLIGHT_TYPE_CONSTANT_VARIABLE }, { "l_str", RZ_SYNTAX_HIGHLIGHT_TYPE_CONSTANT_VARIABLE },
	{ "l_sym", RZ_SYNTAX_HIGHLIGHT_TYPE_CONSTANT_VARIABLE }, { "l_ptr", RZ_SYNTAX_HIGHLIGHT_TYPE_CONSTANT_VARIABLE },
	{ "cmnt", RZ_SYNTAX_HIGHLIGHT_TYPE_COMMENT }
};

static void llvm_type(RzTypeDB *types, RzType *type, RzStrBuf *out) {
	const ut64 bits = type && type->kind == RZ_TYPE_KIND_IDENTIFIER ? rz_type_db_get_bitsize(types, type) : 0;
	if (!type) {
		rz_strbuf_append(out, "void");
	} else if (type->kind == RZ_TYPE_KIND_POINTER) {
		RzType *to = type->pointer.type;
		const bool plain = to && to->kind != RZ_TYPE_KIND_CALLABLE && !rz_type_is_void_ptr(type);
		plain ? llvm_type(types, to, out) : (void)rz_strbuf_append(out, "i8");
		rz_strbuf_append(out, "*");
	} else if (type->kind == RZ_TYPE_KIND_ARRAY) {
		rz_strbuf_appendf(out, "[%" PFMT64u " x ", (ut64)type->array.count);
		llvm_type(types, type->array.type, out);
		rz_strbuf_append(out, "]");
	} else if (bits == 32 && rz_type_is_floating(types, type)) {
		rz_strbuf_append(out, "float");
	} else if (bits == 64 && rz_type_is_floating(types, type)) {
		rz_strbuf_append(out, "double");
	} else if (bits == 8 || bits == 16 || bits == 32 || bits == 64) {
		rz_strbuf_appendf(out, "i%d", (int)bits);
	} else {
		// a structure has no layout here. behind a pointer its bytes are left.
		rz_strbuf_append(out, bits ? "i8" : "void");
	}
}

// retdec reads an address only as text.
static void put_address(PJ *j, const char *key, ut64 address) {
	char text[32];
	pj_ks(j, key, rz_strf(text, "0x%" PFMT64x, address));
}

static void put_type(PJ *j, const char *key, RzTypeDB *types, RzType *type) {
	RzStrBuf text;
	rz_strbuf_init(&text);
	llvm_type(types, type, &text);
	// void is no type of a value and nothing to point to.
	const char *said = rz_strbuf_get(&text);
	char *fixed = rz_str_replace(rz_str_dup(said), "void*", "i8*", 1);
	pj_ko(j, key);
	pj_ks(j, "llvmIr", !strcmp(key, "type") && !strcmp(fixed, "void") ? "i32" : fixed);
	pj_end(j);
	free(fixed);
	rz_strbuf_fini(&text);
}

// names as the plugin gives them to retdec: without the prefixes of rizin, and no bare number.
static char *plain_name(const char *name) {
	static const char *const prefixes[] = { "sym.", "fcn.", "imp.", "__isoc99_" };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(prefixes); i++) {
		const size_t length = strlen(prefixes[i]);
		if (rz_str_startswith(name, prefixes[i]) && name[length]) {
			name += length;
		}
	}
	return name[strspn(name, "0123456789abcdefABCDEF")] ? rz_str_dup(name) : rz_str_newf("fcn_%s", name);
}

static void put_variable(PJ *j, RzTypeDB *types, RzAnalysisVar *var, int word) {
	pj_o(j);
	pj_ks(j, "name", var->name);
	pj_ks(j, "realName", var->name);
	pj_ko(j, "storage");
	if (var->storage.type == RZ_ANALYSIS_VAR_STORAGE_REG) {
		pj_ks(j, "type", "register");
		pj_ks(j, "value", var->storage.reg);
	} else {
		// arguments on the stack: retdec counts without the return address.
		const st64 at = var->storage.stack_off;
		pj_ks(j, "type", "stack");
		pj_kN(j, "value", at > 0 ? at - word : at);
	}
	pj_end(j);
	put_type(j, "type", types, var->type);
	pj_end(j);
}

static bool is_placed(RzAnalysisVar *var) {
	return var->storage.type == RZ_ANALYSIS_VAR_STORAGE_REG || var->storage.type == RZ_ANALYSIS_VAR_STORAGE_STACK;
}

static void put_function(PJ *j, RzCore *core, RzAnalysisFunction *function, HtSP *imported) {
	RzTypeDB *types = rz_analysis_get_type_db(core->analysis);
	const int word = rz_config_get_i(core->config, "asm.bits") / 8;
	char *name = plain_name(function->name), *known = rz_analysis_function_name_resolve(core->analysis, function->name);
	const bool outside = ht_sp_find(imported, name, NULL);
	void **it;
	pj_o(j);
	pj_ks(j, "name", name);
	put_address(j, "startAddr", rz_analysis_function_min_addr(function));
	put_address(j, "endAddr", rz_analysis_function_max_addr(function));
	pj_ks(j, "fncType", outside ? "dynamicallyLinked" : "userDefined");
	if (outside) {
		pj_kb(j, "isVariadic", true);
	}
	const char *convention = "unknown";
	for (size_t i = 0; function->cc && i < RZ_ARRAY_SIZE(conventions); i++) {
		if (!strcmp(function->cc, conventions[i][0])) {
			convention = conventions[i][1];
		}
	}
	pj_ks(j, "callingConvention", convention);
	RzType *returned = known ? rz_type_func_ret(types, known) : NULL;
	if (returned) {
		// without one retdec finds out itself whether a value comes back.
		put_type(j, "returnType", types, returned);
	}
	pj_ka(j, "parameters");
	const int count = known ? rz_type_func_args_count(types, known) : 0;
	for (int i = 0; i < count; i++) {
		const char *argument = rz_type_func_args_name(types, known, i);
		pj_o(j);
		pj_ks(j, "name", rz_str_get(argument));
		pj_ks(j, "realName", rz_str_get(argument));
		pj_ko(j, "storage");
		pj_ks(j, "type", "undefined");
		pj_end(j);
		put_type(j, "type", types, rz_type_func_args_type(types, known, i));
		pj_end(j);
	}
	if (!count) {
		rz_pvector_foreach (&function->vars, it) {
			if (is_placed(*it) && rz_analysis_var_is_arg(*it)) {
				put_variable(j, types, *it, word);
			}
		}
	}
	pj_end(j);
	pj_ka(j, "locals");
	rz_pvector_foreach (&function->vars, it) {
		if (is_placed(*it)) {
			put_variable(j, types, *it, word);
		}
	}
	pj_end(j);
	pj_end(j);
	free(name);
	free(known);
}

typedef struct {
	ut64 from, to; // both 0: the whole file
} Range;

static char *request(RzCore *core, const char *path, Range range) {
	HtSP *imported = ht_sp_new(HT_STR_DUP, NULL, NULL);
	PJ *j = pj_new();
	RzBinObject *object = rz_bin_cur_object(core->bin);
	RzListIter *it;
	void **at;
	struct stat now = { 0 };
	stat(path, &now);
	if (object && object->symbols) {
		rz_pvector_foreach (object->symbols, at) {
			RzBinSymbol *symbol = *at;
			if (symbol->is_imported && symbol->name && symbol->type && !strcmp(symbol->type, "FUNC")) {
				char *name = plain_name(symbol->name);
				ht_sp_insert(imported, name, NULL);
				free(name);
			}
		}
	}
	pj_o(j);
	pj_ks(j, "file", path);
	pj_kn(j, "size", now.st_size);
	pj_kn(j, "changed", now.st_mtim.tv_sec * 1000000000ULL + now.st_mtim.tv_nsec);
	if (range.to) {
		pj_ka(j, "ranges");
		pj_o(j);
		pj_kn(j, "start", range.from);
		pj_kn(j, "end", range.to);
		pj_end(j);
		pj_end(j);
	}
	pj_ka(j, "functions");
	RzAnalysisFunction *function;
	rz_list_foreach (rz_analysis_function_list(core->analysis), it, function) {
		put_function(j, core, function, imported);
	}
	pj_end(j);
	pj_ka(j, "globals");
	RzList *globals = rz_analysis_var_global_get_all(core->analysis);
	RzAnalysisVarGlobal *global;
	rz_list_foreach (globals, it, global) {
		pj_o(j);
		pj_ks(j, "name", global->name);
		pj_ks(j, "realName", global->name);
		pj_ko(j, "storage");
		pj_ks(j, "type", "global");
		put_address(j, "value", global->addr);
		pj_end(j);
		pj_end(j);
	}
	rz_list_free(globals);
	pj_end(j);
	pj_end(j);
	ht_sp_free(imported);
	return pj_drain(j);
}

// the answer of retdec, {"tokens": […], "functions": […]}, NULL with the reason said.
static const char *ask(RzCore *core, Range range) {
	RzBinFile *file = rz_bin_cur(core->bin);
	if (!file || RZ_STR_ISEMPTY(file->file)) {
		RZ_LOG_ERROR("retdec: no file is open\n");
		return NULL;
	}
	char *text = request(core, file->file, range), *errors = NULL;
	if (!text || (last_request && !strcmp(text, last_request))) {
		free(text);
		return text ? last_answer : NULL;
	}
	const char *words[] = { file->file };
	ut8 *output = NULL;
	size_t size;
	const int code = rzweb_program_run("retdec", 1, words, (const ut8 *)text, strlen(text), &output, &size, &errors);
	RZ_FREE(last_request);
	RZ_FREE(last_answer);
	if (code || !output || !size) {
		if (errors) {
			errors[strcspn(errors, "\n")] = 0;
		}
		RZ_LOG_ERROR("retdec: %s\n", RZ_STR_ISEMPTY(errors) ? "it ended without a result" : errors);
		free(output);
		free(text);
	} else {
		last_request = text;
		last_answer = (char *)output;
	}
	free(errors);
	return last_answer;
}

static RzAnnotatedCode *annotated(const char *answer) {
	char *copy = rz_str_dup(answer); // the parser writes into its text
	RzJson *root = copy ? rz_json_parse(copy) : NULL;
	const RzJson *tokens = root ? rz_json_get(root, "tokens") : NULL;
	if (!tokens || tokens->type != RZ_JSON_ARRAY) {
		RZ_LOG_ERROR("retdec: its answer cannot be read\n");
		rz_json_free(root);
		free(copy);
		return NULL;
	}
	RzStrBuf *text = rz_strbuf_new("");
	RzAnnotatedCode *code = rz_annotated_code_new(NULL);
	bool placed = false;
	ut64 address = 0;
	for (const RzJson *token = tokens->children.first; token; token = token->next) {
		const RzJson *at = rz_json_get(token, "addr"), *value = rz_json_get(token, "val"), *kind = rz_json_get(token, "kind");
		if (at && at->type == RZ_JSON_STRING) {
			placed = *at->str_value;
			address = strtoull(at->str_value, NULL, 16);
		} else if (value && kind && value->type == RZ_JSON_STRING && kind->type == RZ_JSON_STRING) {
			RzCodeAnnotation note = { .start = rz_strbuf_length(text) };
			rz_strbuf_append(text, value->str_value);
			note.end = rz_strbuf_length(text);
			if (placed) {
				note.type = RZ_CODE_ANNOTATION_TYPE_OFFSET;
				note.offset.offset = address;
				rz_annotated_code_add_annotation(code, &note);
			}
			for (size_t i = 0; i < RZ_ARRAY_SIZE(colours); i++) {
				if (!strcmp(kind->str_value, colours[i].kind)) {
					note.type = RZ_CODE_ANNOTATION_TYPE_SYNTAX_HIGHLIGHT;
					note.syntax_highlight.type = colours[i].type;
					rz_annotated_code_add_annotation(code, &note);
				}
			}
		}
	}
	code->code = rz_strbuf_drain(text);
	rz_json_free(root);
	free(copy);
	return code;
}

static bool here(RzCore *core, Range *range) {
	RzAnalysisFunction *function = rz_analysis_get_fcn_in(core->analysis, core->offset, RZ_ANALYSIS_FCN_TYPE_NULL);
	if (!function) {
		RZ_LOG_ERROR("retdec: no function at 0x%" PFMT64x "\n", core->offset);
		return false;
	}
	*range = (Range){ rz_analysis_function_min_addr(function), rz_analysis_function_max_addr(function) };
	return true;
}

static RzAnnotatedCode *decompile(RzCore *core) {
	Range range;
	const char *answer = here(core, &range) ? ask(core, range) : NULL;
	return answer ? annotated(answer) : NULL;
}

static RzCmdStatus code_handler(RzCore *core, int argc, const char **argv, RzOutputMode mode) {
	RzAnnotatedCode *code = decompile(core);
	if (!code) {
		return RZ_CMD_STATUS_ERROR;
	}
	mode == RZ_OUTPUT_MODE_JSON ? rz_core_annotated_code_print_json(code, core->cons) : rz_core_annotated_code_print(code, NULL, core->cons);
	rz_annotated_code_free(code);
	return RZ_CMD_STATUS_OK;
}

static RzCmdStatus offsets_handler(RzCore *core, int argc, const char **argv) {
	RzAnnotatedCode *code = decompile(core);
	if (!code) {
		return RZ_CMD_STATUS_ERROR;
	}
	RzVector *offsets = rz_annotated_code_line_offsets(code);
	rz_core_annotated_code_print(code, offsets, core->cons);
	rz_vector_free(offsets);
	rz_annotated_code_free(code);
	return RZ_CMD_STATUS_OK;
}

static RzCmdStatus comments_handler(RzCore *core, int argc, const char **argv) {
	RzAnnotatedCode *code = decompile(core);
	if (!code) {
		return RZ_CMD_STATUS_ERROR;
	}
	rz_core_annotated_code_print_comment_cmds(code, core->cons);
	rz_annotated_code_free(code);
	return RZ_CMD_STATUS_OK;
}

// functions that retdec found in the range become functions of the session.
static RzCmdStatus import(RzCore *core, Range range) {
	const char *answer = ask(core, range);
	char *copy = answer ? rz_str_dup(answer) : NULL;
	RzJson *root = copy ? rz_json_parse(copy) : NULL;
	const RzJson *functions = root ? rz_json_get(root, "functions") : NULL;
	size_t count = 0;
	for (const RzJson *one = functions ? functions->children.first : NULL; one; one = one->next) {
		const RzJson *name = rz_json_get(one, "name"), *start = rz_json_get(one, "start"), *end = rz_json_get(one, "end");
		if (!name || !start || !end) {
			continue;
		}
		const ut64 from = start->num.u_value, to = end->num.u_value;
		RzAnalysisFunction *function = rz_analysis_get_function_at(core->analysis, from);
		if (!function) {
			function = rz_analysis_create_function(core->analysis, name->str_value, from, RZ_ANALYSIS_FCN_TYPE_FCN);
			if (function && to > from + 1) {
				rz_analysis_fcn_add_bb(core->analysis, function, from, to - from, UT64_MAX, UT64_MAX);
			}
			count += !!function;
		}
	}
	const bool read = functions != NULL;
	rz_json_free(root);
	free(copy);
	if (read) {
		rz_cons_printf(core->cons, "%" PFMTSZu " new functions\n", count);
	} else if (answer) {
		RZ_LOG_ERROR("retdec: its answer has no functions\n");
	}
	return read ? RZ_CMD_STATUS_OK : RZ_CMD_STATUS_ERROR;
}

static RzCmdStatus range_handler(RzCore *core, int argc, const char **argv) {
	Range range;
	if (argc > 1) {
		range.from = rz_num_math(core->num, argv[1]);
		range.to = argc > 2 ? rz_num_math(core->num, argv[2]) : range.from + 2000;
		if (range.to <= range.from) {
			RZ_LOG_ERROR("retdec: the end lies before the start\n");
			return RZ_CMD_STATUS_WRONG_ARGS;
		}
	} else if (!here(core, &range)) {
		return RZ_CMD_STATUS_ERROR;
	}
	return import(core, range);
}

static RzCmdStatus whole_handler(RzCore *core, int argc, const char **argv) {
	return import(core, (Range){ 0, 0 });
}

static RzCmdStatus storage_handler(RzCore *core, int argc, const char **argv) {
	rz_cons_println(core->cons, "the last answer is kept in memory, no folder is used");
	return RZ_CMD_STATUS_OK;
}

static const RzCmdDescArg no_args[] = { { 0 } };
static const RzCmdDescArg range_args[] = {
	{ .name = "start", .type = RZ_CMD_ARG_TYPE_NUM, .optional = true },
	{ .name = "end", .type = RZ_CMD_ARG_TYPE_NUM, .optional = true },
	{ 0 },
};

#define HELP(id, text, list) static const RzCmdDescHelp id##_help = { .summary = text, .args = list }
HELP(group, "Native RetDec decompiler plugin", no_args);
HELP(code, "Show decompilation result of current function", no_args);
HELP(offsets, "Show current decompiled function side by side with offsets", no_args);
HELP(comments, "Return decompilation of current function to rizin as comment", no_args);
HELP(storage, "Show where answers are kept", no_args);
HELP(analysis, "Run RetDec analysis", no_args);
HELP(range, "Analyze and import functions at specified range. Default range is range of currently seeked function", range_args);
HELP(whole, "Analyze and import all functions", no_args);

static void forget(void) {
	RZ_FREE(last_request);
	RZ_FREE(last_answer);
}

static bool retdec_init(RzCore *core, void **user) {
	RzCmd *cmd = core->rcmd;
	forget();
	RzCmdDesc *group = rz_cmd_desc_group_modes_new(cmd, rz_cmd_get_desc(cmd, "pd"), "pdz", RZ_OUTPUT_MODE_STANDARD | RZ_OUTPUT_MODE_JSON, code_handler, &code_help, &group_help);
	if (!group || !rz_cmd_desc_argv_new(cmd, group, "pdz*", comments_handler, &comments_help)) {
		return false;
	}
	RzCmdDesc *analysis = rz_cmd_desc_group_new(cmd, group, "pdza", range_handler, &range_help, &analysis_help);
	return analysis && rz_cmd_desc_argv_new(cmd, analysis, "pdzaa", whole_handler, &whole_help) &&
		rz_cmd_desc_argv_new(cmd, group, "pdze", storage_handler, &storage_help) &&
		rz_cmd_desc_argv_new(cmd, group, "pdzo", offsets_handler, &offsets_help);
}

static bool retdec_fini(RzCore *core, void *user) {
	forget();
	return rz_cmd_desc_remove(core->rcmd, rz_cmd_get_desc(core->rcmd, "pdz"));
}

static RzCorePlugin rz_core_plugin_retdec = {
	.name = "rz-retdec",
	.desc = "RetDec integration",
	.license = "LGPL3",
	.author = "RizinOrg and Avast",
	.init = retdec_init,
	.fini = retdec_fini,
};

RZ_API RzLibStruct rizin_plugin = {
	.type = RZ_LIB_TYPE_CORE,
	.data = &rz_core_plugin_retdec,
	.version = RZ_VERSION,
};

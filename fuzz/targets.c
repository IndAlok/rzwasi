// every reader of the engine for libfuzzer. TARGET names the reader, the working directory takes the files it opens.
#include <time.h>
#include <unistd.h>
#include <rz_core.h>
#include <rz_diff.h>
#include <rz_flirt.h>
#include <rz_lib.h>
#include <rz_magic.h>
#include <rz_pdb.h>
#include <rz_util.h>
#include <rz_util/rz_axml.h>
#include <rz_util/rz_pkcs7.h>
#include <rz_util/rz_protobuf.h>
#include <rz_util/rz_x509.h>

int rzweb_create_session(void);
int rzweb_close_session(int id);
int rzweb_open_file(int id, const char *path, int write_mode, int io_cache);
int rzweb_load_project(int id, const char *path, int with_file);
const unsigned char *rzweb_cmd_checked(int id, const char *cmd, int max_bytes);
extern int (*rzweb_break_requested)(void);

// libfuzzer
size_t LLVMFuzzerMutate(uint8_t *data, size_t size, size_t max);
int LLVMFuzzerInitialize(int *count, char ***words);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
size_t LLVMFuzzerCustomMutator(uint8_t *data, size_t size, size_t max, unsigned int seed);
void __sanitizer_set_death_callback(void (*callback)(void));

static RzCore *core; ///< for readers that need no session
static int session;
static time_t deadline;
static int runs;

// a run that ignores this ends at the time limit of libfuzzer and counts as a fault.
static int stop(void) {
	return time(NULL) > deadline;
}

static void ask(const char *command) {
	deadline = time(NULL) + 4;
	rzweb_cmd_checked(session, command, 1 << 24);
}

static void restart(void) {
	if (session) {
		rzweb_close_session(session);
	}
	session = rzweb_create_session();
	deadline = time(NULL) + 8;
	if (!rzweb_open_file(session, "sample", 0, 1)) {
		fprintf(stderr, "the sample does not open\n");
		exit(2);
	}
}

static bool write_input(const char *path, const uint8_t *data, size_t size) {
	return rz_file_dump(path, data, (int)size, false);
}

// the commands since the session was made: a fault can need more than the last one.
static char *history[600];
static int remembered;

static void remember(const char *line) {
	if (remembered < RZ_ARRAY_SIZE(history)) {
		history[remembered++] = strdup(line);
	}
}

static void forget(void) {
	while (remembered) {
		free(history[--remembered]);
	}
}

static void write_history(void) {
	const char *folder = getenv("HISTORY");
	if (!folder || !remembered) {
		return;
	}
	char path[512];
	snprintf(path, sizeof(path), "%s/history-%d", folder, (int)getpid());
	FILE *f = fopen(path, "w");
	for (int i = 0; f && i < remembered; i++) {
		fprintf(f, "%s\n", history[i]);
	}
	if (f) {
		fclose(f);
	}
}

static void in_session(const char *text) {
	if (runs++ % 500 == 0) {
		forget();
		restart();
	}
	remember(text);
	ask(text);
}

static void bin(const uint8_t *data, size_t size, char *text) {
	RzBuffer *buf = rz_buf_new_with_bytes(data, size);
	RzBinOptions options;
	rz_bin_options_init(&options, -1, 0, 0, false);
	options.filename = "input";
	RzBinFile *file = rz_bin_open_buf(core->bin, buf, &options);
	if (file && file->o) {
		rz_bin_dwarf_free(rz_bin_dwarf_from_file(file));
	}
	rz_bin_file_delete_all(core->bin);
	rz_buf_free(buf);
}

// firmware of qualcomm is a list of parts, each one is a file beside it: input.b00 and so on.
static bool split(const uint8_t *data, size_t size) {
	if (size < 0x74 || memcmp(data, "\x7f" "ELF\1\1", 6) || rz_read_le32(data + 28) != 52 || (rz_read_le32(data + 76) >> 24 & 7) != 7) {
		return false;
	}
	for (int i = 0; i < RZ_MIN(rz_read_le16(data + 44), 16) && 84 + i * 32 <= size; i++) {
		ut32 at = rz_read_le32(data + 56 + i * 32), length = rz_read_le32(data + 68 + i * 32);
		char name[32];
		snprintf(name, sizeof(name), "input.b%02d", i);
		unlink(name);
		if (length && at < size && !write_input(name, data + at, RZ_MIN(length, size - at))) {
			return false;
		}
	}
	return write_input("input.mdt", data, size);
}

static void file(const uint8_t *data, size_t size, char *text) {
	static const char *commands[] = { "iaj", "iSj", "iSSj", "isj", "iij", "iEj", "irj", "izzj", "icj", "iMj", "iVj", "iRj", "iTj",
		"iCj", "iH", "iDj", "ilj", "iwj", "idj", "ixj", "id", "iJ", "avglj", "tl", "aa", "aflj", "pdfj @@F", "pdj 32", "pd 32", "px 256" };
	const char *name = split(data, size) ? "input.mdt" : "input";
	if (!write_input(name, data, size)) {
		return;
	}
	deadline = time(NULL) + 8;
	if (!rzweb_open_file(session, name, 0, 1)) {
		return;
	}
	for (int i = 0; i < RZ_ARRAY_SIZE(commands); i++) {
		ask(commands[i]);
	}
}

// a file that a linked plugin reads. what it adds goes away again.
static void with_plugin(const char *path, const uint8_t *data, size_t size, const char *command) {
	if (runs++ % 500 == 0) {
		restart();
	}
	if (write_input(path, data, size)) {
		ask(command);
		ask("f-*");
		ask("CC-*");
	}
}

static void svd(const uint8_t *data, size_t size, char *text) {
	with_plugin("input.svd", data, size, "svd input.svd");
}

static void rules(const uint8_t *data, size_t size, char *text) {
	with_plugin("input.yar", data, size, "yaral input.yar");
}

// what the modules of yara read in a program.
static void modules(const uint8_t *data, size_t size, char *text) {
	if (write_input("input", data, size)) {
		deadline = time(NULL) + 8;
		if (rzweb_open_file(session, "input", 0, 1)) {
			ask("yaral modules.yar");
		}
	}
}

// a cabinet writes files with names of its own.
static void cabinet(const uint8_t *data, size_t size) {
	if (!write_input("input.cab", data, size) || !rz_sys_mkdirp("unpacked")) {
		return;
	}
	rz_bin_pdb_extract_in_folder("input.cab", "unpacked");
	RzList *names = rz_sys_dir("unpacked");
	RzListIter *it;
	const char *name;
	rz_list_foreach (names, it, name) {
		char *path = rz_str_newf("unpacked/%s", name);
		unlink(path);
		free(path);
	}
	rz_list_free(names);
}

static void pdb(const uint8_t *data, size_t size, char *text) {
	if (size > 4 && !memcmp(data, "MSCF", 4)) {
		cabinet(data, size);
		return;
	}
	RzBuffer *buf = rz_buf_new_with_bytes(data, size);
	RzPdb *parsed = rz_bin_pdb_parse_from_buf(buf);
	if (!parsed) {
		return;
	}
	rz_bin_pdb_free(parsed);
	if (write_input("input.pdb", data, size)) {
		if (runs++ % 100 == 0) {
			restart();
		}
		ask("idpi input.pdb");
		ask("idpij input.pdb");
		ask("idp input.pdb");
	}
}

static void project(const uint8_t *data, size_t size, char *text) {
	if (write_input("input.rzdb", data, size)) {
		deadline = time(NULL) + 8;
		rzweb_load_project(session, "input.rzdb", 0);
		ask("aflj");
		ask("pdfj @@F");
		ask("tl");
		ask("CLl");
	}
}

static void signature(const uint8_t *data, size_t size, char *text) {
	for (int packed = 0; packed < 2; packed++) {
		RzBuffer *buf = rz_buf_new_with_bytes(data, size);
		RzFlirtInfo info = { 0 };
		RzFlirtNode *node = packed
			? rz_sign_flirt_parse_compressed_pattern_from_buffer(buf, RZ_FLIRT_SIG_ARCH_ANY, &info)
			: rz_sign_flirt_parse_string_pattern_from_buffer(buf, RZ_FLIRT_NODE_OPTIMIZE_MAX, &info);
		rz_sign_flirt_node_free(node);
		rz_sign_flirt_info_fini(&info);
		rz_buf_free(buf);
	}
}

static void magic(const uint8_t *data, size_t size, char *text) {
	if (!write_input("input.magic", data, size)) {
		return;
	}
	RzMagic *rules = rz_magic_new();
	if (rz_magic_load(rules, "input.magic")) {
		int length = 0;
		ut8 *sample = (ut8 *)rz_file_slurp("sample", NULL);
		length = sample ? (int)rz_file_size("sample") : 0;
		free(rz_magic_buffer(rules, sample, length));
		free(sample);
	}
	rz_magic_free(rules);
}

static void contents(const uint8_t *data, size_t size, char *text) {
	free(rz_protobuf_decode(data, size, false));
	free(rz_axml_decode(data, size));
	RzASN1Object *object = rz_asn1_object_parse(data, size);
	if (object) {
		free(rz_asn1_to_string(object));
		rz_structured_data_free(rz_asn1_to_structure(object, true));
		rz_asn1_object_free(object);
	}
	RzX509Certificate *certificate = rz_x509_certificate_parse2(data, size);
	rz_structured_data_free(rz_x509_certificate_to_structure(certificate));
	rz_x509_certificate_free(certificate);
	RzCMS *cms = rz_pkcs7_cms_parse(data, size);
	if (cms) {
		rz_structured_data_free(rz_pkcs7_cms_to_structure(cms));
		RzSpcIndirectDataContent *spc = rz_pkcs7_spcinfo_parse(cms);
		rz_structured_data_free(rz_pkcs7_spcinfo_to_structure(spc));
		rz_pkcs7_spcinfo_free(spc);
		rz_pkcs7_cms_free(cms);
	}
}

static void unpack(const uint8_t *data, size_t size, char *text) {
	int consumed, length;
	free(rz_inflate(data, (int)size, &consumed, &length));
	free(rz_inflate_ignore_header(data, (int)size, &consumed, &length));
	for (int kind = 0; kind < 3; kind++) {
		RzBuffer *from = rz_buf_new_with_bytes(data, size), *to = rz_buf_new_empty(0);
		ut8 used;
		if (kind == 0) {
			rz_inflate_buf(from, to, 1 << 13, &used);
		} else if (kind == 1) {
			rz_lzma_dec_buf(from, to, 1 << 13, &used);
		} else {
			rz_lzma_alone_dec_buf(from, to, 1 << 13);
		}
		rz_buf_free(from);
		rz_buf_free(to);
	}
}

static void texts(const uint8_t *data, size_t size, char *text) {
	free(rz_base64_decode_dyn(text, -1));
	ut8 *out = malloc(size * 4 + 16);
	rz_base91_decode(out, text, (int)strlen(text));
	free(out);
	int length = 0;
	free(rz_punycode_decode(text, (int)strlen(text), &length));
	free(rz_punycode_encode(data, (int)size, &length));
	rz_json_free(rz_json_parse(text));
	free(rz_print_json_indent(text, false, "  ", NULL));
	char *second = memchr(text, '\n', size);
	if (second) {
		*second++ = 0;
		RzDiff *diff = rz_diff_lines_new(text, second, NULL);
		free(rz_diff_unified_text(diff, "a", "b", false, false));
		rz_diff_free(diff);
	}
}

static void demangle(const uint8_t *data, size_t size, char *text) {
	free(rz_demangler_java(text, RZ_DEMANGLER_FLAG_BASE));
	free(rz_demangler_cxx(text, RZ_DEMANGLER_FLAG_BASE));
	free(rz_demangler_objc(text, RZ_DEMANGLER_FLAG_BASE));
	free(rz_demangler_pascal(text, RZ_DEMANGLER_FLAG_BASE));
	free(rz_demangler_rust(text, RZ_DEMANGLER_FLAG_BASE));
	free(rz_demangler_msvc(text, RZ_DEMANGLER_FLAG_BASE));
	free(rz_demangler_dlang(text, RZ_DEMANGLER_FLAG_BASE));
	free(rz_demangler_swift(text, RZ_DEMANGLER_FLAG_BASE));
}

static bool is_late(void *end) {
	return rz_time_now_mono() > *(ut64 *)end;
}

static void regex(const uint8_t *data, size_t size, char *text) {
	const char *subject = strchr(text, '\n') ? strchr(text, '\n') + 1 : "int main(void) { return 0; } aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
	char *pattern = rz_str_ndup(text, (int)strcspn(text, "\n"));
	RzRegex *compiled = rz_regex_new(pattern, RZ_REGEX_EXTENDED, 0, NULL);
	if (compiled) {
		// a pattern may need hours, a search that is stopped must end all the same
		ut64 end = rz_time_now_mono() + 2 * RZ_USEC_PER_SEC;
		rz_regex_set_stop(is_late, &end);
		rz_pvector_free(rz_regex_match_all(compiled, subject, strlen(subject), 0, 0));
		rz_regex_set_stop(NULL, NULL);
		rz_regex_free(compiled);
	}
	free(pattern);
}

static void sdb(const uint8_t *data, size_t size, char *text) {
	Sdb *db = sdb_new0();
	size_t half = strlen(text);
	sdb_text_load_buf(db, text, half);
	char *copy = rz_str_ndup((const char *)data, (int)size);
	free(sdb_querys(db, NULL, 0, half + 1 < size ? text + half + 1 : copy));
	free(copy);
	sdb_free(db);
}

static void type(const uint8_t *data, size_t size, char *text) {
	static RzTypeDB *types;
	if (runs++ % 500 == 0) {
		if (types) {
			rz_type_db_free(types);
		}
		types = rz_type_db_new();
		rz_type_db_set_bits(types, 64);
	}
	char *error = NULL;
	rz_type_parse_string(types, text, &error);
	free(error);
	error = NULL;
	RzType *single = rz_type_parse_string_single(types->parser, text, &error);
	if (single) {
		free(rz_type_as_string(types, single));
		free(rz_type_as_format(types, single));
		rz_type_db_get_bitsize(types, single);
		rz_type_free(single);
	}
	free(error);
}

static void esil(const uint8_t *data, size_t size, char *text) {
	RzAnalysisEsil *machine = rz_analysis_esil_new(rz_analysis_get_esil_config(core->analysis));
	rz_analysis_esil_setup(machine, core->analysis, NULL);
	rz_analysis_esil_parse(machine, text);
	rz_analysis_esil_stack_free(machine);
	rz_analysis_esil_free(machine);
}

static int by_name(const void *a, const void *b, void *user) {
	return strcmp(((const RzAsmPlugin *)a)->name, ((const RzAsmPlugin *)b)->name);
}

// the first byte is the processor, the second its size, byte order and model.
static bool processor(const uint8_t *data, size_t size) {
	static RzPVector *plugins;
	static int last = -1;
	if (size < 3) {
		return false;
	}
	if (!plugins) {
		plugins = rz_pvector_new(NULL);
		RzIterator it;
		RzAsmPlugin **plugin;
		ht_sp_as_iter(rz_asm_get_plugins(core->rasm), &it);
		rz_iterator_foreach(&it, plugin) {
			rz_pvector_push(plugins, *plugin);
		}
		rz_iterator_fini(&it);
		rz_pvector_sort(plugins, by_name, NULL);
	}
	static const int bits[] = { 32, 64, 16, 8 };
	int key = data[0] << 8 | data[1];
	if (key != last) {
		last = key;
		const RzAsmPlugin *plugin = rz_pvector_at(plugins, data[0] % rz_pvector_len(plugins));
		rz_config_set(core->config, "asm.arch", plugin->name);
		if (RZ_STR_ISNOTEMPTY(plugin->cpus)) {
			char *models = strdup(plugin->cpus);
			RzList *each = rz_str_split_list(models, ",", 0);
			rz_config_set(core->config, "asm.cpu", rz_list_get_n(each, (data[1] >> 3) % rz_list_length(each)));
			rz_list_free(each);
			free(models);
		}
		rz_config_set_i(core->config, "asm.bits", bits[data[1] & 3]);
		rz_config_set_b(core->config, "cfg.bigendian", data[1] & 4);
	}
	return true;
}

static int read_code(const uint8_t *data, size_t size, ut64 at, RzAnalysisILVM *vm, RzAnalysisEsil *machine) {
	// a copy of its own, so a read behind the end is seen.
	ut8 *code = rz_mem_dup(data, size);
	RzAsmOp op;
	rz_asm_op_init(&op);
	rz_asm_set_pc(core->rasm, at);
	int length = rz_asm_disassemble(core->rasm, &op, code, (int)size);
	rz_asm_op_fini(&op);
	RzAnalysisOp analysed;
	rz_analysis_op_init(&analysed);
	rz_analysis_op(core->analysis, &analysed, at, code, size, RZ_ANALYSIS_OP_MASK_ALL);
	if (analysed.il_op) {
		RzStrBuf text;
		rz_strbuf_init(&text);
		rz_il_op_effect_stringify(analysed.il_op, &text, true);
		rz_strbuf_fini(&text);
		if (vm) {
			rz_il_vm_step(vm->vm, analysed.il_op, at + 4);
		}
	}
	if (machine) {
		machine->address = at;
		rz_analysis_esil_parse(machine, rz_strbuf_get(&analysed.esil));
	}
	rz_analysis_op_fini(&analysed);
	free(code);
	return length;
}

// all of the code, every fourth place as if the memory ended there.
static void decode(const uint8_t *data, size_t size, char *text) {
	if (!processor(data, size)) {
		return;
	}
	RzAnalysisILVM *vm = rz_analysis_il_vm_new(core->analysis, NULL);
	RzAnalysisEsil *machine = rz_analysis_esil_new(rz_analysis_get_esil_config(core->analysis));
	rz_analysis_esil_setup(machine, core->analysis, NULL);
	size = RZ_MIN(size, 2050);
	for (size_t at = 2, count = 0; at < size; count++) {
		size_t rest = RZ_MIN(size - at, count % 4 == 3 ? 1 + count % 11 : 64);
		at += RZ_MAX(1, read_code(data + at, rest, 0x1000 + at, vm, machine));
	}
	rz_analysis_esil_stack_free(machine);
	rz_analysis_esil_free(machine);
	rz_analysis_il_vm_free(vm);
}

// the first two bytes are the description of a processor.
static const char *description(const uint8_t *data) {
	static RzList *names;
	if (!names) {
		char *listed = core ? rz_core_cmd_str(core, "pdgs") : strdup((const char *)rzweb_cmd_checked(session, "pdgs", 1 << 20));
		names = rz_str_split_list(rz_str_trim_tail(listed), "\n", 0);
	}
	return rz_list_get_n(names, (data[0] << 8 | data[1]) % rz_list_length(names));
}

static void sleigh(const uint8_t *data, size_t size, char *text) {
	static const char *last;
	if (size < 3) {
		return;
	}
	const char *name = description(data);
	if (name != last) {
		last = name;
		rz_config_set(core->config, "asm.arch", "ghidra");
		rz_config_set(core->config, "asm.cpu", name);
	}
	read_code(data + 2, RZ_MIN(size - 2, 64), 0x1000, NULL, NULL);
}

static void decompile(const uint8_t *data, size_t size, char *text) {
	if (size < 3) {
		return;
	}
	char *code = rz_hex_bin2strdup(data + 2, (int)RZ_MIN(size - 2, 512));
	const char *name = description(data);
	char *line = rz_str_newf("e asm.arch=ghidra; e asm.cpu=%s; e ghidra.lang=%s; wx %s; af; pdg; pdgsd 8; af-", name, name, code);
	in_session(line);
	free(line);
	free(code);
}

static void assemble(const uint8_t *data, size_t size, char *text) {
	if (!processor(data, size) || strstr(text + 2, "inc")) { // .include and .incbin read files
		return;
	}
	rz_asm_set_pc(core->rasm, 0x1000);
	rz_assembler_output_free(rz_asm_assemble_source(core->rasm, text + 2));
}

static void format(const uint8_t *data, size_t size, char *text) {
	if (strpbrk(text, "|!`>\n;\"")) {
		return;
	}
	char *line = rz_str_newf("pf %s", text);
	in_session(line);
	free(line);
}

// nothing that starts a program, asks the host, or waits for a person.
static bool harmless(const char *text) {
	if (strpbrk(text, "|!>") || strstr(text, "://") || strstr(text, "/dev") || strstr(text, "/proc") || strstr(text, "/sys")) {
		return false;
	}
	static const char *words[] = { "d", "R", "V", "v", "L", "rm", "mv", "cp", "mkdir", "cd", "#", "%", "=", "sleep", "clear", "q", "ood" };
	for (const char *p = text; *p; p++) {
		if (p > text && !strchr(" ;\n`(@{\"'$", p[-1])) {
			continue;
		}
		for (int i = 0; i < RZ_ARRAY_SIZE(words); i++) {
			if (rz_str_startswith(p, words[i])) {
				return false;
			}
		}
	}
	return true;
}

static void line(const uint8_t *data, size_t size, char *text) {
	if (harmless(text)) {
		in_session(text);
	}
}

static const struct {
	const char *name;
	void (*run)(const uint8_t *data, size_t size, char *text);
	bool session; ///< works on an open file
	bool fields; ///< offsets matter, so most changes keep the length
} targets[] = {
	{ "bin", bin, false, true },
	{ "file", file, true, true },
	{ "svd", svd, true, false },
	{ "rules", rules, true, false },
	{ "modules", modules, true, true },
	{ "pdb", pdb, true, true },
	{ "project", project, true, false },
	{ "signature", signature, false, true },
	{ "magic", magic, false, false },
	{ "contents", contents, false, true },
	{ "unpack", unpack, false, true },
	{ "texts", texts, false, false },
	{ "demangle", demangle, false, false },
	{ "regex", regex, false, false },
	{ "sdb", sdb, false, false },
	{ "type", type, false, false },
	{ "esil", esil, false, false },
	{ "decode", decode, false, true },
	{ "sleigh", sleigh, false, true },
	{ "decompile", decompile, true, true },
	{ "assemble", assemble, false, false },
	{ "format", format, true, false },
	{ "line", line, true, false },
};
static int chosen = -1;

int LLVMFuzzerInitialize(int *count, char ***words) {
	const char *name = getenv("TARGET");
	for (int i = 0; name && i < RZ_ARRAY_SIZE(targets); i++) {
		if (!strcmp(name, targets[i].name)) {
			chosen = i;
		}
	}
	if (chosen < 0) {
		fprintf(stderr, "TARGET names no reader\n");
		exit(2);
	}
	rz_log_set_level(RZ_LOGLVL_FATAL);
	rzweb_break_requested = stop;
	__sanitizer_set_death_callback(write_history);
	if (targets[chosen].session) {
		restart();
	} else {
		core = rz_core_new();
		rz_lib_open_linked(core->lib);
	}
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	char *text = malloc(size + 1);
	memcpy(text, data, size);
	text[size] = 0;
	targets[chosen].run(data, size, text);
	free(text);
	return 0;
}

// counts, sizes and offsets of a header, written in place.
size_t LLVMFuzzerCustomMutator(uint8_t *data, size_t size, size_t max, unsigned int seed) {
	ut32 s = seed | 1;
#define NEXT(n) (s ^= s << 13, s ^= s >> 17, s ^= s << 5, (size_t)(s % (ut32)(n)))
	if (!targets[chosen].fields || size < 16 || NEXT(4) == 0) {
		return LLVMFuzzerMutate(data, size, max);
	}
	for (size_t times = 1 + NEXT(3); times; times--) {
		size_t width = (size_t)1 << NEXT(4);
		size_t reach = NEXT(3) ? RZ_MIN(size, 1024) : size;
		size_t at = NEXT(reach - 8) / (width > 4 ? 4 : width) * (width > 4 ? 4 : width);
		ut64 old = 0, value = 0;
		memcpy(&old, data + at, width);
		static const ut64 limits[] = { 0, 1, UT64_MAX, 0x7f, 0x80, 0x7fff, 0x8000, 0xffff, 0x7fffffff, 0x80000000, 0xffffffff, 0xfffffffe,
			0x10000000, 0x40000000, 0x7fffffffffffffff, 0x8000000000000000 };
		switch (NEXT(7)) {
		case 0:
		case 1: value = limits[NEXT(RZ_ARRAY_SIZE(limits))]; break;
		case 2: value = size - NEXT(3) + 1; break;
		case 3: value = old + NEXT(33) - 16; break;
		case 4: value = old ^ (1ull << NEXT(width * 8)); break;
		case 5: memcpy(&value, data + NEXT(size - 8), width); break;
		case 6: value = NEXT(size); break;
		}
		if (width > 1 && NEXT(4) == 0) {
			value = width == 2 ? rz_swap_ut16(value) : width == 4 ? rz_swap_ut32(value) : rz_swap_ut64(value);
		}
		memcpy(data + at, &value, width);
	}
	return size;
}

// every reader of the engine for libfuzzer. TARGET names the reader, the working directory takes the files it opens.
#include <time.h>
#include <unistd.h>
#include <rz_cmd.h>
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
const unsigned char *rzweb_query(int id, const char *command, int max_bytes);
const char *rzweb_get_last_error(int id);
const char *rzweb_autocomplete(int id, const char *input, int cursor, int limit);
const char *rzweb_get_command_catalog(int id);
int rzweb_open_with(int id, const char *path, const char *options, int write_mode, int io_cache);
int rzweb_open_raw(int id, const char *path, const char *arch, int bits, int big_endian, double address, int io_cache);
int rzweb_open_raw64(int id, const char *path, const char *arch, int bits, int big_endian, const char *address, int io_cache);
int rzweb_map_raw(int id, double offset, double address, double length);
int rzweb_map_raw64(int id, double offset, const char *address, double length);
int rzweb_set_write_mode(int id, int enable);
int rzweb_commit_changes(int id);
int rzweb_file_changed(int id, double offset, double length);
const char *rzweb_get_file_size64(int id);
int rzweb_save_project(int id, const char *path, int compress);
int rzweb_apply_project(int id, const char *path);
extern int (*rzweb_break_requested)(void);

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

static void restart_with(const char *path) {
	if (session) {
		rzweb_close_session(session);
	}
	session = rzweb_create_session();
	deadline = time(NULL) + 8;
	if (!rzweb_open_file(session, path, 0, 1)) {
		fprintf(stderr, "the sample does not open\n");
		exit(2);
	}
}

static void restart(void) {
	restart_with("sample");
}

static bool write_input(const char *path, const uint8_t *data, size_t size) {
	return rz_file_dump(path, data, (int)size, false);
}

// the commands since the session was made: a fault can need more than the last one.
static char *history[3000];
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

static void again(const char *text) {
	remember(text);
	ask(text);
}

static void in_session(const char *text) {
	if (runs++ % 500 == 0) {
		forget();
		restart();
	}
	again(text);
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

static void answers(const uint8_t *data, size_t size, const char *const *commands, size_t count) {
	const char *name = split(data, size) ? "input.mdt" : "input";
	if (!write_input(name, data, size)) {
		return;
	}
	deadline = time(NULL) + 8;
	if (!rzweb_open_file(session, name, 0, 1)) {
		return;
	}
	for (size_t i = 0; i < count; i++) {
		ask(commands[i]);
	}
}

static void file(const uint8_t *data, size_t size, char *text) {
	static const char *const commands[] = { "iaj", "iSj", "iSSj", "isj", "iij", "iEj", "irj", "izzj", "icj", "iMj", "iVj", "iRj", "iTj",
		"iCj", "iH", "iDj", "ilj", "iwj", "idj", "ixj", "id", "iJ", "avglj", "tl", "aa", "aflj", "pdfj @@F", "pdj 32", "pd 32", "px 256" };
	answers(data, size, commands, RZ_ARRAY_SIZE(commands));
}

// the abi of c++ is known for pe files only, so each one is asked for.
static void classes(const uint8_t *data, size_t size, char *text) {
	static const char *const commands[] = { "aa", "aar", "aalg", "aalos", "aalor", "avrr", "avraj", "avra", "acll", "aclj", "acg", "avD @@F", "avx virtual_0x8", "avx speak", "CClj", "axlj", "aflj",
		"e analysis.cpp.abi=msvc", "avrr", "avraj", "avra", "aclj", "e analysis.cpp.abi=itanium" };
	answers(data, size, commands, RZ_ARRAY_SIZE(commands));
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

// what was written is there when the file is opened again.
static void written(const char *open) {
	ut8 block[2][600];
	int length[2] = { 0 }, wrote = 0;
	for (int i = 0; i < 2; i++) {
		ut64 base = 0;
		RzIODesc *desc = rz_io_open_nomap(core->io, open, RZ_PERM_RW, 0644);
		if (desc) {
			rz_io_desc_get_base(desc, &base);
			wrote = i ? wrote : rz_io_desc_write_at(desc, base + 1, (const ut8 *)"seven..", 7);
			length[i] = rz_io_desc_read_at(desc, base, block[i], sizeof(block[i]));
			rz_io_desc_close(desc);
		}
	}
	if (wrote == 7 && (length[0] != length[1] || (length[0] > 0 && memcmp(block[0], block[1], length[0])))) {
		fprintf(stderr, "%s holds something else when it is opened again\n", open);
		abort();
	}
}

// containers and texts with addresses, read and written through their name://
static void archive(const uint8_t *data, size_t size, char *text) {
	static const struct {
		const char *start, *open;
		bool many;
	} kinds[] = {
		{ ":", "ihex://input" }, { "S", "srec://input" }, { "@", "titxt://input" }, { "\x1f\x8b", "gzip://input" }, { "PAGE", "dmp://input" },
		{ "PK", "zip://input" }, { "PK", "zip://input//one.bin" }, { "PK", "zipall://input", true },
		{ "!<arch>", "ar://input//one.bin" }, { "!<arch>", "ar://input", true },
	};
	for (int i = 0; i < RZ_ARRAY_SIZE(kinds); i++) {
		if (size < strlen(kinds[i].start) || memcmp(data, kinds[i].start, strlen(kinds[i].start)) || !write_input("input", data, size)) {
			continue;
		}
		if (kinds[i].many) {
			rz_list_free(rz_io_open_many(core->io, kinds[i].open, RZ_PERM_RW, 0644));
		} else {
			// what is written into a gzip file stays in memory, rizin says so.
			if (*data != 0x1f) {
				written(kinds[i].open);
			}
			rz_io_open_nomap(core->io, kinds[i].open, RZ_PERM_RW, 0644);
		}
		ut32 fd = 0;
		for (bool more = rz_id_storage_get_lowest(core->io->files, &fd); more; more = rz_id_storage_get_next(core->io->files, &fd)) {
			RzIODesc *desc = rz_io_desc_get(core->io, fd);
			ut8 block[600];
			ut64 base = 0, length = rz_io_desc_size(desc);
			rz_io_desc_get_base(desc, &base);
			const ut64 places[] = { 0, base, length / 2, length - 8, length, 0xfff0, UT32_MAX - 8, UT64_MAX - 8 };
			for (int k = 0; k < RZ_ARRAY_SIZE(places); k++) {
				rz_io_desc_read_at(desc, places[k], block, sizeof(block));
				rz_io_desc_write_at(desc, places[k], (const ut8 *)"sixteen letters.", 16);
				rz_io_desc_read_at(desc, places[k], block, 32);
			}
			if (length < 1 << 20) {
				rz_io_desc_resize(desc, length + 40);
				rz_io_desc_resize(desc, length / 2);
			}
		}
		rz_io_close_all(core->io);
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

// the processors of plugins/ stand behind the others, so an input keeps its processor when one is added at the end. processors.py has the same list.
static const char *const added[] = { "ghidra", "jaguar-gpu", "kvx", "mc7", "zpu", "arm.ks", "hexagon.ks", "mips.ks", "ppc.ks", "sparc.ks", "sysz.ks", "x86.ks" };

static int place(const char *name) {
	for (int i = 0; i < RZ_ARRAY_SIZE(added); i++) {
		if (!strcmp(name, added[i])) {
			return i + 1;
		}
	}
	return 0;
}

static int by_name(const void *a, const void *b, void *user) {
	const char *one = ((const RzAsmPlugin *)a)->name, *other = ((const RzAsmPlugin *)b)->name;
	int apart = place(one) - place(other);
	return apart ? apart : strcmp(one, other);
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
	if (length > 0) {
		free(rz_parse_pseudocode(core->parser, rz_asm_op_get_asm(&op)));
	}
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
	if (machine && !rz_strbuf_is_empty(&analysed.esil)) {
		machine->address = at;
		rz_analysis_esil_parse(machine, rz_strbuf_get(&analysed.esil));
	}
	rz_analysis_op_fini(&analysed);
	free(code);
	return length;
}

// all of the code, every fourth place also as if the memory ended there. some processors only read code at whole words.
static void decode(const uint8_t *data, size_t size, char *text) {
	if (!processor(data, size)) {
		return;
	}
	RzAnalysisILVM *vm = rz_analysis_il_vm_new(core->analysis, NULL);
	RzAnalysisEsil *machine = rz_analysis_esil_new(rz_analysis_get_esil_config(core->analysis));
	rz_analysis_esil_setup(machine, core->analysis, NULL);
	size = RZ_MIN(size, 2050);
	// some processors read the code from the file themselves and keep it by its address, so each input has its own.
	static ut64 base;
	base += 0x1000;
	char *name = rz_str_newf("malloc://%zu", size - 2);
	RzIODesc *memory = rz_io_open_at(core->io, name, RZ_PERM_RWX, 0644, base, NULL);
	free(name);
	rz_io_write_at(core->io, base, data + 2, size - 2);
	int least = RZ_MAX(1, rz_analysis_archinfo(core->analysis, RZ_ANALYSIS_ARCHINFO_MIN_OP_SIZE));
	for (size_t at = 2, count = 0; at < size; count++) {
		if (count % 4 == 3) {
			read_code(data + at, RZ_MIN(size - at, 1 + count % 11), base + at - 2, vm, machine);
		}
		at += RZ_MAX(least, read_code(data + at, RZ_MIN(size - at, 64), base + at - 2, vm, machine));
	}
	rz_analysis_esil_stack_free(machine);
	rz_analysis_esil_free(machine);
	rz_analysis_il_vm_free(vm);
	rz_io_desc_close(memory);
}

// the processor, then the names of its model and of its extensions as a file or a person may write them, a line each.
static void model(const uint8_t *data, size_t size, char *text) {
	static const uint8_t code[16] = { 0x13, 0x05, 0x15, 0x00, 0x57, 0x70, 0x01, 0xcd, 0x0b, 0x00, 0x20, 0xd4, 0x01, 0x45, 0x82, 0x80 };
	if (!processor(data, size)) {
		return;
	}
	char *extensions = strchr(text + 2, '\n');
	if (extensions) {
		*extensions++ = 0;
		rz_config_set(core->config, "asm.features", extensions);
	}
	rz_config_set(core->config, "asm.cpu", text + 2);
	for (size_t at = 0; at < sizeof(code); at += 4) {
		read_code(code + at, sizeof(code) - at, 0x1000 + at, NULL, NULL);
	}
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

// the processors jsdec knows. the second byte is their bits and byte order.
static void jsdec(const uint8_t *data, size_t size, char *text) {
	static const char *names[] = { "6502", "8051", "arm", "avr", "dalvik", "m68k", "mips", "ppc", "riscv", "sh", "sparc", "v850", "wasm", "x86" };
	static const int bits[] = { 32, 64, 16, 8 };
	if (size < 3) {
		return;
	}
	char *code = rz_hex_bin2strdup(data + 2, (int)RZ_MIN(size - 2, 512));
	char *line = rz_str_newf("e asm.arch=%s; e asm.bits=%d; e cfg.bigendian=%s; wx %s; af; pdd; pddj; pddA; af-",
		names[data[0] % RZ_ARRAY_SIZE(names)], bits[data[1] & 3], data[1] & 4 ? "true" : "false", code);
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

// with a name, so it can hold itself or be what a record of the table f is read with. the text decides in which form it is shown.
static void format(const uint8_t *data, size_t size, char *text) {
	static const char *with_text[] = { "pf", "pfj", "pfq", "pfc", "pfd", "pfv" };
	static const char *with_name[] = { "pf. f", "pf.j f", "pfd f", "pfa f", "pfw f.a 1", "pf. f.a", "pfc f", "pfs f" };
	const ut32 form = rz_str_djb2_hash(text);
	char *quoted = rz_cmd_escape_arg(text, RZ_CMD_ESCAPE_DOUBLE_QUOTED_ARG);
	const char *with_definition[] = { "pfn f", "pfn tlv.f.1", with_text[form % RZ_ARRAY_SIZE(with_text)] };
	in_session("s entry0");
	for (int i = 0; i < RZ_ARRAY_SIZE(with_definition); i++) {
		char *line = rz_str_newf("%s \"%s\"", with_definition[i], quoted);
		again(line);
		free(line);
	}
	again(with_name[form / 7 % RZ_ARRAY_SIZE(with_name)]);
	free(quoted);
}

// nothing that starts a program, asks the host, or waits for a person.
static bool harmless(const char *text) {
	if (strpbrk(text, "|>") || strstr(text, "://") || strstr(text, "/dev") || strstr(text, "/proc") || strstr(text, "/sys")) {
		return false;
	}
	static const char *words[] = { "d", "R", "V", "v", "L", "rm", "mv", "cp", "mkdir", "cd", "#", "%", "=", "sleep", "clear", "q", "ood" };
	for (const char *p = text; *p; p++) {
		if (*p == '!' && (p == text || p[-1] != '@')) { // @! is the size of the block
			return false;
		}
		if (p > text && !isspace((ut8)p[-1]) && !strchr(";:`(@{\"'$&", p[-1])) {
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

static void must(bool good, const char *what) {
	if (!good) {
		fprintf(stderr, "wrong: %s\n", what);
		abort();
	}
}

static void complete(const char *text, size_t cursor, int limit) {
	deadline = time(NULL) + 4;
	char *answer = rz_str_dup(rzweb_autocomplete(session, text, (int)cursor, limit));
	RzJson *json = rz_json_parse(answer);
	const RzJson *start = json ? rz_json_get(json, "start") : NULL, *end = json ? rz_json_get(json, "end") : NULL, *options = json ? rz_json_get(json, "options") : NULL;
	must(start && end && options && options->type == RZ_JSON_ARRAY, "a completion that is no json");
	must(start->num.u_value <= end->num.u_value && end->num.u_value <= strlen(text), "a completion outside of the line");
	must(options->children.count <= (limit > 0 ? limit : 12), "more completions than asked for");
	rz_json_free(json);
}

// at every place of a short line, at 32 of a long one.
static void completion(const uint8_t *data, size_t size, char *text) {
	if (runs++ % 1000 == 0) {
		restart();
	}
	const size_t length = strlen(text);
	for (size_t at = 0; at <= length; at += length / 32 + 1) {
		complete(text, at, 12);
	}
	complete(text, length, INT_MAX);
}

static void succeeded(int good) {
	const char *error = rzweb_get_last_error(session);
	must(good || (error && *error), "a call that failed without a reason");
}

// the functions a page calls, in any order: each line has a letter and its arguments, tabs stand between the lines of start options.
static void calls(const uint8_t *data, size_t size, char *text) {
	size_t length;
	char *program = rz_file_slurp("sample", &length);
	const bool written = program && write_input("program", (const uint8_t *)program, length);
	free(program);
	if (!written) {
		return;
	}
	remove("saved.rzdb");
	restart_with("program");
	char *rest = NULL;
	for (char *line = strtok_r(text, "\n", &rest); line; line = strtok_r(NULL, "\n", &rest)) {
		char word[32] = "", address[32] = "";
		int a = 0, b = 0, c = 0, at = 0;
		double from = 0, count = 0;
		char *said = line + 1;
		if (!harmless(said)) {
			continue;
		}
		deadline = time(NULL) + 4;
		switch (*line) {
		case 'o':
			sscanf(said, "%1d%1d%n", &a, &b, &at);
			rz_str_replace_char(said, '\t', '\n');
			succeeded(rzweb_open_with(session, "program", said + at, a, b));
			break;
		case 'r':
			sscanf(said, "%31s %d %d %31s %d", word, &a, &b, address, &c);
			succeeded(rzweb_open_raw64(session, "program", word, a, b, address, c));
			break;
		case 'R':
			sscanf(said, "%31s %d %d %lf %d", word, &a, &b, &from, &c);
			succeeded(rzweb_open_raw(session, "program", word, a, b, from, c));
			break;
		case 'm':
			sscanf(said, "%lf %31s %lf", &from, address, &count);
			succeeded(rzweb_map_raw64(session, from, address, count));
			break;
		case 'M': {
			double to = 0;
			sscanf(said, "%lf %lf %lf", &from, &to, &count);
			succeeded(rzweb_map_raw(session, from, to, count));
			break;
		}
		case 'f':
			sscanf(said, "%1d%1d", &a, &b);
			succeeded(rzweb_open_file(session, "program", a, b));
			break;
		case 'w': succeeded(rzweb_set_write_mode(session, atoi(said))); break;
		case 's': succeeded(rzweb_commit_changes(session)); break;
		case 'c':
			sscanf(said, "%lf %lf", &from, &count);
			succeeded(rzweb_file_changed(session, from, count));
			break;
		case 'n': must(rzweb_get_file_size64(session), "no size"); break;
		case ':': rzweb_cmd_checked(session, said, 1 << 20); break;
		case '?': rzweb_query(session, said, 1 << 20); break;
		case 't': complete(said, strlen(said), 12); break;
		case 'h': must(rzweb_get_command_catalog(session), "no list of commands"); break;
		case 'S': succeeded(rzweb_save_project(session, "saved.rzdb", atoi(said))); break;
		case 'L': succeeded(rzweb_load_project(session, "saved.rzdb", atoi(said))); break;
		case 'A': succeeded(rzweb_apply_project(session, "saved.rzdb")); break;
		case 'x': succeeded(rzweb_close_session(session)); session = rzweb_create_session(); break;
		}
	}
	deadline = time(NULL) + 8;
	must(rzweb_open_file(session, "sample", 0, 1), "nothing opens any more");
	const unsigned char *alive = rzweb_cmd_checked(session, "echo still here", 1 << 20);
	must(alive && rz_str_startswith((const char *)alive, "still here"), "no answers any more");
}

static const struct {
	const char *name;
	void (*run)(const uint8_t *data, size_t size, char *text);
	bool session; ///< works on an open file
	bool fields; ///< offsets matter, so most changes keep the length
} targets[] = {
	{ "bin", bin, false, true },
	{ "file", file, true, true },
	{ "classes", classes, true, true },
	{ "svd", svd, true, false },
	{ "rules", rules, true, false },
	{ "modules", modules, true, true },
	{ "pdb", pdb, true, true },
	{ "project", project, true, false },
	{ "signature", signature, false, true },
	{ "magic", magic, false, false },
	{ "contents", contents, false, true },
	{ "unpack", unpack, false, true },
	{ "archive", archive, false, true },
	{ "texts", texts, false, false },
	{ "demangle", demangle, false, false },
	{ "regex", regex, false, false },
	{ "sdb", sdb, false, false },
	{ "type", type, false, false },
	{ "esil", esil, false, false },
	{ "decode", decode, false, true },
	{ "model", model, false, false },
	{ "sleigh", sleigh, false, true },
	{ "decompile", decompile, true, true },
	{ "jsdec", jsdec, true, true },
	{ "assemble", assemble, false, false },
	{ "format", format, true, false },
	{ "line", line, true, false },
	{ "completion", completion, true, false },
	{ "calls", calls, true, false },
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

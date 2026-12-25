// decoders [<processor> <seed> <count>] : random bytes that end after 1 to 17 bytes, each in a block of its own. without words the names
#include <rz_core.h>
static char now[256];
void __asan_on_error(void) { fprintf(stderr, "\n@@ %s\n", now); }
static ut32 state;
static ut32 next(void) { state ^= state << 13; state ^= state >> 17; return state ^= state << 5; }
int main(int argc, char **argv) {
	RzCore *core = rz_core_new();
	if (argc < 4) {
		RzIterator *it = ht_sp_as_iter(rz_asm_get_plugins(core->rasm));
		RzAsmPlugin **p;
		rz_iterator_foreach(it, p) { puts((*p)->name); }
		return 0;
	}
	state = atoi(argv[2]) * 2654435761u + 1;
	rz_config_set_i(core->config, "log.level", RZ_LOGLVL_FATAL);
	const RzAsmPlugin *plugin = ht_sp_find(rz_asm_get_plugins(core->rasm), argv[1], NULL);
	const int all[] = { 8, 16, 32, 64, 27, 48 };
	for (int b = 0; b < 6; b++) for (int big = 0; big < 2; big++) for (int hex = 0; hex < 2; hex++) {
		rz_config_set(core->config, "asm.arch", argv[1]);
		if (!(plugin->bits & all[b])) continue;
		rz_config_set_i(core->config, "asm.bits", all[b]);
		rz_config_set_b(core->config, "cfg.bigendian", big);
		rz_config_set_b(core->config, "asm.invhex", hex);
		rz_config_set_i(core->config, "asm.tabs", hex ? 8 : 0);
		for (int n = 0; n < atoi(argv[3]) >> hex * 3; n++) for (int len = 1; len < 18; len++) {
			ut8 *bytes = malloc(len);
			for (int i = 0; i < len; i++) bytes[i] = next() >> 11;
			if (n % 4 == 1) bytes[0] = n / 4;
			if (n % 4 == 2) bytes[len - 1] = n / 4;
			char *text = rz_hex_bin2strdup(bytes, len);
			const ut64 at = 0x1000 + (n & 7) * 4;
			snprintf(now, sizeof(now), "%s %d %s %s %s", argv[1], all[b], big ? "big" : "little", hex ? "invhex" : "-", text);
			free(text);
			RzAnalysisOp op;
			rz_analysis_op(core->analysis, &op, at, bytes, len, RZ_ANALYSIS_OP_MASK_ALL);
			rz_analysis_op_fini(&op);
			RzAsmOp as;
			rz_asm_op_init(&as);
			rz_asm_set_pc(core->rasm, at);
			rz_asm_disassemble(core->rasm, &as, bytes, len);
			rz_asm_op_fini(&as);
			ut8 *mask = n & 3 ? NULL : rz_analysis_mask(core->analysis, len, bytes, at);
			free(mask);
			free(bytes);
		}
	}
	fprintf(stderr, "@@ end\n");
	return 0;
}

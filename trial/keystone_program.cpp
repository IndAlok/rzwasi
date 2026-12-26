// keystone as a program: keystone <arch> <mode> <syntax> <address>, the text comes in, the bytes go out.
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <keystone/keystone.h>
#include <wasi/api.h>

static bool put(int to, const void *data, size_t size) {
	__wasi_ciovec_t part = { (const uint8_t *)data, size };
	__wasi_size_t done;
	return !__wasi_fd_write(to, &part, 1, &done);
}

static int fail(const char *text) {
	put(2, text, strlen(text));
	return 1;
}

extern "C" __attribute__((export_name("run"))) int run() {
	size_t count, size;
	__wasi_args_sizes_get(&count, &size);
	std::string space(size, 0);
	uint8_t *words[8] = {};
	if (count != 5) {
		return fail("keystone <arch> <mode> <syntax> <address>");
	}
	__wasi_args_get(words, (uint8_t *)space.data());
	std::string text;
	for (uint8_t block[4096];;) {
		__wasi_iovec_t part = { block, sizeof(block) };
		__wasi_size_t done;
		if (__wasi_fd_read(0, &part, 1, &done) || !done) {
			break;
		}
		text.append((char *)block, done);
	}
	const auto number = [&](int at) { return strtoull((char *)words[at], nullptr, 0); };
	ks_engine *ks = nullptr;
	const ks_arch arch = (ks_arch)number(1);
	if (!ks_arch_supported(arch)) {
		return 3;
	}
	ks_err err = ks_open(arch, (int)number(2), &ks);
	if (err != KS_ERR_OK || !ks) {
		fail(ks_strerror(err));
		return 2;
	}
	ks_option(ks, KS_OPT_SYNTAX, number(3));
	unsigned char *bytes = nullptr;
	int code = 0;
	if (ks_asm(ks, text.c_str(), number(4), &bytes, &size, &count)) {
		code = fail(ks_strerror(ks_errno(ks)));
	} else {
		put(1, bytes, size);
	}
	ks_free(bytes);
	ks_close(ks);
	return code;
}

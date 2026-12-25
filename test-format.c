// compares the short way of rizin's text functions with the printf of the C library

#include <rz_util.h>
#include <limits.h>
#include <stdio.h>

static int failed, compared;

static void differs(const char *what, const char *fmt, const char *want, const char *got) {
	if (failed++ < 20) {
		printf("%s, \"%s\": \"%s\" instead of \"%s\"\n", what, fmt, got, want);
	}
}

static int with_libc(char *buf, size_t size, const char *fmt, ...) {
	va_list ap;
	va_start(ap, fmt);
	int ret = vsnprintf(buf, size, fmt, ap);
	va_end(ap);
	return ret;
}

// every length of the target around the text, its bytes behind the end, and the functions that allocate
#define SAME(fmt, ...) \
	do { \
		static char want[4096], got[4096]; \
		const int len = with_libc(want, sizeof(want), fmt, ##__VA_ARGS__); \
		const size_t sizes[] = { 0, 1, 2, len > 0 ? len / 2 : 0, len > 0 ? len : 0, len + 1, len + 2, sizeof(want) }; \
		for (size_t i = 0; i < RZ_ARRAY_SIZE(sizes); i++) { \
			memset(want, 0x55, sizeof(want)); \
			memset(got, 0x55, sizeof(got)); \
			const int a = with_libc(want, sizes[i], fmt, ##__VA_ARGS__), b = rz_str_format(got, sizes[i], fmt, ##__VA_ARGS__); \
			compared++; \
			if (a != b || memcmp(want, got, sizeof(want))) { \
				differs("rz_str_format", fmt, want, got); \
			} \
		} \
		if (len < 0) { \
			break; \
		} \
		char *str = rz_str_newf(fmt, ##__VA_ARGS__); \
		if (strcmp(str, want)) { \
			differs("rz_str_newf", fmt, want, str); \
		} \
		free(str); \
		RzStrBuf sb; \
		rz_strbuf_initf(&sb, fmt, ##__VA_ARGS__); \
		if (strcmp(rz_strbuf_get(&sb), want) || rz_strbuf_length(&sb) != strlen(want)) { \
			differs("rz_strbuf_initf", fmt, want, rz_strbuf_get(&sb)); \
		} \
		char *twice = malloc(strlen(want) * 3 + 1); \
		strcpy(twice, want); \
		for (int i = 0; i < 2; i++) { \
			rz_strbuf_appendf(&sb, fmt, ##__VA_ARGS__); \
			strcat(twice, want); \
			if (strcmp(rz_strbuf_get(&sb), twice) || rz_strbuf_length(&sb) != strlen(twice)) { \
				differs("rz_strbuf_appendf", fmt, twice, rz_strbuf_get(&sb)); \
			} \
		} \
		rz_strbuf_setf(&sb, fmt, ##__VA_ARGS__); \
		if (strcmp(rz_strbuf_get(&sb), want) || rz_strbuf_length(&sb) != strlen(want)) { \
			differs("rz_strbuf_setf", fmt, want, rz_strbuf_get(&sb)); \
		} \
		free(twice); \
		rz_strbuf_fini(&sb); \
	} while (0)

static const char *flags[] = { "", "0", "00", "-", "-0", "0-", "+", " ", "#", "'" };
static const char *widths[] = { "", "1", "2", "7", "8", "16", "20", "21", "31", "32", "33", "100", ".0", ".3", "8.3", "2147483648" };

static ut64 numbers[] = { 0, 1, 9, 10, 11, 99, 100, 255, 256, 65535, 65536, 999999999, 1000000000, 1000000001, INT_MAX, (ut64)INT_MAX + 1, UINT_MAX, (ut64)UINT_MAX + 1,
	9999999999ULL, 999999999999999999ULL, 1000000000000000000ULL, 1000000000000000001ULL, LLONG_MAX, (ut64)LLONG_MAX + 1, ULLONG_MAX, ULLONG_MAX - 1, (ut64)-10, (ut64)-999999999, (ut64)-1000000000,
	(ut64)INT_MIN, (ut64)INT_MIN - 1, 0x0123456789abcdefULL, 0xfedcba9876543210ULL };

static void integers(void) {
	static const char *types[] = { "d", "i", "u", "x", "X", "o", "hd", "hhu", "hhx", "ld", "li", "lu", "lx", "lX", "zd", "zu", "zx", "lld", "lli", "llu", "llx", "llX", "jd", "tx", "c", "lc" };
	ut64 random = 1;
	char fmt[64];
	for (size_t t = 0; t < RZ_ARRAY_SIZE(types); t++) {
		const bool big = types[t][0] == 'j' || (types[t][0] == 'l' && types[t][1] == 'l');
		for (size_t f = 0; f < RZ_ARRAY_SIZE(flags); f++) {
			for (size_t w = 0; w < RZ_ARRAY_SIZE(widths); w++) {
				for (size_t n = 0; n < RZ_ARRAY_SIZE(numbers) + 20; n++) {
					random = random * 6364136223846793005ULL + 1442695040888963407ULL;
					ut64 value = n < RZ_ARRAY_SIZE(numbers) ? numbers[n] : random >> (n % 5 * 13);
					if (!strcmp(types[t], "lc")) {
						value &= 0x7f;
					}
					snprintf(fmt, sizeof(fmt), n % 2 ? "<%%%s%s%s>" : "%%%s%s%s", flags[f], widths[w], types[t]);
					if (big) {
						SAME(fmt, value);
					} else {
						SAME(fmt, (ut32)value);
					}
				}
			}
		}
	}
}

static void strings(void) {
	char longer[1500], fmt[64];
	for (size_t i = 0; i < sizeof(longer); i++) {
		longer[i] = 'a' + i % 26;
	}
	const size_t lengths[] = { 0, 1, 2, 3, 7, 8, 15, 16, 17, 30, 31, 32, 33, 63, 64, 127, 128, 159, 160, 1022, 1023, 1024, 1025, 1499 };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(lengths); i++) {
		longer[lengths[i]] = 0;
		for (size_t f = 0; f < RZ_ARRAY_SIZE(flags); f++) {
			for (size_t w = 0; w < RZ_ARRAY_SIZE(widths); w++) {
				snprintf(fmt, sizeof(fmt), "%%%s%ss", flags[f], widths[w]);
				SAME(fmt, longer);
				snprintf(fmt, sizeof(fmt), "a%%%s%ss,", flags[f], widths[w]);
				SAME(fmt, longer);
			}
		}
		SAME(longer);
		longer[lengths[i]] = 'a' + lengths[i] % 26;
	}
	SAME("%s", (char *)NULL);
	SAME("<%8s>", (char *)NULL);
	SAME("\xc3\xa9 %s \xff", "\xe2\x82\xac\x80");
}

static void mixtures(void) {
	SAME("");
	SAME("%%");
	SAME("%%%%d");
	SAME("100%% of %d", 5);
	SAME("%");
	SAME("abc%");
	SAME("%5%", 1);
	SAME("%y", 1);
	SAME("%5", 1);
	SAME("%l", 1);
	SAME("%ls", L"wide");
	SAME("%2$s %1$s", "a", "b");
	SAME("%*d", 7, 42);
	SAME("%-*d|", 7, 42);
	SAME("%.*s", 3, "abcdef");
	SAME("%.*s", -1, "abcdef");
	SAME("%f %g %e", 1.5, 1e100, -0.0);
	SAME("%s%f", "a", 0.1);
	SAME("%p", (void *)0x1234);
	SAME("%d %s %c %x %llx %lu %zu", -5, "text", 'z', 0xbeefU, 0x1122334455667788ULL, 7ul, (size_t)9);
	SAME("0x%08llx  %02x %02x  %-20s %s ; %d", 0x401000ULL, 0x90U, 0xccU, "nop", "", -1);
	SAME("%s,%s=[%d]", "rsp,8,+", "", 8);
	SAME("%lld,%llu,%lld,%llu,%lld", LLONG_MIN, ULLONG_MAX, LLONG_MIN, ULLONG_MAX, LLONG_MIN);
	SAME("%llu%llu%llu%llu%llu%llu%llu%llu%llu%llu%llu", ULLONG_MAX, ULLONG_MAX, ULLONG_MAX, ULLONG_MAX, ULLONG_MAX, ULLONG_MAX, ULLONG_MAX, ULLONG_MAX, ULLONG_MAX, ULLONG_MAX, ULLONG_MAX);
	SAME("%s.%s.%s.%s.%s.%s.%s.%s.%s.%s.%s.%s.%s.%s.%s.%s", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16");
	SAME("%s.%s.%s.%s.%s.%s.%s.%s.%s.%s.%s.%s.%s.%s.%s.%s.%s", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16", "17");
	SAME("a%cb%cc", 'x', 0);
}

// an argument that lies in the target
static void overlaps(void) {
	static const char *fmts[] = { "%s", "%s%s", "x%s", "%s,%s", "%3$s" };
	for (size_t f = 0; f < RZ_ARRAY_SIZE(fmts); f++) {
		for (size_t at = 0; at < 24; at++) {
			char want[64], got[64];
			strcpy(want, "0123456789abcdefghij");
			memset(want + 21, 0, sizeof(want) - 21);
			memcpy(got, want, sizeof(got));
			const int a = with_libc(want, sizeof(want), fmts[f], want + at, "tail", "end");
			const int b = rz_str_format(got, sizeof(got), fmts[f], got + at, "tail", "end");
			compared++;
			if (a != b || memcmp(want, got, sizeof(got))) {
				differs("an argument in the target", fmts[f], want, got);
			}
		}
	}
	for (size_t len = 0; len < 80; len++) {
		RzStrBuf sb;
		rz_strbuf_init(&sb);
		char want[256] = { 0 };
		for (size_t i = 0; i < len; i++) {
			rz_strbuf_append(&sb, "q");
			want[i] = 'q';
		}
		char *half = strdup(want);
		rz_strbuf_appendf(&sb, "<%s>%d", rz_strbuf_get(&sb), 12);
		snprintf(want + len, sizeof(want) - len, "<%s>%d", half, 12);
		if (strcmp(rz_strbuf_get(&sb), want)) {
			differs("a buffer appended to itself", "<%s>%d", want, rz_strbuf_get(&sb));
		}
		rz_strbuf_setf(&sb, "[%s]", rz_strbuf_get(&sb) + len / 2);
		char *copy = strdup(want);
		snprintf(want, sizeof(want), "[%s]", copy + len / 2);
		if (strcmp(rz_strbuf_get(&sb), want)) {
			differs("a buffer set from itself", "[%s]", want, rz_strbuf_get(&sb));
		}
		free(copy);
		free(half);
		rz_strbuf_fini(&sb);
	}
}

static void json(void) {
	char want[64];
	for (size_t n = 0; n < RZ_ARRAY_SIZE(numbers); n++) {
		PJ *pj = pj_new();
		pj_a(pj);
		pj_n(pj, numbers[n]);
		pj_N(pj, (st64)numbers[n]);
		pj_i(pj, (int)numbers[n]);
		pj_end(pj);
		snprintf(want, sizeof(want), "[%llu,%lld,%d]", (unsigned long long)numbers[n], (long long)numbers[n], (int)numbers[n]);
		if (strcmp(pj_string(pj), want)) {
			differs("json", "[%llu,%lld,%d]", want, pj_string(pj));
		}
		pj_free(pj);
	}
	char text[8] = "ab cd";
	for (int c = 1; c < 256; c++) {
		text[2] = c;
		char *escaped = rz_str_escape_utf8_for_json(text, -1);
		PJ *pj = pj_new();
		pj_s(pj, text);
		snprintf(want, sizeof(want), "\"%s\"", escaped);
		if (strcmp(pj_string(pj), want)) {
			differs("json text", "%s", want, pj_string(pj));
		}
		pj_free(pj);
		free(escaped);
	}
}

int main(void) {
	integers();
	strings();
	mixtures();
	overlaps();
	json();
	printf("%d of %d texts differ from the C library\n", failed, compared);
	return failed ? 1 : 0;
}

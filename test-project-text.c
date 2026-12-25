// writes databases the way a project is saved, compares the text with a plain writer and reads it back

#include <rz_util.h>
#include <sdb.h>
#include <stdio.h>

static ut32 state = 1;

static ut32 rnd(ut32 below) {
	state = state * 1103515245 + 12345;
	return (state >> 8) % below;
}

// half of the texts are full of characters that mean something in the format
static char *text(ut32 most) {
	static const char special[] = "\\/=\n\r";
	const ut32 length = 1 + rnd(most);
	const bool odd = rnd(2);
	char *out = malloc(length + 1);
	for (ut32 i = 0; i < length; i++) {
		out[i] = odd && rnd(3) ? special[rnd(sizeof(special) - 1)] : (char)(1 + rnd(255));
	}
	out[length] = '\0';
	return out;
}

static void fill(Sdb *s) {
	for (ut32 count = rnd(400); count; count--) {
		// a few values are longer than the buffer of the writer
		char *key = text(12), *value = text(rnd(200) ? 300 : 200000);
		sdb_set(s, key, value);
		free(key);
		free(value);
	}
}

typedef struct {
	char *text;
	size_t size, room;
} Plain;

static void put(Plain *out, char c) {
	if (out->size == out->room) {
		out->room = out->room * 2 + 64;
		out->text = realloc(out->text, out->room);
	}
	out->text[out->size++] = c;
}

static void escaped(Plain *out, const char *str, char also) {
	for (; *str; str++) {
		const char c = *str == '\n' ? 'n' : *str == '\r' ? 'r' : *str;
		if (c != *str || c == '\\' || c == also) {
			put(out, '\\');
		}
		put(out, c);
	}
}

static void plain(Plain *out, Sdb *s, const char *path) {
	put(out, '/');
	escaped(out, path, '/');
	put(out, '\n');
	RzPVector *items = sdb_get_items(s, true);
	void **it;
	rz_pvector_foreach (items, it) {
		const char *key = sdbkv_key(*it);
		if (*key == '/') {
			put(out, '\\');
		}
		escaped(out, key, '=');
		put(out, '=');
		escaped(out, sdbkv_value(*it), 0);
		put(out, '\n');
	}
	rz_pvector_free(items);
}

int main(void) {
	static const char *const names[] = { "a", "b/\\=", "c\n" };
	int failed = 0;
	size_t bytes = 0;
	const int rounds = 50;
	for (int i = 0; i < rounds; i++) {
		Sdb *s = sdb_new0(), *again = sdb_new0();
		Plain want = { 0 };
		fill(s);
		plain(&want, s, "");
		for (size_t n = 0; n < RZ_ARRAY_SIZE(names); n++) {
			Sdb *part = sdb_ns(s, names[n], true);
			fill(part);
			put(&want, '\n');
			plain(&want, part, names[n]);
		}
		size_t size = 0;
		const bool saved = sdb_text_save(s, "/project", true);
		char *got = rz_file_slurp("/project", &size);
		const bool same = saved && got && size == want.size && !memcmp(got, want.text, size);
		const bool read = sdb_text_load(again, "/project") && sdb_diff(s, again, NULL, NULL);
		if (!same || !read) {
			printf("database %d: the text %s, reading it back %s\n", i, same ? "is right" : "differs", read ? "works" : "changes it");
			failed++;
		}
		bytes += size;
		free(got);
		free(want.text);
		sdb_free(s);
		sdb_free(again);
	}
	printf("%d databases, %zu bytes, %d wrong\n", rounds, bytes, failed);
	return failed != 0;
}

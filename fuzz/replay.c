// runs saved inputs once each, for builds without libfuzzer: replay <file>…
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

int LLVMFuzzerInitialize(int *count, char ***words);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

size_t LLVMFuzzerMutate(uint8_t *data, size_t size, size_t max) {
	return size;
}

__attribute__((weak)) void __sanitizer_set_death_callback(void (*callback)(void)) {
}

int main(int count, char **words) {
	LLVMFuzzerInitialize(&count, &words);
	for (int i = 1; i < count; i++) {
		FILE *f = fopen(words[i], "rb");
		if (!f) {
			continue;
		}
		fseek(f, 0, SEEK_END);
		size_t size = (size_t)ftell(f);
		rewind(f);
		uint8_t *data = malloc(size + 1);
		size = fread(data, 1, size, f);
		fclose(f);
		LLVMFuzzerTestOneInput(data, size);
		free(data);
	}
	return 0;
}

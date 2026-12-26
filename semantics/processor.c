// runs single x86 instructions on this processor. each one starts in the signal handler that ended the one before it.
#define _GNU_SOURCE
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <ucontext.h>

#define CODE 0x10000
#define WINDOW 0x20000
#define TRAP 0x100
#define FLAGS 0xcd5

#ifdef __x86_64__
#define WIDTH 64
#define WINDOWS 2
static const int places[] = {REG_RAX, REG_RBX, REG_RCX, REG_RDX, REG_RSI, REG_RDI, REG_RBP, REG_RSP, REG_R8, REG_R9, REG_R10, REG_R11, REG_R12, REG_R13, REG_R14, REG_R15, REG_RIP};
static const char *names = "rax rbx rcx rdx rsi rdi rbp rsp r8 r9 r10 r11 r12 r13 r14 r15 rip";
static const uint64_t windows[] = {0x20000, 0x120000000};
#else
#define WIDTH 32
#define WINDOWS 1

static const int places[] = {REG_EAX, REG_EBX, REG_ECX, REG_EDX, REG_ESI, REG_EDI, REG_EBP, REG_ESP, REG_EIP};
static const char *names = "eax ebx ecx edx esi edi ebp esp eip";
static const uint64_t windows[] = {0x20000};
#endif
#define COUNT (sizeof(places) / sizeof(*places))

static const struct { const char *name; int bit; } flags[] = {{"cf", 0}, {"pf", 2}, {"af", 4}, {"zf", 6}, {"sf", 7}, {"df", 10}, {"of", 11}};
#define FLAGCOUNT 7

typedef struct { uint64_t gpr[COUNT], flags; uint8_t xmm[8][16]; } State;
static State *cases, *results;
static int *codes;
static long total, at;
static uint8_t *fresh[WINDOWS];
static char **written;
static ucontext_t home;
static int started;

static uint8_t byte_at(uint64_t address) {
	uint32_t mixed = (uint32_t)address * 0x9e3779b1u;
	return mixed >> 13 ^ mixed >> 24;
}

static uint8_t *vectors(ucontext_t *context) {
#ifdef __x86_64__
	return (uint8_t *)context->uc_mcontext.fpregs->_xmm;
#else
	// behind the old 112 bytes lies the area of fxsave.
	return (uint8_t *)context->uc_mcontext.fpregs + 112 + 160;
#endif
}

static void put(ucontext_t *context, const State *state) {
	for (size_t i = 0; i < COUNT; i++) context->uc_mcontext.gregs[places[i]] = state->gpr[i];
	context->uc_mcontext.gregs[REG_EFL] = (context->uc_mcontext.gregs[REG_EFL] & ~(greg_t)FLAGS) | state->flags | TRAP | 0x202;
	memcpy(vectors(context), state->xmm, sizeof(state->xmm));
}

// what the instruction wrote, and the windows as before.
static char *changes(void) {
	char *text = NULL;
	size_t used = 0;
	for (int w = 0; w < WINDOWS; w++) {
		uint8_t *now = (uint8_t *)(uintptr_t)windows[w];
		if (!memcmp(now, fresh[w], WINDOW)) continue;
		for (size_t i = 0; i < WINDOW; i++) {
			if (now[i] == fresh[w][i]) continue;
			text = realloc(text, used + 32);
			used += sprintf(text + used, " %llx:%02x", (unsigned long long)windows[w] + i, now[i]);
			now[i] = fresh[w][i];
		}
	}
	return text;
}

static void next(int signal, siginfo_t *info, void *data) {
	ucontext_t *context = data;
	if (started) {
		State *state = &results[at];
		for (size_t i = 0; i < COUNT; i++) state->gpr[i] = (WIDTH == 32) ? (uint32_t)context->uc_mcontext.gregs[places[i]] : (uint64_t)context->uc_mcontext.gregs[places[i]];
		state->flags = context->uc_mcontext.gregs[REG_EFL];
		memcpy(state->xmm, vectors(context), sizeof(state->xmm));
		codes[at] = signal == SIGTRAP && info->si_code != TRAP_TRACE && info->si_code != TRAP_BRKPT ? 100 : signal == SIGTRAP ? 0 : signal;
		written[at++] = changes();
	} else {
		home = *context;
		started = 1;
	}
	if (at < total) { put(context, &cases[at]); return; }
	memcpy(context->uc_mcontext.gregs, home.uc_mcontext.gregs, sizeof(home.uc_mcontext.gregs));
	started = 0;
}

// a call of the kernel with random registers could do anything.
static int calls_system(const uint8_t *code) {
	while (*code == 0x66 || *code == 0x67 || (*code >= 0xf0 && *code <= 0xf3) || (*code & 0xe7) == 0x26 || (*code & 0xfe) == 0x64 || (WIDTH == 64 && (*code & 0xf0) == 0x40)) code++;
	return *code == 0xcd || (code[0] == 0x0f && (code[1] == 0x05 || code[1] == 0x34));
}

static void number(const char *text, uint8_t *bytes, int size) {
	size_t length = strlen(text);
	memset(bytes, 0, size);
	for (size_t i = 0; i < length; i++) {
		char c = text[length - 1 - i];
		bytes[i / 2] |= (c <= '9' ? c - '0' : c - 'a' + 10) << (i & 1 ? 4 : 0);
	}
}

static void *area(uint64_t address, size_t size, int rights) {
	void *place = mmap((void *)(uintptr_t)address, size, rights, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
	if (place != (void *)(uintptr_t)address) { perror("mmap"); exit(1); }
	return place;
}

int main(void) {
	uint8_t *code = area(CODE, 0x1000, PROT_READ | PROT_WRITE | PROT_EXEC);
	for (int w = 0; w < WINDOWS; w++) {
		uint8_t *bytes = area(windows[w], WINDOW, PROT_READ | PROT_WRITE);
		for (size_t i = 0; i < WINDOW; i++) bytes[i] = byte_at(windows[w] + i);
		fresh[w] = malloc(WINDOW);
		memcpy(fresh[w], bytes, WINDOW);
	}
	stack_t stack = {.ss_sp = malloc(1 << 18), .ss_size = 1 << 18};
	sigaltstack(&stack, NULL);
	struct sigaction action = {.sa_sigaction = next, .sa_flags = SA_SIGINFO | SA_ONSTACK | SA_NODEFER};
	const int signals[] = {SIGTRAP, SIGSEGV, SIGBUS, SIGILL, SIGFPE};
	for (int i = 0; i < 5; i++) sigaction(signals[i], &action, NULL);

	printf("%s", names);
	for (int i = 0; i < FLAGCOUNT; i++) printf(" %s", flags[i].name);
	for (int i = 0; i < 8; i++) printf(" xmm%d", i);
	printf("\n");
	fflush(stdout);
	char bytes[64], word[64];
	while (scanf("%ld %63s %63s", &total, bytes, word) == 3) {
		memset(code, 0x90, 64);
		for (size_t i = 0; bytes[2 * i]; i++) sscanf(bytes + 2 * i, "%2hhx", &code[i]);
		cases = calloc(total, sizeof(State));
		results = calloc(total, sizeof(State));
		codes = calloc(total, sizeof(int));
		written = calloc(total, sizeof(char *));
		for (long n = 0; n < total; n++) {
			for (size_t i = 0; i < COUNT + FLAGCOUNT + 8; i++) {
				if (scanf("%63s", word) != 1) return 1;
				if (i < COUNT) cases[n].gpr[i] = strtoull(word, NULL, 16);
				else if (i < COUNT + FLAGCOUNT) cases[n].flags |= strtoull(word, NULL, 16) << flags[i - COUNT].bit;
				else number(word, cases[n].xmm[i - COUNT - FLAGCOUNT], 16);
			}
		}
		at = 0;
		const int refused = calls_system(code);
		if (!refused) raise(SIGTRAP);
		for (long n = 0; n < total; n++) {
			const char *reason = refused ? "system" : codes[n] == 0 ? "ok" : codes[n] == SIGSEGV || codes[n] == SIGBUS ? "memory" : codes[n] == SIGILL ? "invalid" : codes[n] == SIGFPE ? "divide" : "trap";
			printf("%s", reason);
			for (size_t i = 0; i < COUNT; i++) printf(" %llx", (unsigned long long)results[n].gpr[i]);
			for (int i = 0; i < FLAGCOUNT; i++) printf(" %d", (int)(results[n].flags >> flags[i].bit & 1));
			for (int i = 0; i < 8; i++) {
				printf(" ");
				for (int b = 15; b >= 0; b--) printf("%02x", results[n].xmm[i][b]);
			}
			printf(" |%s\n", written[n] ? written[n] : "");
			free(written[n]);
		}
		fflush(stdout);
		free(cases); free(results); free(codes); free(written);
	}
}

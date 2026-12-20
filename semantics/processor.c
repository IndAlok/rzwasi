// runs x86 instructions on this processor, one or a few of them. each one starts in the signal handler that ended the one before it.
#define _GNU_SOURCE
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <ucontext.h>
#include <x86intrin.h>
#ifndef __x86_64__
#include <asm/ldt.h>
#include <sys/syscall.h>
#include <unistd.h>
#endif

#define CODE 0x10000
#define PAGE 0x1000
#define TRAP 0x100
#define FLAGS 0xcd5

#ifdef __x86_64__
#define WIDTH 64
#define WINDOWS 2
#define WORD(unit, letter) (unit)->letter##wd
static const int places[] = {REG_RAX, REG_RBX, REG_RCX, REG_RDX, REG_RSI, REG_RDI, REG_RBP, REG_RSP, REG_R8, REG_R9, REG_R10, REG_R11, REG_R12, REG_R13, REG_R14, REG_R15, REG_RIP};
static const char *names = "rax rbx rcx rdx rsi rdi rbp rsp r8 r9 r10 r11 r12 r13 r14 r15 rip";
static const struct { uint64_t start; size_t size; } windows[] = {{0x20000, 0x20000}, {0x120000000, 0x20000}};
#define BASE 0
#else
#define WIDTH 32
#define WINDOWS 2
#define WORD(unit, letter) (unit)->letter##w

static const int places[] = {REG_EAX, REG_EBX, REG_ECX, REG_EDX, REG_ESI, REG_EDI, REG_EBP, REG_ESP, REG_EIP};
static const char *names = "eax ebx ecx edx esi edi ebp esp eip";
static const struct { uint64_t start; size_t size; } windows[] = {{0x20000, 0x20000}, {0, 0x10000}};
// where address 0 of the instructions lies, a program may not have the real one.
#define BASE 0x1000000
#endif
// with 32 bits a random address often meets the memory of this program. a segment that ends behind the windows keeps instructions out of it.
#define WITHIN 7
#define WITHIN_CODE 15
#define COUNT (sizeof(places) / sizeof(*places))

static const struct { const char *name; int bit; } flags[] = {{"cf", 0}, {"pf", 2}, {"af", 4}, {"zf", 6}, {"sf", 7}, {"df", 10}, {"of", 11}};
#define FLAGCOUNT 7

typedef struct { uint64_t gpr[COUNT], flags; uint8_t xmm[8][16], st[8][10]; uint16_t cw, sw; } State;
static State *cases, *results;
static int *codes;
static long total, steps, left;
// the compiler does not know that a signal changes it.
static volatile long at;
static uint8_t *fresh[WINDOWS], unchanged[PAGE];
static char **written;
static ucontext_t home;
static int started;

static uint8_t byte_at(uint64_t address) {
	if (WIDTH == 64 && (address >> 6 & 3) == 2 && (address & 7) > 4) return 0;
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

// the stack of the floating point unit has room for one more number: st7 is empty.
static void put_stack(ucontext_t *context, const State *state) {
	const int top = state->sw >> 11 & 7;
	struct _libc_fpstate *unit = context->uc_mcontext.fpregs;
#ifdef __x86_64__
	unit->ftw = 0xff & ~(1 << ((top + 7) & 7));
#else
	unit->tag = 0xffff0000 | 3 << 2 * ((top + 7) & 7);
#endif
	for (int i = 0; i < 8; i++) memcpy(&unit->_st[i], state->st[i], 10);
	WORD(unit, c) = state->cw;
	WORD(unit, s) = state->sw;
}

static void get_stack(const ucontext_t *context, State *state) {
	const struct _libc_fpstate *unit = context->uc_mcontext.fpregs;
	for (int i = 0; i < 8; i++) memcpy(state->st[i], &unit->_st[i], 10);
	state->cw = WORD(unit, c);
	state->sw = WORD(unit, s);
}

static void put(ucontext_t *context, const State *state) {
	for (size_t i = 0; i < COUNT; i++) context->uc_mcontext.gregs[places[i]] = state->gpr[i];
	context->uc_mcontext.gregs[REG_EFL] = (context->uc_mcontext.gregs[REG_EFL] & ~(greg_t)(FLAGS | 0x44000)) | state->flags | TRAP | 0x202;
	memcpy(vectors(context), state->xmm, sizeof(state->xmm));
	put_stack(context, state);
#ifndef __x86_64__
	for (int i = 0; i < 5; i++) context->uc_mcontext.gregs[(const int[]){REG_DS, REG_ES, REG_SS, REG_FS, REG_GS}[i]] = WITHIN;
	context->uc_mcontext.gregs[REG_CS] = WITHIN_CODE;
#endif
}

static char *changes(void) {
	char *text = NULL;
	size_t used = 0;
	for (int w = 0; w < WINDOWS; w++) {
		uint8_t *now = (uint8_t *)(uintptr_t)(BASE + windows[w].start);
		if (!memcmp(now, fresh[w], windows[w].size)) continue;
		for (size_t i = 0; i < windows[w].size; i++) {
			if (now[i] == fresh[w][i]) continue;
			text = realloc(text, used + 32);
			used += sprintf(text + used, " %llx:%02x", (unsigned long long)windows[w].start + i, now[i]);
			now[i] = fresh[w][i];
		}
	}
	return text;
}

// a call of the kernel with random registers could do anything.
static int calls_system(const uint8_t *code) {
	while (*code == 0x66 || *code == 0x67 || (*code >= 0xf0 && *code <= 0xf3) || (*code & 0xe7) == 0x26 || (*code & 0xfe) == 0x64 || (WIDTH == 64 && (*code & 0xf0) == 0x40)) code++;
	return *code == 0xcd || (code[0] == 0x0f && (code[1] == 0x05 || code[1] == 0x34));
}

static unsigned short data_selector, extra_selector, thread_selector;

static void next(int signal, siginfo_t *info, void *data) {
	ucontext_t *context = data;
	// popf can ask for an exception at each unaligned address, this code uses some.
	__writeeflags(__readeflags() & ~0x40000);
	// the kernel keeps the selectors that an instruction left.
	__asm__("mov %0, %%ds; mov %1, %%es" : : "r"(data_selector), "r"(extra_selector));
	if (WIDTH == 32) __asm__("mov %0, %%gs" : : "r"(thread_selector));
	if (started && signal == SIGTRAP && info->si_code == TRAP_TRACE && --left > 0 && !calls_system((const uint8_t *)(uintptr_t)BASE + (uintptr_t)context->uc_mcontext.gregs[places[COUNT - 1]])) return;
	left = steps;
	if (started) {
		State *state = &results[at];
		for (size_t i = 0; i < COUNT; i++) state->gpr[i] = (WIDTH == 32) ? (uint32_t)context->uc_mcontext.gregs[places[i]] : (uint64_t)context->uc_mcontext.gregs[places[i]];
		state->flags = context->uc_mcontext.gregs[REG_EFL];
		memcpy(state->xmm, vectors(context), sizeof(state->xmm));
		get_stack(context, state);
		codes[at] = signal == SIGTRAP && info->si_code != TRAP_TRACE && info->si_code != TRAP_BRKPT ? 100 : signal == SIGTRAP ? 0 : signal;
		// an instruction that changes itself is left out like every other place outside the windows.
		if (memcmp((void *)(BASE + CODE), unchanged, PAGE)) { memcpy((void *)(BASE + CODE), unchanged, PAGE); codes[at] = SIGSEGV; }
		written[at++] = changes();
	} else {
		home = *context;
		started = 1;
	}
	if (at < total) { put(context, &cases[at]); return; }
	memcpy(context->uc_mcontext.gregs, home.uc_mcontext.gregs, sizeof(home.uc_mcontext.gregs));
	started = 0;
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
	void *wanted = (void *)(uintptr_t)(BASE + address), *place = mmap(wanted, size, rights, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
	if (place != wanted) { perror("mmap"); exit(1); }
	return place;
}

int main(void) {
	uint8_t *code = area(CODE, PAGE, PROT_READ | PROT_WRITE | PROT_EXEC);
	for (int w = 0; w < WINDOWS; w++) {
		const size_t size = windows[w].size;
		uint8_t *bytes = area(windows[w].start, size, PROT_READ | PROT_WRITE);
		for (size_t i = 0; i < size; i++) bytes[i] = byte_at(windows[w].start + i);
		// an instruction that writes to a wrong place must not change what the windows are compared with.
		fresh[w] = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		if (fresh[w] == MAP_FAILED) { perror("mmap"); exit(1); }
		memcpy(fresh[w], bytes, size);
		mprotect(fresh[w], size, PROT_READ);
	}
#ifndef __x86_64__
	struct user_desc within = {.base_addr = BASE, .limit = windows[0].start + windows[0].size - 1, .seg_32bit = 1, .useable = 1};
	struct user_desc code_within = within;
	code_within.entry_number = 1;
	code_within.contents = MODIFY_LDT_CONTENTS_CODE;
	if (syscall(SYS_modify_ldt, 1, &within, sizeof(within)) || syscall(SYS_modify_ldt, 1, &code_within, sizeof(code_within))) { perror("modify_ldt"); exit(1); }
#endif
	stack_t stack = {.ss_sp = malloc(1 << 18), .ss_size = 1 << 18};
	sigaltstack(&stack, NULL);
	struct sigaction action = {.sa_sigaction = next, .sa_flags = SA_SIGINFO | SA_ONSTACK | SA_NODEFER};
	const int signals[] = {SIGTRAP, SIGSEGV, SIGBUS, SIGILL, SIGFPE};
	for (int i = 0; i < 5; i++) sigaction(signals[i], &action, NULL);

	printf("%s", names);
	for (int i = 0; i < FLAGCOUNT; i++) printf(" %s", flags[i].name);
	for (int i = 0; i < 8; i++) printf(" xmm%d", i);
	for (int i = 0; i < 8; i++) printf(" st%d", i);
	printf(" cwd swd");
	unsigned short selector;
#define SELECTOR(name) __asm__("mov %%" #name ", %0" : "=r"(selector)); printf(" " #name "=%x", WIDTH == 64 ? selector : *#name == 'c' ? WITHIN_CODE : WITHIN)
	// amd and intel decode some prefixes differently.
	__builtin_cpu_init();
	printf(" amd=%d", !!__builtin_cpu_is("amd"));
	SELECTOR(cs); SELECTOR(ss); SELECTOR(ds); data_selector = selector; SELECTOR(es); extra_selector = selector; SELECTOR(fs); SELECTOR(gs); thread_selector = selector;
	printf("\n");
	fflush(stdout);
	char bytes[256], word[64];
	while (scanf("%ld %255s %ld", &total, bytes, &steps) == 3) {
		memset(code, 0x90, 128);
		for (size_t i = 0; bytes[2 * i]; i++) sscanf(bytes + 2 * i, "%2hhx", &code[i]);
		memcpy(unchanged, code, PAGE);
		cases = calloc(total, sizeof(State));
		results = calloc(total, sizeof(State));
		codes = calloc(total, sizeof(int));
		written = calloc(total, sizeof(char *));
		for (long n = 0; n < total; n++) {
			for (size_t i = 0; i < COUNT + FLAGCOUNT + 18; i++) {
				if (scanf("%63s", word) != 1) return 1;
				if (i < COUNT) cases[n].gpr[i] = strtoull(word, NULL, 16);
				else if (i < COUNT + FLAGCOUNT) cases[n].flags |= strtoull(word, NULL, 16) << flags[i - COUNT].bit;
				else if (i < COUNT + FLAGCOUNT + 8) number(word, cases[n].xmm[i - COUNT - FLAGCOUNT], 16);
				else if (i < COUNT + FLAGCOUNT + 16) number(word, cases[n].st[i - COUNT - FLAGCOUNT - 8], 10);
				else if (i == COUNT + FLAGCOUNT + 16) cases[n].cw = strtoul(word, NULL, 16);
				else cases[n].sw = strtoul(word, NULL, 16);
			}
		}
		at = 0;
		const int refused = calls_system(code);
		if (!refused) raise(SIGTRAP);
		// something damaged this program, it has to start again.
		if (!refused && at != total) return 1;
		for (long n = 0; n < total; n++) {
			const char *reason = refused ? "system" : codes[n] == 0 ? results[n].sw & 0x40 ? "stack" : "ok" : codes[n] == SIGSEGV || codes[n] == SIGBUS ? "memory" : codes[n] == SIGILL ? "invalid" : codes[n] == SIGFPE ? "divide" : "trap";
			printf("%s", reason);
			for (size_t i = 0; i < COUNT; i++) printf(" %llx", (unsigned long long)results[n].gpr[i]);
			for (int i = 0; i < FLAGCOUNT; i++) printf(" %d", (int)(results[n].flags >> flags[i].bit & 1));
			for (int i = 0; i < 8; i++) {
				printf(" ");
				for (int b = 15; b >= 0; b--) printf("%02x", results[n].xmm[i][b]);
			}
			for (int i = 0; i < 8; i++) {
				printf(" ");
				for (int b = 9; b >= 0; b--) printf("%02x", results[n].st[i][b]);
			}
			printf(" %x %x", results[n].cw, results[n].sw);
			printf(" |%s\n", written[n] ? written[n] : "");
			free(written[n]);
		}
		fflush(stdout);
		free(cases); free(results); free(codes); free(written);
	}
}

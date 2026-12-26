#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <complex.h>
#include <stdarg.h>
struct bits { unsigned a : 3, b : 5; signed c : 12; _Bool flag : 1; union { float f; unsigned char raw[4]; } u; };
enum color { red = -1, green = 7, blue = 0x7fffffff };
typedef int (*compare)(const void *, const void *);
static int by_size(const void *a, const void *b) { const struct bits *x = a, *y = b; return (int)x->b - (int)y->b; }
double mix(double a, float b, long double c, double complex d, int n, ...) { va_list ap; va_start(ap, n); double sum = a * b + (double)c + creal(d); for (int i = 0; i < n; i++) { double next = va_arg(ap, double); sum += next; } va_end(ap); return sum; }
int walk(int argc, char **argv, struct bits table[4][3], enum color which, compare order) {
  int total = 0, i = 0, j; long wide = 1; short small = 2; char text[33]; void *memory = malloc(argc * 16); compare pick = order ? order : by_size;
  for (i = 0; i < 4; i++) for (j = 0; j < 3; j++) { struct bits *cell = &table[i][j]; total += cell->a + cell->c; if (which == green) wide <<= 1; }
  qsort(table, 12, sizeof(struct bits), pick); snprintf(text, sizeof text, "%d %ld", total, wide); memcpy(memory, text, 8); small += (short)strlen(argv[0]); free(memory);
  switch (total & 15) { case 0: return 1; case 1: return 4; case 2: small++; case 3: return small; case 9: return j; case 12: return 77; default: return total + small; } }
int main(int argc, char **argv) { struct bits table[4][3] = {{{1, 2, 3, 1, {1.5f}}}}; return walk(argc, argv, table, argc > 1 ? green : blue, 0) + (int)mix(1, 2, 3, 4 + 5 * I, 2, 1.0, 2.0); }

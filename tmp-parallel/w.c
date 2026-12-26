#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <emscripten.h>
typedef struct n { struct n *next; unsigned key; char text[24]; } N;
int main(void) { for (int r = 0; r < 7; r++) { double t = emscripten_get_now(); unsigned long long s = 0;
  for (int k = 0; k < 40; k++) { N **h = calloc(1 << 16, sizeof *h);
    for (unsigned i = 0; i < 200000; i++) { N *n = malloc(sizeof *n); n->key = i * 2654435761u; snprintf(n->text, 24, "%x", n->key); n->next = h[n->key >> 16]; h[n->key >> 16] = n; }
    for (int i = 0; i < 1 << 16; i++) for (N *n = h[i], *m; n; n = m) { m = n->next; s += strlen(n->text); free(n); } free(h); }
  printf("%.0f ms %llu\n", emscripten_get_now() - t, s); } }

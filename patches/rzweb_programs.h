// programs beside the engine, see rzweb_programs.js.
#ifndef RZWEB_PROGRAMS_H
#define RZWEB_PROGRAMS_H

#include <rz_types.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * runs plugins/<name>.wasm with words as its arguments and input as its standard input.
 *
 * \return the code it ended with, -1 when it did not run to its end, -2 when the stack was too small: then *errors says why. output and errors belong to the caller.
 */
int rzweb_program_run(const char *name, int count, const char *const *words, const ut8 *input, size_t size, ut8 **output, size_t *output_size, char **errors);

#ifdef __cplusplus
}
#endif

#endif

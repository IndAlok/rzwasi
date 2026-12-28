// symbols that rizin calls but never compiles without a network and threads: rz_stop_pipe_* of
// librz/socket/socket.c and rz_signal_sigmask of librz/util/signal.c. a browser has no signals
// to mask and no sockets to interrupt, so they do nothing.
#ifdef __EMSCRIPTEN__

#include <rz_socket.h>
#include <rz_util.h>
#include <emscripten.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>

RZ_API void rz_signal_sigmask(int how, const sigset_t *newmask, sigset_t *oldmask) {
	(void)how;
	(void)newmask;
	(void)oldmask;
}

RZ_API RzStopPipe *rz_stop_pipe_new(void) {
	// opaque handle, never dereferenced: returned non-NULL so callers do not
	// mistake it for an allocation failure, and freeable by rz_stop_pipe_free.
	return (RzStopPipe *)malloc(sizeof(int));
}

RZ_API void rz_stop_pipe_free(RzStopPipe *stop_pipe) {
	free(stop_pipe);
}

RZ_API void rz_stop_pipe_stop(RzStopPipe *stop_pipe) {
	(void)stop_pipe;
}

RZ_API RzStopPipeSelectResult rz_stop_pipe_select_single(RzStopPipe *stop_pipe, RzSocket *sock, bool sock_write, ut64 timeout_ms) {
	// no socket I/O in the browser. report "stopped" so any wait loop in the
	// remote protocol exits at once rather than spinning.
	(void)stop_pipe;
	(void)sock;
	(void)sock_write;
	(void)timeout_ms;
	return RZ_STOP_PIPE_STOPPED;
}

// a tool can return with text left in its buffer, which a native exit would write.
EMSCRIPTEN_KEEPALIVE void rzweb_flush_output(void) {
	fflush(NULL);
}

#endif // __EMSCRIPTEN__

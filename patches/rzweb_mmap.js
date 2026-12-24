// posix keeps a mapping valid after its descriptor closes, and rizin's sdb files
// rely on that. emscripten 3.1.50 looks the descriptor up again in munmap, fails
// with EBADF and never frees the pages. only a writable mapping needs the file.
mergeInto(LibraryManager.library, {
  _munmap_js: (addr, len, prot, flags, fd, offset) => {
    if (prot & 2) SYSCALLS.doMsync(addr, SYSCALLS.getStreamFromFD(fd), len, flags, offset);
    return 0;
  },
});
wrapSyscallFunction('_munmap_js', LibraryManager.library, false);

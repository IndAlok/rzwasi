# the sources of yara and openssl, and libcrypto for both compilers.
set -e
mkdir -p "$OUT/yara"; cd "$(mktemp -d)"
get() { mkdir -p "$1"; git -C "$1" init -q; git -C "$1" fetch -q --depth 1 "$2" "$3"; git -C "$1" checkout -q FETCH_HEAD; echo "$1 $(git -C "$1" rev-parse HEAD)"; }
get yara https://github.com/VirusTotal/yara.git a7f351aab0fbad6713e9091b8e012cc7e870ec76
git -C yara archive HEAD | gzip -9 > "$OUT/yara/yara.tgz"
git ls-remote --tags https://github.com/openssl/openssl.git 'openssl-3.5.*' 'openssl-3.6.*' 'openssl-4.*' | tee "$OUT/yara/openssl-tags.txt"
tag=$(git ls-remote --tags https://github.com/openssl/openssl.git 'openssl-3.5.*' | sed 's|.*/tags/||; s|\^{}||' | sort -uV | tail -1)
get openssl https://github.com/openssl/openssl.git "refs/tags/$tag"; echo "$tag $(git -C openssl rev-parse HEAD)" | tee "$OUT/yara/openssl.txt"
git -C openssl archive HEAD LICENSE.txt Configure Configurations crypto/buildinf.h crypto/err include util/mkbuildinf.pl 2>/dev/null | gzip > "$OUT/yara/openssl-part.tgz" || true
export SOURCE_DATE_EPOCH=0
for way in native wasm; do
  git clone -q openssl "$way"; cd "$way"
  if [ $way = wasm ]; then export CC=emcc AR=emar RANLIB=emranlib; target=linux-generic32; else unset CC AR RANLIB; target=linux-generic64; fi
  start=$SECONDS
  ./Configure $target no-asm no-shared no-threads no-tests no-apps no-docs no-engine no-dso no-sock no-ui-console no-secure-memory no-afalgeng no-module no-legacy no-autoload-config -DNO_SYSLOG > configure.log 2>&1 || { tail -30 configure.log; exit 1; }
  make -j"$(nproc)" build_generated libcrypto.a > make.log 2>&1 || { grep -m20 -i error make.log; tail -5 make.log; exit 1; }
  echo "$way $((SECONDS - start)) s, $(stat -c %s libcrypto.a) bytes, $(${AR:-ar} t libcrypto.a | wc -l) objects"
  mkdir -p "$OUT/yara/$way"; cp libcrypto.a "$OUT/yara/$way/"; cp -r include "$OUT/yara/$way/"; cd ..
done

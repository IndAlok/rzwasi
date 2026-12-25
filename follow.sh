# follows docs/reproduce.md of rzweb in an empty folder. usage: follow.sh <words for --only>
set -eo pipefail
branch=indalok/port-audit home=$PWD
sudo npm install -g n > /dev/null && sudo n 26 > /dev/null && hash -r && export PATH=/usr/local/bin:$PATH && node -v
awk '/^```bash$/{on=1;next} /^```$/{on=0} on' follow.md |
  sed -e "s,git clone https,git clone -b $branch https," \
      -e "/qualify.py/s,\$, --only $* || [ \$? = 2 ]," > "$RUNNER_TEMP/steps.sh"
cat "$RUNNER_TEMP/steps.sh"; echo ======
df -h / | tail -1; rm -rf ~/.emsdk
empty=$(mktemp -d "$RUNNER_TEMP/empty.XXXX"); cd "$empty"
env -u EMSDK -u RZWEB_WASM_DIR -u RZWEB_OLDER_WASM_DIR -u RZWEB_NATIVE -u RZWEB_FIXTURES -u RZWEB_CONTAINERS -u RZWEB_TEST_ELF -u NATIVE -u DRIVER bash -exo pipefail "$RUNNER_TEMP/steps.sh" > "$OUT/follow.log" 2>&1 && code=0 || code=$?
cp reports/report.* "$OUT/" || true
cp reports/*.log "$OUT/" || true
{ git -C rzwasi log -1 --format='rzwasi %H'; git -C rzweb log -1 --format='rzweb %H'; sha256sum rzwasi/dist/manifest.json; ls -l releases releases/*; cat releases/*/SHA256SUMS; du -sh .; } > "$OUT/result.txt" 2>&1 || true
cat "$OUT/result.txt"; tail -25 "$OUT/follow.log"; exit $code

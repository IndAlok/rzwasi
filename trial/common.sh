# the build folder with everything that a link of rizin needs, B and S are the build and the source.
set -euo pipefail
here=$(dirname "$(realpath "${BASH_SOURCE[0]}")"); root=$(dirname "$here"); cd "$root"
export RUNS=${RUNS:-20}
built() { # built <options of build.sh>
  sudo apt-get install -y -q ccache > /dev/null || { sudo apt-get update -q; sudo apt-get install -y -q ccache; } > /dev/null
  pip3 install -q meson==1.7.0
  bash build.sh -o "$root/dist-trial" "$@" > "$OUT/build.log" 2>&1 || { tail -50 "$OUT/build.log"; exit 1; }
  B=$(dirname "$(ls -d "$root"/.rizin-*/build-wasm/build.ninja | head -1)"); S=$(dirname "$B")
}
imports() { node -e 'const m=new WebAssembly.Module(require("fs").readFileSync(process.argv[1]));console.log(WebAssembly.Module.imports(m).map(i=>i.module+"."+i.name).sort().join("\n"))' "$1"; }

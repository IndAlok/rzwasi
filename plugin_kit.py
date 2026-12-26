"""The kit for plugins of one's own: the headers of this rizin, the options of emcc, and examples that are compiled with nothing else."""
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

from build_plugins import ROOT
from plugin_modules import EXCEPTIONS, RUNTIME

KIT = 'plugin-kit.zip'
SOURCES = sorted(path.relative_to(ROOT).as_posix() for path in (ROOT / 'plugin-kit').iterdir())


def add_file(output, source, name):
    # one time and one mode for every file, so that two archives of a build are equal.
    info = ZipInfo(name, (1980, 1, 1, 0, 0, 0))
    info.create_system = 3
    info.external_attr = 0o100644 << 16
    info.compress_type = ZIP_DEFLATED
    with source.open('rb') as reader, output.open(info, 'w') as writer:
        shutil.copyfileobj(reader, writer)


def write_kit(installed, terms, target):
    """packs the kit. installed has every file that rizin installs, by its source."""
    with TemporaryDirectory() as folder:
        top = Path(folder)
        for name in SOURCES:
            shutil.copy(ROOT / name, top)
        for path in terms:
            shutil.copy(path, top)
        for source, place in installed.items():
            if isinstance(place, str) and '/include/librz/' in place:
                header = top / 'include/librz' / place.split('/include/librz/', 1)[1]
                header.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy(source, header)
        subprocess.run(['emcc', '@options', 'hello.c', '-o', 'hello.so'], cwd=top, check=True)
        subprocess.run(['embuilder', 'build', '--pic', *RUNTIME, *EXCEPTIONS['wasm'][1]], check=True)
        subprocess.run(['em++', '@options', '@options-cxx', 'letters.cpp', '-o', 'letters.so'], cwd=top, check=True)
        with ZipFile(target, 'w') as output:
            for path in sorted(path for path in top.rglob('*') if path.is_file()):
                add_file(output, path, path.relative_to(top).as_posix())

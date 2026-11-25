"""Verify that every archived binary is accompanied by its distribution notices."""
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import zipfile


def verify(path, read, binary, expected):
    for name, content in expected.items():
        if read(name) != content:
            raise SystemExit(f"{path}: incorrect {name}")
    with tempfile.TemporaryDirectory() as tmp:
        executable = Path(tmp) / binary
        executable.write_bytes(read(binary))
        metadata = subprocess.check_output(["go", "version", "-m", executable], text=True)
    modules = {f"{f[1]}@{f[2]}" for line in metadata.splitlines()
               if (f := line.split()) and f[0] == "dep"}
    notices = set(expected["THIRD-PARTY-NOTICES.txt"].decode().splitlines())
    missing = modules - notices
    if not modules or missing:
        raise SystemExit(f"{path}: missing module notices or build metadata: {sorted(missing)}")


dist = Path("dist")
profile = sys.argv[1]
expected = {str(p): p.read_bytes() for p in
            [Path("LICENSE"), Path("NOTICE"), *sorted(Path("LICENSES").glob("*"))]
            if p.is_file()}
notice = Path(".release-notices") / profile / "THIRD-PARTY-NOTICES.txt"
expected[notice.name] = notice.read_bytes()
archives = sorted([*dist.glob("*.zip"), *dist.glob("*.tar.gz")])
if not archives:
    raise SystemExit("No release archives found")
for path in archives:
    if path.suffix == ".zip":
        with zipfile.ZipFile(path) as archive:
            verify(path, archive.read, "netsplain.exe", expected)
    else:
        with tarfile.open(path, "r:gz") as archive:
            verify(path, lambda name: archive.extractfile(name).read(), "netsplain", expected)

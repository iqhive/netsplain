"""Collect upstream notices for the packages built by the release profiles."""
import os
from pathlib import Path
import re
import subprocess
import sys


def go(*args, **target):
    return subprocess.check_output(
        ["go", *args], text=True,
        env={**os.environ, "GOWORK": "off", **target},
    ).strip()


def is_notice(path):
    return path.is_file() and re.match(
        r"^(licen[cs]es?|copying|notice|patents|copyright)([._-].*)?$",
        path.name, re.I,
    )


profiles = {
    "linux-windows": [("linux", "amd64", "1"), ("linux", "386", "0"),
                      ("linux", "arm", "0"), ("linux", "arm64", "0"),
                      ("windows", "386", "0"), ("windows", "amd64", "0")],
    "darwin": [("darwin", "amd64", "1"), ("darwin", "arm64", "1")],
}
goroot = Path(go("env", "GOROOT"))
go_title = "Go " + go("env", "GOVERSION")
roots = {go_title: goroot}
files = {go_title: {p for p in goroot.iterdir() if is_notice(p)}}
template = ('{{if .Standard}}go|{{.Dir}}{{else if .Module}}'
            '{{if not .Module.Main}}{{.Module.Path}}@{{.Module.Version}}'
            '|{{.Module.Dir}}|{{.Dir}}{{end}}{{end}}')
for system, arch, cgo in profiles[sys.argv[1]]:
    rows = go("list", "-mod=readonly", "-deps", "-f", template,
              "./cmd/netsplain", GOOS=system, GOARCH=arch, CGO_ENABLED=cgo)
    for row in rows.splitlines():
        if not row:
            continue
        parts = row.split("|")
        if parts[0] == "go":
            key, root, pkg = go_title, goroot, Path(parts[1])
        else:
            key, root, pkg = parts[0], Path(parts[1]), Path(parts[2])
        pkg.relative_to(root)
        roots[key] = root
        notices = files.setdefault(key, set())
        for directory in (pkg, *pkg.parents):
            notices.update(p for p in directory.iterdir() if is_notice(p))
            if directory == root:
                break

sections = []
for key in sorted(files):
    notices = files[key]
    texts = [(str(p.relative_to(roots[key])), p) for p in notices]
    if not texts:
        raise SystemExit(f"Missing distribution notice for {key}")
    sections.append(key)
    for label, path in sorted(texts):
        sections.extend([label, path.read_text(encoding="utf-8").rstrip()])
output = Path(".release-notices") / sys.argv[1] / "THIRD-PARTY-NOTICES.txt"
output.parent.mkdir(parents=True, exist_ok=True)
output.write_text("\n\n".join(sections) + "\n", encoding="utf-8")

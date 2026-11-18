package version

import (
	"runtime"
	"runtime/debug"
	"strings"
	"testing"
)

func vcsBuild(mainVersion, revision, vcsTime, modified string) *debug.BuildInfo {
	bi := &debug.BuildInfo{GoVersion: "go1.27.2"}
	bi.Main.Version = mainVersion
	for k, v := range map[string]string{"vcs.revision": revision, "vcs.time": vcsTime, "vcs.modified": modified} {
		if v != "" {
			bi.Settings = append(bi.Settings, debug.BuildSetting{Key: k, Value: v})
		}
	}
	return bi
}

func TestResolve(t *testing.T) {
	cases := []struct {
		name                           string
		version, commit, date, builtBy string
		bi                             *debug.BuildInfo
		want                           Info
	}{
		{
			name:    "goreleaser stamp wins over build info",
			version: "0.0.0-example.1", commit: "1a2b3c4d5e6f7a8b", date: "2025-01-01T01:02:03Z", builtBy: "goreleaser",
			bi:   vcsBuild("v0.0.0-20250101010203-1a2b3c4d5e6f", "ffff", "2026-01-01T00:00:00Z", "false"),
			want: Info{Version: "v0.0.0-example.1", Commit: "1a2b3c4d5e6f7a8b", Date: "2025-01-01T01:02:03Z", BuiltBy: "goreleaser", GoVersion: "go1.27.2"},
		},
		{
			name: "go install of a tag",
			bi:   vcsBuild("v0.0.0-example.1", "", "", ""),
			want: Info{Version: "v0.0.0-example.1", GoVersion: "go1.27.2"},
		},
		{
			name: "go build in a dirty checkout",
			bi:   vcsBuild("v0.0.0-20250101010203-1a2b3c4d5e6f+dirty", "1a2b3c4d5e6f7a8b", "2025-01-01T01:02:03Z", "true"),
			want: Info{Version: "v0.0.0-20250101010203-1a2b3c4d5e6f+dirty", Commit: "1a2b3c4d5e6f7a8b", Date: "2025-01-01T01:02:03Z", GoVersion: "go1.27.2"},
		},
		{
			name: "devel build with VCS but no module version",
			bi:   vcsBuild("(devel)", "1a2b3c4d5e6f7a8b", "", "true"),
			want: Info{Version: Dev, Commit: "1a2b3c4d5e6f7a8b", Modified: true, GoVersion: "go1.27.2"},
		},
		{
			name: "no build info at all",
			want: Info{Version: Dev, GoVersion: runtime.Version()},
		},
		{
			name:    "stamped snapshot keeps its suffix",
			version: "0.0.0-next",
			want:    Info{Version: "v0.0.0-next", GoVersion: runtime.Version()},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			c.want.Platform = runtime.GOOS + "/" + runtime.GOARCH
			if got := resolve(c.version, c.commit, c.date, c.builtBy, c.bi); got != c.want {
				t.Errorf("resolve() = %+v\nwant       %+v", got, c.want)
			}
		})
	}
}

func TestInfoString(t *testing.T) {
	i := Info{Version: "v0.0.0-example.1", Commit: "1a2b3c4d5e6f7a8b", Date: "2025-01-01T01:02:03Z", BuiltBy: "goreleaser", GoVersion: "go1.27.2", Platform: "linux/amd64"}
	want := "netsplain v0.0.0-example.1 (commit 1a2b3c4d5e6f, built 2025-01-01, by goreleaser, go1.27.2, linux/amd64)"
	if got := i.String(); got != want {
		t.Errorf("String() = %q, want %q", got, want)
	}
	dev := Info{Version: Dev, Commit: "abc", Modified: true, Date: "2025-01-01T00:00:00Z", GoVersion: "go1.27.2", Platform: "windows/amd64"}
	if got := dev.String(); got != "netsplain dev (commit abc, modified, committed 2025-01-01, go1.27.2, windows/amd64)" {
		t.Errorf("String() = %q", got)
	}
}

// The test binary has build info, so Get always names a version.
func TestGet(t *testing.T) {
	if v := Version(); v == "" || strings.ContainsAny(v, " \n") {
		t.Errorf("Version() = %q", v)
	}
}

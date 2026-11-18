// Package version reports linked build information and VCS metadata.
package version

import (
	"fmt"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"time"
)

// Set by the linker (-X); empty in a plain go build.
var (
	version = ""
	commit  = ""
	date    = ""
	builtBy = ""
)

// Dev is the version of a build that carries none: no linker stamp, no
// module version and no VCS information.
const Dev = "dev"

// Info describes one build.
type Info struct {
	// Version is a semantic version with its "v" ("v0.0.0-example.1"), a Go
	// pseudo-version for an untagged build, or Dev.
	Version string `json:"version"`
	Commit  string `json:"commit,omitempty"`
	// Date is the release build time, or the commit time of a VCS build.
	Date string `json:"date,omitempty"`
	// Modified: built from a working tree with uncommitted changes.
	Modified  bool   `json:"modified,omitempty"`
	BuiltBy   string `json:"built_by,omitempty"`
	GoVersion string `json:"go_version"`
	Platform  string `json:"platform"`
}

var get = sync.OnceValue(func() Info {
	return resolve(version, commit, date, builtBy, readBuildInfo())
})

// readBuildInfo is a variable for tests.
var readBuildInfo = func() *debug.BuildInfo {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return nil
	}
	return bi
}

// Get returns this build's Info.
func Get() Info { return get() }

// Version returns this build's version string (Info.Version).
func Version() string { return get().Version }

// resolve builds an Info from the linker stamps, falling back to the
// toolchain's build info field by field.
func resolve(stampVersion, stampCommit, stampDate, stampBuiltBy string, bi *debug.BuildInfo) Info {
	info := Info{
		Version:   normalise(stampVersion),
		Commit:    stampCommit,
		Date:      stampDate,
		BuiltBy:   stampBuiltBy,
		GoVersion: runtime.Version(),
		Platform:  runtime.GOOS + "/" + runtime.GOARCH,
	}
	if bi != nil {
		if bi.GoVersion != "" {
			info.GoVersion = bi.GoVersion
		}
		if info.Version == "" && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
			info.Version = bi.Main.Version
		}
		for _, s := range bi.Settings {
			switch s.Key {
			case "vcs.revision":
				if info.Commit == "" {
					info.Commit = s.Value
				}
			case "vcs.time":
				if info.Date == "" {
					info.Date = s.Value
				}
			case "vcs.modified":
				info.Modified = s.Value == "true"
			}
		}
	}
	if info.Version == "" {
		info.Version = Dev
	}

	if info.Modified && strings.HasSuffix(info.Version, "+dirty") {
		info.Modified = false
	}
	return info
}

// normalise gives a stamped version its "v": goreleaser's {{.Version}} is
// the tag without it, the toolchain's module version has it.
func normalise(v string) string {
	v = strings.TrimSpace(v)
	if v != "" && v[0] >= '0' && v[0] <= '9' {
		return "v" + v
	}
	return v
}

// String is the one-line description --version prints: "netsplain v0.0.0-example.1
// (commit 1a2b3c4d5e6f, built 2025-01-01, by goreleaser, go1.27.2,
// linux/amd64)".
func (i Info) String() string {
	var details []string
	if i.Commit != "" {
		c := i.Commit
		if len(c) > 12 {
			c = c[:12]
		}
		if i.Modified {
			c += ", modified"
		}
		details = append(details, "commit "+c)
	}
	if i.Date != "" {
		label := "committed "
		if i.BuiltBy != "" {
			label = "built "
		}
		details = append(details, label+shortDate(i.Date))
	}
	if i.BuiltBy != "" {
		details = append(details, "by "+i.BuiltBy)
	}
	details = append(details, i.GoVersion, i.Platform)
	return fmt.Sprintf("netsplain %s (%s)", i.Version, strings.Join(details, ", "))
}

// shortDate trims an RFC 3339 time to its date; anything else is kept.
func shortDate(s string) string {
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC().Format("2006-01-02")
	}
	return s
}

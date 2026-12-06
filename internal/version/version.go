// Package version holds build information set by build.sh through -ldflags.
package version

const ReleaseRepo = "UDPING/UDNS"

var (
	Version = "v0.1.0-dev"
	Commit  = ""
	Built   = ""
)

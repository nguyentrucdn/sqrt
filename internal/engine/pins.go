package engine

import "fmt"

// Pin fixes one engine to an exact file.
type Pin struct{ Name, Version, URL, SHA256 string }

// OSVVersion is the pinned OSV-Scanner release. Change it together with its checksums.
const OSVVersion = "2.8.1"

var osvSums = map[string]string{
	"darwin_amd64": "a4c9f489224ef5e0696fb7bb4d85bacdf24b668107af0c072f91298d68662c45",
	"darwin_arm64": "93c32a5854767fe0d99a5065ee082d9d9f62a20499b3dae2d0d7d21e62d84fe5",
	"linux_amd64":  "57f5f728d1d2e5fe74c38e9e900d3ce707316b206360cfc3a798eb997d183b1f",
	"linux_arm64":  "883a9bd165b837e92a745ec87d7a307d663420009f553d1a78415a399a7d63fc",
}

// PinFor returns the pinned file of an engine for a platform.
func PinFor(name, goos, goarch string) (Pin, error) {
	platform := goos + "_" + goarch
	sum, ok := osvSums[platform]
	if name != "osv-scanner" || !ok {
		return Pin{}, fmt.Errorf("%s is not available for %s", name, platform)
	}
	return Pin{
		Name:    name,
		Version: OSVVersion,
		URL:     "https://github.com/google/osv-scanner/releases/download/v" + OSVVersion + "/osv-scanner_" + platform,
		SHA256:  sum,
	}, nil
}

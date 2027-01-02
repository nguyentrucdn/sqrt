package engine

import "fmt"

// Pin fixes one engine to an exact file. A release is pinned only after it has
// been public for two weeks, so a hijacked one is likely to be noticed first.
type Pin struct {
	Name, Version, URL string
	SHA256             string // of the program itself
	Archive            string // SHA-256 of the .tar.gz or .zip holding it, if any
	MB                 int    // download size
}

// Versions in use. Change one together with its checksums.
const (
	OSVVersion      = "2.8.1"
	GitleaksVersion = "8.30.1"
	ZizmorVersion   = "1.33.1"
	OpengrepVersion = "2.2.0"
	NucleiVersion   = "3.11.1" // never below 3.10.0, which fixed five published flaws
)

type build struct {
	file, sum, archive string
}

type tool struct {
	name, version, base string
	mb                  int
	builds              map[string]build // by GOOS_GOARCH
}

var tools = []tool{
	{"osv-scanner", OSVVersion, "https://github.com/google/osv-scanner/releases/download/v" + OSVVersion + "/", 60, map[string]build{
		"darwin_amd64": {"osv-scanner_darwin_amd64", "a4c9f489224ef5e0696fb7bb4d85bacdf24b668107af0c072f91298d68662c45", ""},
		"darwin_arm64": {"osv-scanner_darwin_arm64", "93c32a5854767fe0d99a5065ee082d9d9f62a20499b3dae2d0d7d21e62d84fe5", ""},
		"linux_amd64":  {"osv-scanner_linux_amd64", "57f5f728d1d2e5fe74c38e9e900d3ce707316b206360cfc3a798eb997d183b1f", ""},
		"linux_arm64":  {"osv-scanner_linux_arm64", "883a9bd165b837e92a745ec87d7a307d663420009f553d1a78415a399a7d63fc", ""},
	}},
	{"gitleaks", GitleaksVersion, "https://github.com/gitleaks/gitleaks/releases/download/v" + GitleaksVersion + "/", 8, map[string]build{
		"darwin_amd64": {"gitleaks_" + GitleaksVersion + "_darwin_x64.tar.gz", "cee01fea7173f1b779dff188e1c26ecbcb4027d394acc573b23aaf0be260e291", "dfe101a4db2255fc85120ac7f3d25e4342c3c20cf749f2c20a18081af1952709"},
		"darwin_arm64": {"gitleaks_" + GitleaksVersion + "_darwin_arm64.tar.gz", "ba52fb1bfabbcde42f032afad3d6e0b19dff8ed105229a16e7caa338bbc0e84f", "b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5"},
		"linux_amd64":  {"gitleaks_" + GitleaksVersion + "_linux_x64.tar.gz", "88f91962aa2f93ac6ab281d553b9e125f5197bbbce38f9f2437f7299c32e5509", "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb"},
		"linux_arm64":  {"gitleaks_" + GitleaksVersion + "_linux_arm64.tar.gz", "00e91bbe655bd7c47753e8cfe61cb76ea1a5d7e7702fe161ee40102b46b3823b", "e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080"},
	}},
	{"zizmor", ZizmorVersion, "https://github.com/zizmorcore/zizmor/releases/download/v" + ZizmorVersion + "/", 10, map[string]build{
		"darwin_amd64": {"zizmor-x86_64-apple-darwin.tar.gz", "0f44d0338b15a8052ab231492189c5590fa60adc1e0af0e877c3fcaabd3567df", "8b609d38243c6dd6ddd29bf93d02d886eb507383fe4735b1cde73e66e4de4f29"},
		"darwin_arm64": {"zizmor-aarch64-apple-darwin.tar.gz", "04a7c30003b740ec295fe81cbd1b2f0c6fa02839f10fa715ad64c70e930ae471", "68516d45723aac36e9c87c47d56e8418009fcb919c6ceb44514d85b9d0c1c011"},
		"linux_amd64":  {"zizmor-x86_64-unknown-linux-gnu.tar.gz", "14970ef52920b926a53cd858ca98dced1c85c5b06415cc8a9298a641a41cb772", "3e6a301c7a820a2501915f5a9de8c0486da82bdec7965f068477538a98743d43"},
		"linux_arm64":  {"zizmor-aarch64-unknown-linux-gnu.tar.gz", "9e28bef1be594d183839b699524fbc77ecf7fc743dbcccd7f98d0b7a33b2674f", "aa487c792a7cbbe86e4f8dccd3b66de33b3b51813c090aaa0842d7ea08a3fc35"},
	}},
	{"opengrep", OpengrepVersion, "https://github.com/opengrep/opengrep/releases/download/v" + OpengrepVersion + "/", 176, map[string]build{
		"darwin_amd64": {"opengrep_osx_x86", "764387bef0eab6ce0ce211c4e7c515530a772c1bd08c28e6863963bbe77035fc", ""},
		"darwin_arm64": {"opengrep_osx_arm64", "d7883ca87e3f6370cf3c86719ac478c688bbc91a6a959b52ed513b4e55f26618", ""},
		"linux_amd64":  {"opengrep_linux_x86", "c5c4eaa125fb86348107e90faedee4fb8dfcd69b02eede3d035a7dd798e73a74", ""},
		"linux_arm64":  {"opengrep_linux_aarch64", "135a399a546e555f386dec49fd66ccd4a569245d0e304b0109974c98d97470ca", ""},
	}},
}

// nuclei is not in tools, because nothing else may depend on it. Only internal/seal may
// run it; Run refuses.
var nuclei = tool{"nuclei", NucleiVersion, "https://github.com/projectdiscovery/nuclei/releases/download/v" + NucleiVersion + "/", 47, map[string]build{
	"darwin_amd64": {"nuclei_" + NucleiVersion + "_macOS_amd64.zip", "210c3a197ff53659af7905e2363391664c41755d0569a0ab0566e9884b811ad1", "75c47ce11e9dbd4288a1c895ed85e3c4df9f4acb8237d6d178da6dccd1628f2a"},
	"darwin_arm64": {"nuclei_" + NucleiVersion + "_macOS_arm64.zip", "f427ae885dcd60be25cf27c34a416ef18a803b29e153d5568057d7b6012a454d", "7d7e291addd1fc29a9bf8d089afe878a9799b20229cbea2fb1693fc40fd4c5f0"},
	"linux_amd64":  {"nuclei_" + NucleiVersion + "_linux_amd64.zip", "c49588140f357cbdddd5436dec11201953a4c5390faeec90777f9ee2cfd70251", "ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6"},
	"linux_arm64":  {"nuclei_" + NucleiVersion + "_linux_arm64.zip", "f27098e0be0cc370af52274611608ad61896d7f0a024e35b136327d39e725477", "8044e3d9768ba0a744b2872c1a87e813006f013da97ca9f50f7661a4203bec07"},
}}

// onlySealed recognises Nuclei by its name and by its checksums.
func (p Pin) onlySealed() bool {
	for _, b := range nuclei.builds {
		if p.SHA256 == b.sum {
			return true
		}
	}
	return p.Name == nuclei.name
}

// Nuclei returns the pinned file of Nuclei for a platform. It is optional.
func Nuclei(goos, goarch string) (Pin, error) { return pinIn([]tool{nuclei}, "nuclei", goos, goarch) }

// PinFor returns the pinned file of an engine for a platform.
func PinFor(name, goos, goarch string) (Pin, error) { return pinIn(tools, name, goos, goarch) }

func pinIn(tools []tool, name, goos, goarch string) (Pin, error) {
	platform := goos + "_" + goarch
	for _, t := range tools {
		if b, ok := t.builds[platform]; ok && t.name == name {
			return Pin{Name: name, Version: t.version, URL: t.base + b.file, SHA256: b.sum, Archive: b.archive, MB: t.mb}, nil
		}
	}
	return Pin{}, fmt.Errorf("%s is not available for %s", name, platform)
}

// All returns every engine for a platform.
func All(goos, goarch string) ([]Pin, error) {
	var out []Pin
	for _, t := range tools {
		p, err := PinFor(t.name, goos, goarch)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

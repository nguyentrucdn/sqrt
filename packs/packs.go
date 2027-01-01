// Package packs holds the rule packs that come with the program.
package packs

import "embed"

// Builtin contains one folder per pack. Tests are left out of the program.
//
//go:embed */pack.json */rules/*.yml */playbooks/*.md */framework.json */paths.json
var Builtin embed.FS

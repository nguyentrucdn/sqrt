package packs

import "embed"

// Exposed holds checks for exposed files and debug pages. The files in exposed/nuclei
// come unchanged from the nuclei-templates project, under the licence beside them.
// What the user reads about each one is ours, and is in checks.json.
//
//go:embed exposed/checks.json exposed/LICENSE.md exposed/nuclei/*.yaml
var Exposed embed.FS

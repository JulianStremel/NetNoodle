// Package installscripts holds the public installers. They contain no secrets.
package installscripts

import _ "embed"

//go:embed install.sh
var Shell []byte

//go:embed install.ps1
var PowerShell []byte

// PullShell and PullPowerShell install a pull agent without any connection
// from the agent host to the server (docs/design/pull-mode.md).
//
//go:embed install-pull.sh
var PullShell []byte

//go:embed install-pull.ps1
var PullPowerShell []byte

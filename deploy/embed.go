// Package deploy embeds install.sh so copan-server can serve it at
// /install.sh; the agent never imports this package.
package deploy

import _ "embed"

//go:embed install.sh
var InstallScript []byte

package localrpc

import (
	"github.com/dragpass/keeper/internal/keystore/handlers"
	"github.com/dragpass/keeper/internal/keystore/proto"
)

// serverKeyRefreshMaxRequestBytes caps the opened refresh body. Eight
// RSA-4096 entries with an RSA-4096 root signature sit right at the 8 KiB
// default, and their version and sequence numbers only grow, so the route
// takes four times that.
const serverKeyRefreshMaxRequestBytes = 32 * 1024

// serverKeyRoutes lets the App offer Keeper the server key set it fetched
// from the API, as the Extension does over Native Messaging. The App's bytes
// reach refresh_server_keys unchanged, and every rule of that action (root
// signature over the whole set, sequence, version to key immutability)
// applies as it does there; the route adds none and relaxes none.
var serverKeyRoutes = map[string]appRoute{
	"/v1/server-keys/refresh": {
		action:     proto.ActionRefreshServerKeys,
		input:      func() any { return &handlers.RefreshServerKeysRequest{} },
		plainLimit: serverKeyRefreshMaxRequestBytes,
	},
}

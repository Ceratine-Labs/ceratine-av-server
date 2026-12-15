// Package strictjson is the engine's door to the one strict JSON reader, which
// lives in release/ so that folder can be copied whole into another repository.
package strictjson

import "github.com/Ceratine-Labs/ceratine-av-server/release"

func Object(raw []byte, limit int) (map[string]any, error) { return release.StrictObject(raw, limit) }

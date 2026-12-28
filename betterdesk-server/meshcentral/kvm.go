package meshcentral

// KVM relay uses opaque MNG_KVM binary pipe through meshrelay.ashx with p=2.
// Browser-side MNG_KVM decoding is handled by BetterViewer (panel static JS).

import "github.com/coder/websocket"

// kvmViewCommands are the MNG_KVM commands that only control the picture:
// compression, refresh, pause, display list, display choice and frame rate.
var kvmViewCommands = map[uint16]bool{5: true, 6: true, 8: true, 11: true, 12: true, 13: true}

// viewOnlyMessage reports whether a message of a view-only viewer may reach the
// agent. A binary message is a sequence of packets: command, total length, data.
func viewOnlyMessage(typ websocket.MessageType, data []byte) bool {
	if typ == websocket.MessageText {
		return string(data) == "2"
	}
	if len(data) == 0 {
		return false
	}
	for len(data) > 0 {
		if len(data) < 4 || !kvmViewCommands[readU16(data, 0)] {
			return false
		}
		size := int(readU16(data, 2))
		if size < 4 || size > len(data) {
			return false
		}
		data = data[size:]
	}
	return true
}

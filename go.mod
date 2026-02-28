module github.com/quantum-encoding/voidnote-cli

go 1.24.0

require (
	github.com/quantum-encoding/voidnote-go v0.2.0
	golang.org/x/term v0.40.0
)

require golang.org/x/sys v0.41.0 // indirect

replace github.com/quantum-encoding/voidnote-go => ../sdks/go

module github.com/dashscope/dashscope-confidential-maas

go 1.24.0

toolchain go1.24.6

replace github.com/dashscope/dashscope-confidential-maas/pkg => ./pkg

require (
	github.com/dashscope/dashscope-confidential-maas/pkg v0.0.0
	github.com/google/uuid v1.6.0
	github.com/gorilla/websocket v1.5.3
	github.com/patrickmn/go-cache v2.1.0+incompatible
	github.com/segmentio/encoding v0.5.4
	github.com/stretchr/testify v1.11.1
	github.com/transparency-dev/merkle v0.0.2
)

require (
	github.com/cyberphone/json-canonicalization v0.0.0-20241213102144-19d51d7fe467 // indirect
	github.com/davecgh/go-spew v1.1.1 // indirect
	github.com/hashicorp/golang-lru/v2 v2.0.7 // indirect
	github.com/pmezard/go-difflib v1.0.0 // indirect
	github.com/segmentio/asm v1.1.3 // indirect
	golang.org/x/crypto v0.24.0 // indirect
	golang.org/x/sys v0.21.0 // indirect
	gopkg.in/yaml.v3 v3.0.1 // indirect
)

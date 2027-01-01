# go-re2 (modified copy)

This is a copy of [wasilibs/go-re2](https://github.com/wasilibs/go-re2) at commit `09b06979e2db` (2026-12-24, after v1.13.0), used through a `replace` directive in the main `go.mod`. It contains the C++ RE2 library translated to Go. Tests, build tools and the cgo variant are left out.

The upstream defaults do not fit a WebAssembly filter in Envoy, where every worker has its own instance. The changes:

| File | Change | Reason |
|---|---|---|
| `internal/wasm/memory/mem_wasm.go` (new), `mem_other.go` (build tag) | The RE2 memory grows on demand | Upstream allocates 1 GiB up front, and Envoy does not start |
| `internal/re2.go` | A pattern gets 8 MiB. Only a pattern that is too large for it gets the upstream 128 MiB | Limits the memory that hostile requests can make the DFA caches use |
| `internal/re2_wasm2go.go` | RE2 does not write its own log lines | Request content could fill the Envoy log |

To update it, copy the new upstream version and apply these changes again.

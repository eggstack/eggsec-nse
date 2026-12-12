# NSE check authoring (contributors)

## Layout

- **Scripts:** mirror Nmap categories under `scripts/<category>/` or add clean-room entries under `tests/fixtures/nse_corpus/scripts/`.
- **Manifest:** `tests/fixtures/nse_corpus/manifest.toml` lists corpus entries, profiles, and compatibility expectations.
- **Libraries:** built-ins register through `src/libraries/`; new network/filesystem effects must use **broker** entry points (`broker_dns_lookup`, `broker_tcp_connect_endpoint`, `broker_http_request`, …) — see [`PROVIDERS.md`](PROVIDERS.md).

## Profiles

| Profile | Use |
|---------|-----|
| `ManualPermissive` | CLI/TUI operator discretion |
| `ManualStrict` | Guarded manual with scope CIDRs |
| `AgentSafe` | Automated Eggsec strict surfaces (scoped host services required) |
| `CiSafe` | CI strict; networked NSE denied (`DenyAll` network policy) |

Eggsec maps `ExecutionProfile` → NSE profile on the **scope-bearing strict path** only (`architecture/nse_integration.md` in the eggsec repo).

## CI gates

- `tests/compatibility_corpus_tests.rs` — corpus vs manifest
- `tests/effect_manifest_tests.rs` — library effect classes
- `tests/brokered_stream_tests.rs` — provider-backed I/O

## Versioning

Follow semver on `eggsec-nse` releases; breaking provider or effect-manifest changes require a major bump and Eggsec adoption qualification (M007 thread).
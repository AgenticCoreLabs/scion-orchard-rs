# Inside

How fast it is, what is in the code, and how to run a server.

## Speed

Most questions are answered in about a tenth of a second. The table compares both editions on the same project of 129 files, on a Windows desktop with an Intel i5-9400F and Node.js 24. Each time is the whole command, with the start of the program. Questions are the middle of 9 runs. It was measured just before the first release.

| Command | Rust | JavaScript | Rust is |
| --- | ---: | ---: | ---: |
| `graph build` (first time) | 0.95 s | 3.0 s | 3× faster |
| `graph status` | 51 ms | 592 ms | 12× faster |
| `verify` | 84 ms | 573 ms | 7× faster |
| `affected` | 78 ms | 612 ms | 8× faster |
| `trace` | 82 ms | 685 ms | 8× faster |
| `context` | 104 ms | 1,611 ms | 16× faster |
| `impact` | 332 ms | 701 ms | 2× faster |
| `search` | 129 ms | 764 ms | 6× faster |
| `read` (first time) | 2.3 s | 1.2 s | slower |

## The parts

| Crate | What is in it |
| --- | --- |
| `orchard-core` | Store format, hashes, signatures, sealing, secret masking, rule book |
| `orchard-vcs` | Reading, checkout, history, votes and reviews, undo, merge, backup, verify |
| `orchard-graph` | Knowledge graph, search, `trace`, `affected`, `impact`, `context`, database schema |
| `orchard-governance` | People, teams, rights, invites, shares, AI actors, register, legal holds |
| `orchard-work` | Playbooks, runs, items, goals, workspaces |
| `orchard-net` | Server, sync, company login, Git and CI doors, MCP tools |
| `orchard-cli` | The `orchard` program |

[STORE_FORMAT.md](../STORE_FORMAT.md) describes the store format. Both editions use the same one, so each can check a store that the other made.

## Tests

The tests of the whole program are in [scion-orchard-demos](https://github.com/AgenticCoreLabs/scion-orchard-demos#tests). One of them runs the commands of these pages and compares what they print. Only small tests of single functions stand in the source files here:

```sh
cargo test --workspace
cargo clippy --all-targets -- -D warnings
```

## Run a server

- `orchard clone ADDRESS FOLDER` makes a clone of the store that a server serves. `orchard fetch` and `orchard push` bring the two together. If the server asks for a login, put it in `ORCHARD_SERVER_TOKEN`.
- Each request of a clone is signed with the key of the person. Once the store has a right or a restricted mark, the server answers only to a key that may read the whole store, and keeps back the files that this key may not read. [For companies](COMPANIES.md#separate-computers) shows it.
- `orchard repair lines` puts a line back where its signed records say, if it ever stands in the wrong place.
- `deploy/Caddyfile` puts an encrypted connection in front of `orchard server start`.
- `deploy/orchard.service` is a locked-down service for Linux.
- `.github/workflows/release.yml` runs the tests on Linux, and builds the program for Linux, Windows and macOS.

None of this has been used in a real company yet.

# Artifact evidence manifest

Generate an external manifest for each artifact delivery from
`artifact-manifest.template.json`, and keep it beside the actual inspected files.
The checked-in template is not a completed artifact manifest. Its
`pending` status and `null` values are intentional: they are not zero hashes,
passing results or permission to substitute an intermediate build. The
`artifact-manifest.schema.json` describes the record structure. Schema validation
checks structure, not the truth of build, signature or test claims.

For a structure check, install `jsonschema==4.23.0` in the isolated build
environment and validate the generated record with `jsonschema.validate(record,
schema)`. This is separate from the cryptographic artifact verifier and cannot
turn pending or false observations into a qualified artifact.

Record the following from the exact final checkouts and build:

1. **Source pair:** actual fork URLs, full firmware and companion commits,
   observed tracked/untracked status, hash of any remaining tracked patch, and
   reviewed PR URLs. A dirty build requires its actual source delta to be retained
   and explained; a clean commit hash cannot identify uncommitted source.
2. **Dependencies:** every contributing direct/nested gitlink path and actual
   checkout commit, plus dirty status and SHA256 of approved setup-generated
   patches. Include MicroPython/stm32lib, libngu/secp256k1/Cifra, QR and host
   protocol dependencies. Record Cargo.lock and browser package-lock hashes as
   additional dependency rows (`commit` may be null for lockfile-only rows).
   The schema's `content_sha256` field stores their content hash in that case;
   distinguish them using the exact file path and repository fields.
3. **Tools:** version output, executable SHA256, and package/archive SHA256 when
   available, including the ARM compiler and mpy-cross actually selected by PATH.
   A known baseline toolchain package hash does not identify a different local
   executable. Add dependency rows for host package lock/requirements records.
4. **Build:** actual board, DEBUG_BUILD, host, commands, relevant environment,
   log path/hash, exit status, RNG code-check result, and ELF section sizes.
   Environment records must not include credentials, RPC cookies or private
   material. Keep dependency patch records separate from top-level changes.
5. **Files:** actual DFU/BIN/ELF paths, byte counts and SHA256, computed after
   development signing. Keep the signature inspection logs and record key 0,
   Q1 compatibility, exact version/timestamp and observed `CORRECT` signature.
6. **Tests:** command, source commit, actual simulator/native binary hash, precise
   scope, process exit code and evidence path/hash for each test. Use `incomplete`
   for an interrupted/orphaned process; retain failures and explicit skips.
   Do not infer success from a progress file. Final test evidence must identify
   the implementation actually tested, including relevant worktree changes.

Useful read-only capture commands, from the relevant checkout:

```sh
git remote -v
git rev-parse HEAD
git status --porcelain=v1
git submodule status --recursive
arm-none-eabi-gcc --version
python --version
python -m pip freeze --all
rustc --version
cargo --version
node --version
shasum -a 256 /absolute/path/to/artifact-or-executable
```

Keep private authenticated remote URLs out of the published record. Raw `pip
freeze` may contain host-specific editable paths; retain a sanitized dependency
record plus source commits, not credentials. Do not hash or publish seed data,
private key files or RPC cookies as “build inputs.” The repository's public
key-0 signing identity should be identified by key number and public-key hash.

`qualified-development-artifact` means that the build/RNG/file/signature fields
have been populated and inspected, and the independent verifier has passed with exact unsigned-build correspondence. Retain the verifier script and report hashes in `independent_verification`. It does **not** mean vendor endorsement,
physical-hardware validation, mainnet broadcast, a release, or that every test
category passed. Those boundaries remain explicitly false in this delivery
schema; test results retain their own status. Qualify a delivery only after
all its required acceptance gates have passed on the recorded implementation.

The companion's protocol documents are the authority for derivation and wire
formats. Keep their relevant content hashes with the chosen compatible source
pair. Do not silently update that pair while keeping old binary/test hashes.

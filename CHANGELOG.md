# Changelog

All notable changes to YRLint will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Some versions have no section here: 0.1.7, 0.1.8, and 0.1.11 to 0.1.13.
[GitHub Releases](https://github.com/ThreatFlux/yrlint/releases) has their notes.

## [Unreleased]

### Added
- The minimum Rust version, 1.89.0, is in `Cargo.toml` and the README, and CI runs the
  tests with it. An older Cargo now names that version when it refuses to build YRLint.

## [0.1.14] - 2026-12-31

### Changed
- Runs that passed can fail now: a string that is not defined, a path that does not
  exist, and a string, regex, hex string or comment without an end are errors. See the
  fixes below, which also add warnings for strings, imports and loops.
- Updated Rust to 1.101.0 in `rust-toolchain.toml`, CI, releases and Docker.
- Updated `serde_json`, `thiserror` and the locked dependencies, and the GitHub Actions
  and Docker image pins to their latest stable releases.

### Fixed
- Rules that are indented, or that follow a comment or another rule on the same
  line, are linted. They were skipped without a message.
- `--fix` renames an unused string `$name` to `$_name`, unless that name is taken
  or a set in the condition, such as `$_*`, would include it. It also renames
  `desc`, `author_name` and `created`, and puts an added metadata field on its own
  line. A name that `required_meta` lists is not reported or renamed. The number
  of fixed issues counts only changes that were made, and a fix
  for one of two rules with the same name no longer overwrites the other.
- `UNUSED_STRING` resolves `them` and sets such as `$a*`, so it no longer reports
  strings that are used.
- `UNDEFINED_STRING` and `UNUSED_IMPORT` are reported. They never were before.
  `UNDEFINED_STRING` is an error, so a rule that has one now fails the run. A
  file with an `include` gets no `UNUSED_IMPORT`, because the included rules may
  use the module. The text output lists it under "File-level issues" with its line.
- `--fix` edits a rule at its own position in the file. It used to replace
  every copy of the rule's text in the file, also those in comments and strings.
- Comments, commented-out rules and the contents of literals are no longer read
  as code, and `--fix` does not change them. A commented-out metadata field does
  not count as present, and brackets or keywords in comments and literals no
  longer cause issues such as `UNBALANCED_PARENTHESES`.
- Metadata and string values with an escaped quote or slash are read to their
  end. Length and regex checks used to see only the part before it.
- `import"pe"` without a space is an import, `true`, `false` and negative numbers
  are read as metadata values, and string modifiers after one with arguments, such
  as `xor(1-9) wide`, are read. The first two caused wrong or missing issues.
- `LARGE_LOOP_CONSTANT` is reported for loops such as `for any i in (0..5000)`,
  which it never was before. `LARGE_LOOP_RANGE` looks only at the range of a loop,
  so not at a list of values such as `(1, filesize)`. Both checks work out the
  distance between the ends of the range: `(filesize-16..filesize)` is short,
  `(0..filesize % 65536)` is not. For a range that ends in matches or bytes and does
  not use `filesize`, such as `(0..#a)`, only the distance that it has in every file
  counts, so a range without a warning can still be a long one. With a fixed end, a
  start that can be below 0 counts from its lowest value: `(int8(0)..1000)` is long,
  and so is `(i..1024)` in a loop with `i` from -1. `(0..i)` grows with the file in a
  loop with `i` from `filesize`.
- `MISSING_CONDITION` is also reported for a condition that has only comments.
- `YARA_X_NEGATIVE_INDEX` works out the whole index: `@a[1 - 2]` is negative,
  `@a[-1 + 2]` is not, and `@a[3 - filesize]` depends on the file. In a loop with `i`
  from 1 to 3, `@a[i - 4]` is negative.
- Anonymous strings (`$ = "text"`) get the same checks of their value and modifiers
  as named strings. They were skipped before.
- A string, regex, hex string or comment without an end is a parse error that
  names its line. A `}` in its last characters could close the rule before.
- `SHORT_STRING`, `NOCASE_ON_SHORT_STRING` and `REPEATED_BYTES` count an escape
  sequence such as `\x90` as the one byte that it matches.
- A repeated `private` or `global` rule modifier is found with any space, comment
  or other modifier in between. `YARA_X_BASE64_TOO_SHORT` is reported, which it
  never was before.
- The line number of a `private` or `global` rule is that of the rule, not of the
  blank lines and comments above it.
- The advice on `pe.is_pe` gives `uint16(0) == 0x5A4D`, because the earlier
  `uint32(0) == 0x5A4D` does not match PE files. It also says that the two bytes
  match other files too, and appears only for rules that use the `pe` module for
  nothing else.
- A path that does not exist is an error with exit code 1. YRLint used to report
  "No issues found!".

## [0.1.10] - 2026-11-13

### Changed
- The Docker build uses the official Rust 1.100.0 image, pinned by digest, and no longer
  bootstraps the compiler from the 1.99.1 image. Requested components are installed
  before the nonroot build and the compiler version is asserted.
- Adopted the verified shared release workflow for current-main publishing
  and read-only feature previews.

## [0.1.9] - 2026-11-12

### Changed
- Updated Rust to 1.100.0 across local development, CI, releases and Docker.
  The pinned 1.99.1 image only bootstraps the compiler until official 1.100
  container tags are available; the compiled Rust version is asserted.

## [0.1.6] - 2026-10-21

### Changed
- Refreshed all direct crate requirements, the dependency lockfile, GitHub
  Actions and Docker image pins to their latest stable releases.
- Replaced deprecated `serde_yaml` and its unmaintained `unsafe-libyaml`
  dependency with the maintained pure-Rust `serde-saphyr` YAML parser.

### Fixed
- `release.yml` ends the Windows archive's `.sha256` line with LF, like the
  Unix archives' files. The 0.1.4 and 0.1.5 `yrlint-windows-amd64.zip.sha256`
  assets have no line ending at all; `shasum -a 256 -c` and `sha256sum -c`
  still verify them.

## [0.1.5] - 2026-10-07

### Changed
- The README documents installing yrlint from crates.io with
  `cargo install yrlint --locked`, the first release prepared for crates.io.
  The linter itself is unchanged from 0.1.4.

## [0.1.4] - 2026-10-06

### Changed
- Release builds now attach binaries for Linux (x86_64 glibc and musl, arm64),
  macOS (arm64, x86_64) and Windows (x86_64), each with a SHA-256 checksum,
  plus one CycloneDX SBOM for the release.
- The Docker image builds on Rust 1.99 (Debian 13 trixie) and runs on a
  distroless Debian 13 base as a non-root user.
- Updated `thiserror` to 2.0 and `env_logger` to 0.11. Log output is
  unchanged.
- The crate metadata now points at the real repository,
  <https://github.com/ThreatFlux/yrlint>, and `Cargo.lock` is committed so
  release builds are reproducible.
- The README documents the supported ways to install YRLint: release binaries,
  `cargo install --git`, building from source and Docker.

### Removed
- Unused `indicatif` and `pretty_assertions` dependencies. This also drops the
  unmaintained `number_prefix` crate (RUSTSEC-2025-0119) from the dependency
  tree.

## [0.1.3] - 2026-08-10

### Changed
- First tagged release with the 0.1.2 changes; v0.1.2 was prepared but never
  tagged.

## [0.1.2] - 2026-08-10

### Fixed
- Scoped the release workflow's token permissions to the minimum the release job needs.

## [0.1.1] - 2026-08-07

### Added
- Initial release of YRLint
- YARA rule parsing with a regex-based parser
- Configurable linting through YAML configuration files
- Comprehensive lint rules:
  - Metadata requirements and consistency
  - Rule naming conventions
  - String performance optimizations
  - Condition complexity and ordering
  - YARA-X compatibility
- Multiple output formats: text, JSON, and GitHub Actions
- Automatic fixing of certain issues
- Recursive directory scanning and glob pattern support
- Comprehensive test suite

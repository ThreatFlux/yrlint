# YRLint - YARA Rule Linter

[![CI](https://github.com/ThreatFlux/yrlint/actions/workflows/ci.yml/badge.svg)](https://github.com/ThreatFlux/yrlint/actions/workflows/ci.yml)
[![Security](https://github.com/ThreatFlux/yrlint/actions/workflows/security.yml/badge.svg)](https://github.com/ThreatFlux/yrlint/actions/workflows/security.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

A linter for YARA rules that checks for best practices, performance issues, and correctness.

YRLint reads rules with its own lightweight, regex-based parser. It does not
compile them, so use it alongside the YARA or YARA-X compiler, not instead of it.

## Table of Contents

- [Features](#features)
- [Installation](#installation)
- [Usage](#usage)
- [Configuration](#configuration)
- [Issue Types](#issue-types)
- [Exit Codes](#exit-codes)
- [Contributing](#contributing)
- [License](#license)

## Features

- Checks rule structure: missing conditions, undefined strings and unbalanced braces or parentheses
- Checks rule metadata for completeness
- Enforces naming conventions and best practices
- Finds unused strings and unused module imports
- Identifies potential performance issues in strings and conditions
- Flags some constructs that YARA-X rejects (optional)
- Configurable via YAML
- Multiple output formats (text, JSON, GitHub Actions)
- Automatic fixing of missing or misnamed metadata fields, unused strings and
  duplicate rule modifiers

## Installation

### Prebuilt binaries

Releases built by the release workflow attach archives for Linux (x86_64 glibc
and musl, arm64), macOS (arm64, x86_64) and Windows (x86_64), each with a
`.sha256` checksum file, plus one CycloneDX SBOM for the release. Download them
from the [releases page](https://github.com/ThreatFlux/yrlint/releases).

### Minimum Rust version

Building YRLint needs Rust 1.89 or newer, with the dependency versions in
`Cargo.lock`. Use `--locked`, as the commands below do: without it, Cargo can
choose newer dependencies that need a newer Rust. CI runs all tests with 1.89.0.
The prebuilt binaries need no Rust.

### With Cargo, from Git

```bash
cargo install --locked --git https://github.com/ThreatFlux/yrlint yrlint
```

### From Source

```bash
git clone https://github.com/ThreatFlux/yrlint.git
cd yrlint
cargo build --release --locked
```

The binary will be available at `target/release/yrlint`. In the clone, `rustup`
uses the version pinned in [`rust-toolchain.toml`](rust-toolchain.toml), with
which releases are built. To build with an older one, name it, for example
`cargo +1.89.0 build --release --locked`.

### From crates.io

Once [crates.io](https://crates.io/crates/yrlint) lists a release:

```bash
cargo install yrlint --locked
```

### Docker

```bash
# In a clone of this repository: build the image tagged yrlint
make docker-build
# In the directory that holds your rules
docker run --rm -v "$PWD:/data:ro" yrlint -r rules/
```

The image runs a statically linked yrlint as a non-root user on a distroless
Debian 13 base, with `/data` as the working directory.

## Usage

Basic usage:

```bash
yrlint [OPTIONS] <PATHS>...
```

Examples:

```bash
# Lint a single file
yrlint malware.yar

# Lint the YARA files directly inside a directory
yrlint rules/

# Lint with custom configuration
yrlint -c my-config.yml rules/

# Lint a directory and its subdirectories
yrlint -r rules/

# Lint and fix issues automatically
yrlint --fix rules/

# Print annotations in a GitHub Actions job
yrlint -r -f github rules/
```

### Options

| Option | Default | Description |
| --- | --- | --- |
| `--generate-config` | | Write a default configuration file to the `--config` path and exit |
| `-c`, `--config <CONFIG>` | `.yrlint.yml` | Path to the configuration file |
| `-f`, `--format <FORMAT>` | `text` | Output format: `text`, `json` or `github` |
| `-x`, `--fix` | | Fix issues automatically where possible |
| `--no-fail` | | Exit with `0` even when error issues are found |
| `-i`, `--include <INCLUDE>` | `*.yar,*.yara` | Comma-separated glob patterns to include |
| `-e`, `--exclude <EXCLUDE>` | | Comma-separated glob patterns to exclude |
| `-r`, `--recursive` | | Recursively search directories |
| `-h`, `--help` | | Print help |
| `-V`, `--version` | | Print version |

The include and exclude patterns match file names, not whole paths, and also
apply to files named on the command line. A path that does not exist is an error:
YRLint stops before it checks or fixes anything.

### Automatic fixes

`--fix` rewrites the rule files in place. It:

- renames the metadata fields `desc`, `author_name` and `created` to
  `description`, `author` and `date`, if the rule does not have those yet and
  `required_meta` does not list the old name
- adds other missing required metadata fields with an empty value for you to
  fill in
- renames an unused string `$name` to `$_name`, which tells YARA and YRLint that
  it is unused on purpose. It leaves the string alone if `$_name` is taken or if
  a set in the condition, such as `$_*`, would include it
- removes repeated `private` or `global` rule modifiers when `enforce_yara_x` is on

Each run applies one fix per rule, so run it again until it reports no fixed
issues, and review the result before you commit it.

## Configuration

YRLint can be configured via a YAML file. By default, it looks for `.yrlint.yml`
in the current directory, but you can specify a different file with the `-c`
option. If that file does not exist, YRLint falls back to `.yrlint.yml`, and then
to its built-in defaults.

`yrlint --generate-config` writes the defaults to `.yrlint.yml`, replacing the file
if it exists. [`example-config.yml`](example-config.yml) is a commented example that also
requires a `reference` field and sets a rule name pattern.

| Key | Default | Description |
| --- | --- | --- |
| `required_meta` | `description`, `author`, `date` | Metadata fields every rule must have |
| `name_pattern` | none | Regex that rule names should match |
| `max_rule_name_length` | `128` | Maximum length of a rule name |
| `max_strings_per_rule` | `100` | Maximum number of strings per rule |
| `min_atom_length` | `4` | Minimum length of a text string |
| `warn_unused_strings` | `true` | Warn about strings the condition does not use |
| `forbid_patterns` | `.*`, `.+`, `.*?`, `.{10,}` | Regex fragments to forbid, compared as literal text |
| `allowed_modules` | `pe`, `elf`, `math`, `hash`, `cuckoo`, `magic`, `dotnet`, `time` | YARA modules that rules may import |
| `check_cross_rule_duplicates` | `false` | Accepted, but not implemented yet and has no effect |
| `check_condition_order` | `true` | Suggest putting `filesize` and file header checks first |
| `warn_large_loops` | `true` | Warn about loops with large iteration ranges |
| `loop_max_size` | `1024` | Largest distance between the ends of a loop's range that is not flagged. It is 10 for `(5000..5010)`, which is 11 iterations. For a range that depends on `filesize` but has a limit, such as `(0..filesize % 65536)`, an estimate of the largest distance counts, which can be too high. A range that grows with the file, such as `(0..filesize)`, is always flagged. A range that does not use `filesize` and whose end depends on matches or bytes, such as `(0..#a)` or `(0..uint32(0))`, is flagged only if it is too large in every file, so it can be larger than this without a warning. If the start can be below 0, as in `(int8(0)..1000)` or `(#a - @a..1000)`, and the end is fixed, the lowest start counts, and a start without a limit gives a warning with `no limit` in place of the distance. The variable of an outer loop has the limits of its range or list; other names count as 0 or more |
| `check_rule_complexity` | `true` | Warn about deeply nested or very long conditions |
| `max_condition_depth` | `5` | Maximum depth of nested parentheses in a condition |
| `enforce_yara_x` | `false` | Flag constructs that YARA-X rejects |

A key that is missing from the file takes its default, except `forbid_patterns`,
which is then empty.

Example configuration:

```yaml
required_meta:
  - description
  - author
  - date
  - reference
name_pattern: '^[A-Z]{3}_[A-Za-z0-9_]+$'
forbid_patterns:
  - ".*"
  - ".+"
max_strings_per_rule: 50
enforce_yara_x: true
```

## Issue Types

YRLint checks for a wide range of issues, including:

### Structural Issues

- Missing condition section
- Strings that the condition uses but the rule does not define
- Unbalanced structures (braces, parentheses)
- With `enforce_yara_x`: duplicate rule modifiers, negative array indices, and
  `base64` on strings shorter than 3 bytes

### Metadata Issues

- Missing required metadata fields
- Empty metadata values
- Inconsistent metadata field names

### Naming Issues

- Rule names that are too long
- Rule names that don't match the required pattern
- Non-descriptive rule names (very short, no vowels or no underscore)

### String Issues

- Too many strings in a rule
- Strings that the condition does not use, either by name or through a set such as
  `them` or `$a*`. Strings whose name starts with `$_` are not reported
- Short strings that may match too frequently
- Strings of one repeated character
- Inefficient regex patterns
- Hex strings with too many wildcards

### Condition Issues

- Loops with large iteration ranges
- Inefficient condition ordering
- Overly complex conditions
- Use of disallowed modules
- Modules that a file imports but none of its rules use. A file with an `include`
  is not checked, because the included rules may use the module
- Use of the `pe` module only for `pe.is_pe`, where a file header check can be enough

## Exit Codes

- `0`: No issues found, only info or warning issues found, or `--no-fail` was given
- `1`: Error issues found, or YRLint could not run, for example because a path does
  not exist (also with `--no-fail`)
- `2`: Invalid command-line arguments

## Contributing

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for the
development workflow and how releases work.

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

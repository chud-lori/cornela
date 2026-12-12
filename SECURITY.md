# Security Policy

Cornela is a defensive audit and monitoring tool. It must not include exploit code or instructions for exploiting production systems.

## Supported Versions

Cornela is currently experimental. Security fixes are expected to target the latest published release.

## Reporting Security Issues

Please report security issues privately through GitHub Security Advisories for `chud-lori/cornela` when available.

Do not open a public issue with exploit details, crash reproducers that weaponize a vulnerability, secrets, or host-specific sensitive data.

## Scope

In scope:

- bugs that could cause unsafe behavior when running Cornela
- incorrect packaging or release integrity issues
- privilege-handling issues in install or monitor flows
- parsing bugs that expose sensitive local data unexpectedly

Out of scope:

- requests for exploit code
- unsupported kernel behavior unrelated to Cornela
- findings that only confirm Cornela reports a defensive risk signal

## Verifying Releases

Releases are built and published only by `.github/workflows/release.yml` on a `v*` tag. Each release carries:

| Asset | Purpose |
| --- | --- |
| `cornela-<version>-<arch>-linux.tar.gz` | release archive |
| `<archive>.sha256` | SHA-256 checksum, which detects a corrupted download only |
| `<archive>.sigstore.json` | Sigstore bundle: signature, signing certificate, and Rekor transparency log entry |
| `cornela.cdx.json` | CycloneDX SBOM of the Rust dependency graph from `Cargo.lock` |
| `cornela.cdx.json.sigstore.json` | Sigstore bundle for the SBOM |

Signing is keyless. The release job requests a short-lived certificate from Sigstore with the job's GitHub OIDC token, so the trust anchor is the signer identity, not a published key:

- certificate identity: `https://github.com/chud-lori/cornela/.github/workflows/release.yml@refs/tags/<tag>`
- OIDC issuer: `https://token.actions.githubusercontent.com`

A signature that verifies against that identity was produced by that workflow file, at that tag, in this repository. Replacing a release asset or its checksum does not produce such a signature.

Verify the archive and the SBOM with [cosign](https://docs.sigstore.dev/cosign/system_config/installation/):

```bash
tag=v0.1.8-alpha
archive="cornela-${tag#v}-x86_64-linux.tar.gz"
identity="https://github.com/chud-lori/cornela/.github/workflows/release.yml@refs/tags/$tag"
for file in "$archive" cornela.cdx.json; do
  cosign verify-blob --bundle "$file.sigstore.json" \
    --certificate-identity "$identity" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    "$file"
done
```

Verify the GitHub artifact attestations with the [GitHub CLI](https://cli.github.com/):

```bash
# SLSA build provenance: which workflow, commit, and runner built the archive
gh attestation verify "$archive" --repo chud-lori/cornela \
  --signer-workflow chud-lori/cornela/.github/workflows/release.yml
# SBOM attestation: binds cornela.cdx.json to the archive digest
gh attestation verify "$archive" --repo chud-lori/cornela \
  --predicate-type https://cyclonedx.org/bom
```

`scripts/install-release.sh` runs the checksum check and then the `cosign` check (or `gh attestation verify` when `cosign` is absent) before it unpacks anything. Releases published before signing was added have no `.sigstore.json` bundle; install those with `CORNELA_SKIP_SIGNATURE=1`, which falls back to the checksum alone.

## Build Pipeline Controls

- Every third-party GitHub Action is pinned to a full commit SHA, with the release tag in a trailing comment.
- Workflows default to read-only tokens. Only the release `publish` job can write release assets or request an OIDC token, and it runs no repository code.
- CI runs `cargo clippy -D warnings`, `cargo audit` against the RustSec advisory database, and `cargo deny` for licenses, registry sources, yanked crates, and wildcard version requirements (`deny.toml`). The audit also runs weekly, so a new advisory fails CI without a code change.

## Safe Use

Run Cornela only on systems you own or are authorized to assess. Kernel requirements for the live monitor are listed in [Kernel Support](docs/kernel-support.md). Cornela does not prove exploitability and does not replace patching, seccomp, AppArmor, SELinux, microVMs, or dedicated hosts.

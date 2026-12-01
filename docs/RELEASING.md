# Releasing

Two manual workflows (Actions tab), run from the default branch: **Release** (build and release) and **Publish**
(finishes a release with Windows, and/or pushes the Docker image). Docker is only ever pushed by **Publish**.
Anyone with write access can start them. Tags are semantic versions without `v` (`1.2.0`, `1.2.0-rc.1`).

## Release shapes

The `dev` and `windows` inputs of **Release** pick one of three shapes:

| Shape | Inputs | What happens | Publish needed? |
|---|---|---|---|
| Dev | `dev` on (default) | One run, any branch, nothing signed. Published as a **prerelease**, never `latest`. See [Dev runs](#dev-runs) | Only for a dev Docker image |
| Real without Windows | `dev` off, `windows` off | One run, default branch only. Builds Linux and/or macOS, attaches `cxscanremediate_<ver>_checksums.txt`, and **publishes immediately** as a normal release, marked `latest` unless the tag is below the current latest. No build manifest, no Cosign, no Secrets Manager in the release job. The approval of the `release` environment on the release job is the publish gate | Only for the Docker image (`publish: docker`) |
| Real with Windows | `dev` off, `windows` on | Draft release with a Cosign-signed `build-manifest.txt`, the raw Windows binary and the Windows zips as `unsigned-*`; DevOps signs the binary; **Publish** verifies, re-packs the zips and publishes | Yes: `github` or `both` |

A real release without Windows is published as a normal release whatever the tag, so a tag like `1.3.0-rc.1` is
not a prerelease there and may become `latest`: use `dev` for release candidates.

## Release assets

Same shape as `Checkmarx/ast-cli` (`<ver>` = the tag without a leading `v`; `amd64` is written `x64`):

- `cxscanremediate_<ver>_linux_x64.tar.gz`, `cxscanremediate_<ver>_linux_arm64.tar.gz`,
  `cxscanremediate_<ver>_darwin_universal.tar.gz` (one universal binary, signed and notarized outside dev),
  `cxscanremediate_<ver>_windows_x64.zip`, each holding the binary (`cxscanremediate`, `cxscanremediate.exe`) and
  `LICENSE.txt`;
- an unversioned copy of each (`cxscanremediate_linux_x64.tar.gz`, ..., `cxscanremediate_windows_x64.zip`);
- `cxscanremediate_<ver>_checksums.txt` (`sha256sum` format) over every other asset;
- `scan_and_check.sh`, `scan_and_check.ps1`, and for a real release with Windows `build-manifest.txt(.sig)`.

There are no raw binaries. Only the platforms selected in Release are present.

Releases made before this asset layout (raw binaries, `checksums.txt`) cannot be used by `scan_and_check.sh` /
`scan_and_check.ps1`, and Publish `docker` cannot build their image: both need the archive names above.

## Prerequisites (one-off, DevOps)

- [ ] `release` environment with secrets, by release shape:
  - macOS builds that are not dev (signing and notarization): `SECRET_MANAGER_ROLE_ARN`,
    `SECRET_MANAGER_AWS_REGION`, `SECRET_MANAGER_SECRET_NAME` (Apple cert P12 + password, `AC_USER`, `AC_PASSWORD`).
  - Real release **with Windows** (Release signs `build-manifest.txt`, Publish `github` or `both` verifies it): the
    role must also read the Cosign keys `cosign/private_key`, `cosign/public_key` and `cosign/password`, so
    `SECRET_MANAGER_ROLE_ARN` and `SECRET_MANAGER_AWS_REGION` are needed even without macOS.
  - Docker images (Publish `docker` or `both`, not a dev prerelease): the same role and Cosign keys, to sign the image.
  - Real release **without Windows**: no Cosign key and no Secrets Manager access in the release job. A Linux-only
    release needs no release secret at all; with macOS it needs the Apple secrets above. Dev needs neither.
  - `ECHO_LIBRARIES_ACCESS_KEY` (Go module proxy; without it the build uses `proxy.golang.org`).
- [ ] Only for Publish `docker` or `both`: environment secret `DOCKERHUB_OIDC_CONNECTIONID`, repo variable
      `DOCKERHUB_USERNAME`, and the Docker Hub repository `checkmarx/cx-scan-remediate` with push rights for the
      OIDC connection. The image is linux/amd64 only (no arm64 binary is needed). Release and Publish `github` never read them.
- [ ] **Required reviewers on the `release` environment (mandatory).** Release accepts dev builds from any
      branch, and those builds run in this environment. The environment holds the Cosign signing key, the Apple
      certificate and the Docker Hub push connection. Without a reviewer, anyone with write access could run
      modified workflow code from a branch with those secrets, and that includes signing a forged build
      manifest. Expect approvals for each job that uses the environment: build, release, publish and Docker. For a
      real release without Windows the approval of the release job is the only gate before it is published.
- [ ] Scope the AWS role's trust policy to the environment:
      `token.actions.githubusercontent.com:sub` = `repo:Checkmarx/cx-scan-remediate:environment:release`.
- [ ] `STEP_SECURITY_API_KEY` as a **repo or org-level** secret, not environment-only: the preflight and cleanup
      jobs run without an environment.
- [ ] Repo allowed to use runners `cx-public-ubuntu-x64` and `cx-public-macos-15-x64`.
- [ ] The Windows code-signing certificate subject contains `Checkmarx` (otherwise publish refuses it).

## Cut a release

1. Actions > **Release** > Run workflow (branch: default branch). Set `tag`; turn `dev` **off** for a real
   release. Choose the platforms. `create_release` off is a build-only dry run (artifacts, no release).
2. Watch the run and approve its `release` environment jobs. It builds the selected platforms (macOS signed and
   notarized).
   - **Without Windows**: the release job creates a draft, attaches every asset and
     `cxscanremediate_<ver>_checksums.txt`, then publishes it as a normal release (`latest` unless the tag is below the current latest). You are done, unless you want the
     Docker image: run **Publish** with `docker` (below). `publish: github` then reports "already published".
   - **With Windows**: the release job creates a **draft** with `build-manifest.txt` and `build-manifest.txt.sig`:
     the tag, commit, ref, dev flag and SHA-256 of every draft asset, signed with Cosign. The Windows build is on the
     draft as `unsigned-cxscanremediate_windows_amd64.exe` (for DevOps) and the two Windows zips as
     `unsigned-cxscanremediate_<ver>_windows_x64.zip` and `unsigned-cxscanremediate_windows_x64.zip`. Continue
     with steps 3-4.
3. Hand the Windows binary to DevOps (next section). Do not publish by hand.
4. Run **Publish** (below) with `github`, or `both` to push the Docker image too.

## DevOps signing hand-off

Only for a real release with Windows. DevOps needs write access to this repo.

1. Open the draft release (Releases page) and download `unsigned-cxscanremediate_windows_amd64.exe`.
   Compare its SHA256 with the one in the Release run's summary; stop if it differs.
2. Sign it with the company certificate (Authenticode).
3. Upload `signed-cxscanremediate_windows_amd64.exe` to the same draft. Do not edit or delete other assets; the
   `unsigned-*.zip` files are re-packed with the signed binary by Publish (DevOps signs only the `.exe`).

## Publish

Actions > **Publish** > Run workflow (branch: default branch): same `tag`, and `publish`. Publish is needed for a real
release with Windows (to verify and publish the draft) and for any Docker image; a real release without Windows or a dev
release is already published by Release.

| `publish` | What runs |
|---|---|
| `github` (default) | verifies and publishes the draft release (real with Windows). No Docker input or secret is used. An already published release (real without Windows) reports "already published; nothing to do" |
| `both` | the same, then pushes and signs the Docker image. A release that is already published goes straight to Docker |
| `docker` | pushes the image of an already **published** release (a draft is refused: "publish the release first"). Nothing is verified or published, no manifest key is read |

Approve the run. Publish `github` and `both` do the following:
- verifies `build-manifest.txt` against the Cosign public key from Secrets Manager;
- checks every draft asset against the manifest;
- verifies the Windows signature chain and signer, and checks the signed file is the same build as the unsigned one;
- re-packs both Windows zips from their `unsigned-*.zip` drop-offs, with the signed `.exe` in place of the unsigned
  one (same layout, entry name, mode and time; `zip -X` replaces only that entry; every other entry is checked
  unchanged), and publishes them under their real names; no raw `.exe` is published;
- regenerates `cxscanremediate_<ver>_checksums.txt` and removes every `unsigned-*` / `signed-*` drop-off;
- publishes the release; with `both`, then pushes the Docker image and signs it with Cosign.

The release is marked `latest` (on GitHub and Docker) only when the tag is not below the current latest
release, so a patch of an older line does not take `latest`. With `docker` alone, `latest` moves only when the
tag is the repository's current latest release (not a prerelease).

`build-manifest.txt` and `.sig` stay on the published release and are listed in the checksums file. Deleting the
manifest before publishing would make a failed Publish unrecoverable without a rebuild. Deleting it after
publishing fails on immutable releases.

Publish refuses, before publishing anything:
- a run from a branch other than the default branch;
- a draft without a valid `build-manifest.txt` signature, or one built for another tag;
- a draft whose manifest says `dev=true` (dev runs never create drafts, so this means tampering);
- an invalid `publish` value;
- a published prerelease (a dev release) with `github` or `both`;
- a draft asset added or changed since the build, or one missing from it;
- any `.exe` that is not a drop-off (releases carry no raw binaries);
- any `.zip` without its `unsigned-*` drop-off, including a zip left by an earlier failed Publish run (see recovery
  below), and any `signed-*` other than `signed-cxscanremediate_windows_amd64.exe`;
- an `unsigned-*.zip` that does not match the manifest, does not hold exactly `LICENSE.txt` and
  `cxscanremediate.exe`, or whose `.exe` is not `unsigned-cxscanremediate_windows_amd64.exe`;
- a signer whose certificate subject lacks `Checkmarx`;
- a missing or altered `signed-*` file;
- with `docker` or `both`: missing `DOCKERHUB_OIDC_CONNECTIONID`, `SECRET_MANAGER_ROLE_ARN`,
  `SECRET_MANAGER_AWS_REGION` (not needed for a published prerelease, whose image is unsigned), Docker image or
  username, or a release without `cxscanremediate_<ver>_linux_x64.tar.gz`;
- with `docker`: a draft release.

## Dev runs

Run **Release** with `dev` on (the default), from any branch. One run does everything and signs nothing (any `windows` value):
- builds on the Linux runner only; macOS is cross-compiled, not signed or notarized;
- attaches every archive, the Windows zips under their real names (unsigned, no DevOps hand-off);
- generates `cxscanremediate_<ver>_checksums.txt` over every asset; there is no build manifest;
- publishes the release straight away as a **prerelease**, never marked `latest`.

There is no draft and no verification run, and Release never pushes Docker. For a dev image, run **Publish** with
`publish: docker` and the same tag (Publish always runs from the default branch): it pushes `checkmarx/cx-scan-remediate:<tag>` only (never `latest`) without a
Cosign signature, because the release is a prerelease. Publish `github` or `both` refuses a published
prerelease. Use tags that cannot clash with real releases (for example `0.0.0-dev.1`):
a published dev release keeps its tag. Delete a dev release by hand when you are done with it.
A dev image built via Publish uses the Dockerfile from the default branch, not from the branch the dev binaries came from.

## Docker image only

Run **Publish** with `publish: docker` to push, or re-push, the image of an already published release (for
example after a failed Docker job or a Docker Hub outage). Re-pushing overwrites `<tag>`. For a non-prerelease the
image is signed with Cosign and `latest` moves only if the tag is the current latest release; for a published
prerelease (dev) it is `<tag>` only, unsigned.

The image is linux/amd64 only. It is built as in `Checkmarx/ast-cli`: the job downloads
`cxscanremediate_<ver>_linux_x64.tar.gz` from the release, checks it against `cxscanremediate_<ver>_checksums.txt`,
extracts `cxscanremediate` from it, and runs `docker build` in a temporary directory holding only the Dockerfile and
that binary. It then runs `docker push` for `<tag>` (and
`latest` when it moves) and `cosign sign --yes --key env://COSIGN_PRIVATE_KEY checkmarx/cx-scan-remediate:<tag>`
(by tag), followed by a `cosign verify` with the public key. The Dockerfile used is the one on the default branch.

## Recovering from failures

| Failure | State | Recovery |
|---|---|---|
| preflight | nothing created | fix inputs, re-run Release |
| build / notarization | nothing created | re-run Release |
| manifest signing (release job, real with Windows) | nothing created (signed before the draft) | fix the Cosign secrets, re-run Release |
| release creation or publishing (any shape) | a leftover draft is deleted by cleanup; a published release is never deleted | re-run Release |
| latest-release lookup failed (warning in Release or Publish) | release published with `--latest=false` | if it should be latest, set it by hand (Releases page > Edit > Set as the latest release); Docker `latest` was not moved: re-run Publish with `docker` afterwards to move it |
| dev Docker (Publish `docker`) | dev prerelease published and final | re-run Publish with `docker` |
| bad or wrong Windows file | draft unchanged | DevOps re-uploads `signed-*`, re-run Publish |
| Publish failed before uploading | draft unchanged | fix the cause, re-run Publish |
| Publish failed after uploading, drop-offs still on the draft | re-packed zips already uploaded next to their `unsigned-*.zip` | fix the cause, re-run Publish (the zips are re-packed again and replaced) |
| Publish failed after removing the drop-offs (`unsigned-* is missing`) | re-packed zips on the draft, no drop-offs | delete both Windows zips from the draft after extracting `cxscanremediate.exe` from one (it is the signed file); re-upload it as `signed-cxscanremediate_windows_amd64.exe`; from the Release run's `dist` artifact (kept 7 days; they must match `build-manifest.txt`) re-upload `windows_windows_amd64_v1/cxscanremediate.exe` as `unsigned-cxscanremediate_windows_amd64.exe` and both Windows zips as `unsigned-<zip name>`; re-run Publish. After 7 days: delete the draft and re-run Release |
| draft asset not matching `build-manifest.txt` | draft unchanged | restore the original asset (or delete the draft and re-run Release), re-run Publish |
| Docker (non-dev) | release published and final | re-run Publish with `docker` (or `both`; it skips straight to Docker) |

## Verifying downloads

Download the assets and `cxscanremediate_<ver>_checksums.txt` from the release, then:

```sh
sha256sum -c cxscanremediate_<ver>_checksums.txt --ignore-missing
```

Releases carry no Cosign signature for the files: the Windows binary (inside the zips) is Authenticode-signed and the macOS
binary is signed and notarized (non-dev releases); a release without Windows has no Windows binary. Non-dev Docker images are signed with Cosign; verify them
with the repo's Cosign public key (Secrets Manager `cosign/public_key`, ask DevOps for the PEM, saved as
`cosign.pub`):

```sh
cosign verify --key cosign.pub checkmarx/cx-scan-remediate:<tag>
```

Use cosign v3: the signatures are produced by cosign v3.0.5. Dev releases and dev images are unsigned.

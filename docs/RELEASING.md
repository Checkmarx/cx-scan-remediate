# Releasing

Two manual workflows (Actions tab), run from the default branch: **Release** (build, draft) then **Publish**.
Anyone with write access can start them. Tags are semantic versions without `v` (`1.2.0`, `1.2.0-rc.1`).
A dev run (`dev` on, the default) is a single **Release** run from any branch; see [Dev runs](#dev-runs).

## Prerequisites (one-off, DevOps)

- [ ] `release` environment with secrets `SECRET_MANAGER_ROLE_ARN`, `SECRET_MANAGER_AWS_REGION`,
      `SECRET_MANAGER_SECRET_NAME` (Apple cert P12 + password, `AC_USER`, `AC_PASSWORD`), `DOCKERHUB_OIDC_CONNECTIONID`,
      `ECHO_LIBRARIES_ACCESS_KEY` (Go module proxy; without it the build uses `proxy.golang.org`). For non-dev
      runs the role must also read the Cosign keys `cosign/private_key`, `cosign/public_key` and `cosign/password`:
      Release signs `build-manifest.txt` with them, Publish verifies it, and the Docker job signs the image. So
      non-dev runs need `SECRET_MANAGER_ROLE_ARN` and `SECRET_MANAGER_AWS_REGION` even without macOS. Dev runs
      need no Cosign key and no Apple secrets.
- [ ] **Required reviewers on the `release` environment (mandatory).** Release accepts dev builds from any
      branch, and those builds run in this environment. The environment holds the Cosign signing key, the Apple
      certificate and the Docker Hub push connection. Without a reviewer, anyone with write access could run
      modified workflow code from a branch with those secrets, and that includes signing a forged build
      manifest. Expect approvals for each job that uses the environment: build, release, publish and Docker.
- [ ] Scope the AWS role's trust policy to the environment:
      `token.actions.githubusercontent.com:sub` = `repo:Checkmarx/cx-scan-remediate:environment:release`.
- [ ] `STEP_SECURITY_API_KEY` as a **repo or org-level** secret, not environment-only: the preflight and cleanup
      jobs run without an environment.
- [ ] Repo variable `DOCKERHUB_USERNAME`.
- [ ] Repo allowed to use runners `cx-public-ubuntu-x64` and `cx-public-macos-15-x64`.
- [ ] Docker Hub repository `checkmarx/cx-scan-remediate` exists, with push rights for the OIDC connection.
- [ ] The Windows code-signing certificate subject contains `Checkmarx` (otherwise publish refuses it).

## Cut a release

1. Actions > **Release** > Run workflow (branch: default branch). Set `tag`; turn `dev` **off** for a real
   release. Leave the platforms on. `docker` is pushed at publish.
2. Watch the run and approve its `release` environment jobs. It builds Linux/Windows/macOS (macOS signed and
   notarized). It then creates a **draft** release with `build-manifest.txt` and `build-manifest.txt.sig`: the
   tag, commit, ref, dev flag and SHA-256 of every draft asset, signed with Cosign.
3. Hand the Windows binary to DevOps (next section). Do not publish by hand.
4. Run **Publish** (below).

## DevOps signing hand-off

DevOps needs write access to this repo.

1. Open the draft release (Releases page) and download `unsigned-cxscanremediate_windows_amd64.exe`.
   Compare its SHA256 with the one in the Release run's summary; stop if it differs.
2. Sign it with the company certificate (Authenticode).
3. Upload `signed-cxscanremediate_windows_amd64.exe` to the same draft. Do not edit or delete other assets.

## Publish

Actions > **Publish** > Run workflow (branch: default branch): same `tag`, `docker` on to push the image.
Publish is for non-dev releases only. Approve the run. Publish does the following:
- verifies `build-manifest.txt` against the Cosign public key from Secrets Manager;
- checks every draft asset against the manifest;
- verifies the Windows signature chain and signer, and checks the signed file is the same build as the unsigned one;
- publishes `cxscanremediate_windows_amd64.exe`;
- regenerates `checksums.txt`;
- publishes the release, then pushes the Docker image and signs it with Cosign.

The release is marked `latest` (on GitHub and Docker) only when the tag is not below the current latest
release, so a patch of an older line does not take `latest`.

`build-manifest.txt` and `.sig` stay on the published release and are listed in `checksums.txt`. Deleting the
manifest before publishing would make a failed Publish unrecoverable without a rebuild. Deleting it after
publishing fails on immutable releases.

Publish refuses, before publishing anything:
- a run from a branch other than the default branch;
- a draft without a valid `build-manifest.txt` signature, or one built for another tag;
- a draft whose manifest says `dev=true` (dev runs never create drafts, so this means tampering);
- a published prerelease (a dev release);
- a draft asset added or changed since the build, or one missing from it;
- any `.exe` without its `unsigned-*` drop-off, including an `.exe` left by an earlier failed Publish run
  (see recovery below);
- a signer whose certificate subject lacks `Checkmarx`;
- a missing or altered `signed-*` file;
- with `docker` on: missing `DOCKERHUB_OIDC_CONNECTIONID`, `SECRET_MANAGER_ROLE_ARN`, Docker image or username,
  or a draft without `cxscanremediate_linux_amd64` and `cxscanremediate_linux_arm64`.

## Dev runs

Run **Release** with `dev` on (the default), from any branch. One run does everything and signs nothing:
- builds on the Linux runner only; macOS is cross-compiled, not signed or notarized;
- attaches `cxscanremediate_windows_amd64.exe` under its real name (unsigned, no DevOps hand-off);
- generates `checksums.txt` over every asset; there is no build manifest;
- publishes the release straight away as a **prerelease**, never marked `latest`;
- with `docker` on, pushes `checkmarx/cx-scan-remediate:<tag>` only (never `latest`) without a Cosign signature.

There is no draft and no Publish run. Use tags that cannot clash with real releases (for example `0.0.0-dev.1`):
a published dev release keeps its tag. Delete a dev release by hand when you are done with it.

## Docker-only release

Run **Release** with `create_release` off and `docker` on: the image is pushed by the build run. There is no
draft and no Publish. With `dev` off this pushes `latest` as well as `<tag>` and signs the image; with `dev` on
it pushes `<tag>` only, unsigned. A later full release of the same version pushes `<tag>` again and
overwrites it.

## Recovering from failures

| Failure | State | Recovery |
|---|---|---|
| preflight | nothing created | fix inputs, re-run Release |
| build / notarization | nothing created | re-run Release |
| manifest signing (release job, non-dev) | nothing created (signed before the draft) | fix the Cosign secrets, re-run Release |
| release creation (dev or non-dev) | a leftover draft is deleted by cleanup | re-run Release |
| dev Docker | dev prerelease published and final | re-run Release with a new dev tag |
| bad or wrong Windows file | draft unchanged | DevOps re-uploads `signed-*`, re-run Publish |
| Publish failed before uploading | draft unchanged | fix the cause, re-run Publish |
| Publish failed after uploading, drop-offs still on the draft | `.exe` already uploaded next to `unsigned-*` | fix the cause, re-run Publish (the `.exe` is replaced) |
| Publish failed after removing the drop-offs (`unsigned-* is missing`) | `.exe` on the draft, no drop-offs | download the `.exe` (it is the signed file), then delete it from the draft; re-upload it as `signed-cxscanremediate_windows_amd64.exe`, plus `unsigned-cxscanremediate_windows_amd64.exe` from the Release run's `dist` artifact (kept 7 days; it must match `build-manifest.txt`); re-run Publish. After 7 days: delete the draft and re-run Release |
| draft asset not matching `build-manifest.txt` | draft unchanged | restore the original asset (or delete the draft and re-run Release), re-run Publish |
| Docker (non-dev) | release published and final | re-run Publish with the same inputs (skips straight to Docker) |

## Verifying downloads

Download the assets and `checksums.txt` from the release, then:

```sh
sha256sum -c checksums.txt --ignore-missing
```

Releases carry no Cosign signature for the files: the Windows binary is Authenticode-signed and the macOS
binary is signed and notarized (non-dev releases). Non-dev Docker images are signed with Cosign; verify them
with the Cosign public key (Secrets Manager `cosign/public_key`, ask DevOps for the PEM):

```sh
cosign verify --key <cosign-public-key.pem> checkmarx/cx-scan-remediate:<tag>
```

Use cosign v3: the signatures are produced by cosign v3.0.5. Dev releases and dev images are unsigned.

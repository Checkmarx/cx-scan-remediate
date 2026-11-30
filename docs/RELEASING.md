# Releasing

Two manual workflows (Actions tab), run from the default branch: **Release** (build, draft) then **Publish**.
Anyone with write access can start them. Tags are semantic versions without `v` (`1.2.0`, `1.2.0-rc.1`).

## Prerequisites (one-off, DevOps)

- [ ] `release` environment with secrets `SECRET_MANAGER_ROLE_ARN`, `SECRET_MANAGER_AWS_REGION`,
      `SECRET_MANAGER_SECRET_NAME` (Apple cert P12 + password, `AC_USER`, `AC_PASSWORD`), `DOCKERHUB_OIDC_CONNECTIONID`,
      `ECHO_LIBRARIES_ACCESS_KEY`. The role must also read the Cosign keys `cosign/private_key`, `cosign/public_key`
      and `cosign/password`. Both Release (to sign `build-manifest.txt` when it creates the draft) and Publish use
      them, so `SECRET_MANAGER_ROLE_ARN` and `SECRET_MANAGER_AWS_REGION` are needed even without macOS.
- [ ] **Required reviewers on the `release` environment (mandatory).** Release accepts dev builds from any
      branch, and those builds run in this environment. The environment holds the Cosign signing key, the Apple
      certificate and the Docker Hub push connection. Without a reviewer, anyone with write access could run
      modified workflow code from a branch with those secrets, and that includes signing a forged build
      manifest. Expect approvals for each job that uses the environment: build, draft, publish and Docker.
- [ ] Scope the AWS role's trust policy to the environment:
      `token.actions.githubusercontent.com:sub` = `repo:Checkmarx/cx-scan-remediate:environment:release`.
- [ ] `STEP_SECURITY_API_KEY` as a **repo or org-level** secret, not environment-only: the preflight and cleanup
      jobs run without an environment.
- [ ] Repo variable `DOCKERHUB_USERNAME`.
- [ ] Repo allowed to use runners `cx-public-ubuntu-x64` and `cx-public-macos-15-x64`.
- [ ] Docker Hub repository `checkmarx/cx-scan-remediate` exists, with push rights for the OIDC connection.
- [ ] The Windows code-signing certificate subject contains `Checkmarx` (otherwise publish refuses it).

## Cut a release

1. Actions > **Release** > Run workflow (branch: default branch). Set `tag`; turn `dev` off for a real release
   (`dev` on = prerelease test run, no Docker `latest`, any branch). Leave the platforms on. `docker` is
   pushed at publish.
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

Actions > **Publish** > Run workflow: same `tag`, same `dev` value as the build, `docker` on to push the image.
Approve the run. Publish does the following:
- verifies `build-manifest.txt` against the Cosign public key from Secrets Manager;
- checks every draft asset against the manifest;
- verifies the Windows signature chain and signer, and checks the signed file is the same build as the unsigned one;
- publishes `cxscanremediate_windows_amd64.exe`;
- regenerates and Cosign-signs `checksums.txt`;
- publishes the release, then pushes the Docker image.

The release is marked `latest` (on GitHub and Docker) only when `dev` is off and the tag is not below the current
latest release, so a patch of an older line does not take `latest`.

`build-manifest.txt` and `.sig` stay on the published release and are listed in `checksums.txt`.
`checksums.txt.sig` is what users verify. Deleting the manifest before publishing would make a failed Publish
unrecoverable without a rebuild. Deleting it after publishing fails on immutable releases.

Publish refuses, before publishing anything:
- a draft without a valid `build-manifest.txt` signature, or one built for another tag;
- a draft asset added or changed since the build, or one missing from it;
- a dev build (manifest `dev=true`) published with `dev` off;
- a stray `.exe` without drop-offs, unless it comes from an earlier Publish run of this build (signed
  `checksums.txt` listing exactly this build's assets);
- a signer whose certificate subject lacks `Checkmarx`;
- a missing or altered `signed-*` file, or a non-dev run from a non-default branch;
- with `docker` on: missing `DOCKERHUB_OIDC_CONNECTIONID`, `SECRET_MANAGER_ROLE_ARN`, Docker image or username,
  or a draft without `cxscanremediate_linux_amd64` and `cxscanremediate_linux_arm64`.

## Docker-only release

Run **Release** with `create_release` off and `docker` on: the image is pushed by the build run. There is no
draft and no Publish. With `dev` off this pushes `latest` as well as `<tag>`. A later full release of the same
version pushes `<tag>` again and overwrites it.

## Recovering from failures

| Failure | State | Recovery |
|---|---|---|
| preflight | nothing created | fix inputs, re-run Release |
| build / notarization | draft deleted by cleanup | re-run Release |
| manifest signing (draft job) | nothing created (signed before the draft) | fix the Cosign secrets, re-run Release |
| bad or wrong Windows file | draft unchanged | DevOps re-uploads `signed-*`, re-run Publish |
| Publish failed before publishing | draft unchanged (or with the signed `.exe` already uploaded) | fix the cause, re-run Publish |
| draft asset not matching `build-manifest.txt` | draft unchanged | restore the original asset (or delete the draft and re-run Release), re-run Publish |
| Docker | release published and final | re-run Publish with the same inputs (skips straight to Docker) |

## Verifying downloads

Download the assets, `checksums.txt`, `checksums.txt.sig` and `cosign.pub` from the release, then:

```sh
sha256sum -c checksums.txt --ignore-missing
cosign verify-blob --key cosign.pub --signature checksums.txt.sig checksums.txt
cosign verify --key cosign.pub checkmarx/cx-scan-remediate:<tag>
```

`sha256sum` checks the files you downloaded, `cosign verify-blob` proves `checksums.txt` was signed by us, and
`cosign verify` checks the Docker image. Use cosign v3: the signatures are produced by cosign v3.0.5.

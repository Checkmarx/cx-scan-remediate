# Releasing

Two manual workflows (Actions tab), run from the default branch: **Release** (build, draft) then **Publish**.
Anyone with write access can start them. Tags are semantic versions without `v` (`1.2.0`, `1.2.0-rc.1`).

## Prerequisites (one-off, DevOps)

- [ ] `release` environment with secrets `SECRET_MANAGER_ROLE_ARN`, `SECRET_MANAGER_AWS_REGION`,
      `SECRET_MANAGER_SECRET_NAME` (Apple cert P12 + password, `AC_USER`, `AC_PASSWORD`, Cosign keys
      `cosign/private_key`, `cosign/public_key`, `cosign/password`), `DOCKERHUB_OIDC_CONNECTIONID`,
      `ECHO_LIBRARIES_ACCESS_KEY`.
- [ ] `STEP_SECURITY_API_KEY` as a **repo or org-level** secret, not environment-only: the preflight, draft and
      cleanup jobs run without an environment.
- [ ] Repo variable `DOCKERHUB_USERNAME`.
- [ ] Repo allowed to use runners `cx-public-ubuntu-x64` and `cx-public-macos-15-x64`.
- [ ] Docker Hub repository `checkmarx/cx-scan-remediate` exists, with push rights for the OIDC connection.
- [ ] The Windows code-signing certificate subject contains `Checkmarx` (otherwise publish refuses it).
- [ ] Optional: required reviewers on the `release` environment, to get an approval before publish.

## Cut a release

1. Actions > **Release** > Run workflow (branch: default branch). Set `tag`; turn `dev` off for a real release
   (`dev` on = prerelease test run, no Docker `latest`, any branch). Leave the platforms on. `docker` is
   pushed at publish.
2. Watch the run. It builds Linux/Windows/macOS (macOS signed and notarized) and creates a **draft** release.
3. Hand the Windows binary to DevOps (next section). Do not publish by hand.
4. Run **Publish** (below).

## DevOps signing hand-off

DevOps needs write access to this repo.

1. Open the draft release (Releases page) and download `unsigned-cxscanremediate_windows_amd64.exe`.
2. Sign it with the company certificate (Authenticode).
3. Upload `signed-cxscanremediate_windows_amd64.exe` to the same draft. Do not edit or delete other assets.

## Publish

Actions > **Publish** > Run workflow: same `tag`, same `dev` value as the build, `docker` on to push the image.
If the `release` environment has required reviewers, approve the run. Publish verifies the signature chain and
signer, checks it is the same build as the unsigned file, publishes `cxscanremediate_windows_amd64.exe`,
regenerates and Cosign-signs `checksums.txt`, publishes the release, then pushes the Docker image.

Publish refuses:
- a dev-built (prerelease) draft published with `dev` off;
- a stray `.exe` without drop-offs, unless the checksum signature from an earlier publish run verifies;
- a signer whose certificate subject lacks `Checkmarx`;
- a missing or altered `signed-*` file, or a non-dev run from a non-default branch.

## Docker-only release

Run **Release** with `create_release` off and `docker` on: the image is pushed by the build run. There is no
draft and no Publish.

## Recovering from failures

| Failure | State | Recovery |
|---|---|---|
| preflight | nothing created | fix inputs, re-run Release |
| build / notarization | draft deleted by cleanup | re-run Release |
| bad or wrong Windows file | draft unchanged | DevOps re-uploads `signed-*`, re-run Publish |
| Docker | release published and final | re-run Publish with the same inputs (skips straight to Docker) |

## Verifying downloads

Download the assets, `checksums.txt`, `checksums.txt.sig` and `cosign.pub` from the release, then:

```sh
sha256sum -c checksums.txt --ignore-missing
cosign verify-blob --key cosign.pub --signature checksums.txt.sig checksums.txt
cosign verify --key cosign.pub checkmarx/cx-scan-remediate:<tag>
```

`sha256sum` checks the files you downloaded, `cosign verify-blob` proves `checksums.txt` was signed by us, and
`cosign verify` checks the Docker image.

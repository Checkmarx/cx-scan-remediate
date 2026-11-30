# syntax=docker/dockerfile:1
# Base: Chainguard git (git + CA certs, non-root uid 65532), multi-arch index digest.
FROM cgr.dev/chainguard/git:latest@sha256:cd09d0ecbd04f8ebf5720feb9f7a74ee77f82cbb0e6e9f39cb39094aba116eae
ARG TARGETARCH
COPY --chmod=0755 cxscanremediate-${TARGETARCH} /app/bin/cxscanremediate
USER 65532
ENTRYPOINT ["/app/bin/cxscanremediate"]
HEALTHCHECK NONE

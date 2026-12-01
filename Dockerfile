# Base: checkmarx/git (git + CA certs, non-root uid 65532), same image family as ast-cli's checkmarx/bash.
# The tool runs `git apply` at runtime. Pinned to the multi-arch index digest; the tag suffix is its start.
FROM checkmarx/git:2.56.1-r3-fe495b523b8ede@sha256:fe495b523b8ede43493e00a7ec59d7552f7e3de0c32bf14d82ae0e81a82445fa
COPY cxscanremediate /app/bin/cxscanremediate
USER 65532
ENTRYPOINT ["/app/bin/cxscanremediate"]
HEALTHCHECK NONE

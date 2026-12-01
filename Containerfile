FROM scratch
ARG TARGETOS
ARG TARGETARCH
LABEL org.opencontainers.image.source=https://github.com/luiggi33/openbao-plugin-secrets-sys11s3
COPY bin/openbao-plugin-secrets-sys11s3_${TARGETOS}_${TARGETARCH} /openbao-plugin-secrets-sys11s3
ENTRYPOINT ["/openbao-plugin-secrets-sys11s3"]

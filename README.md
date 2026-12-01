# DISCLAIMER

This repository is fully AI-generated, I would not recommend you use it in a production without testing it before in your environment! 

# openbao-plugin-secrets-sys11s3

OpenBao secrets engine that manages SysEleven S3 users and their S3 keys through the SysEleven IAM API.
The OpenBao account name is the IAM S3 user name (3-62 chars, `^[a-z0-9]+(?:-[a-z0-9]+)*$`).

## Build and register

    go build -o openbao-plugin-secrets-sys11s3 ./cmd/openbao-plugin-secrets-sys11s3
    # copy the binary into the OpenBao plugin_directory, then:
    bao plugin register -sha256=$(sha256sum openbao-plugin-secrets-sys11s3 | cut -d' ' -f1) \
        secret openbao-plugin-secrets-sys11s3
    bao secrets enable -path=sys11s3 openbao-plugin-secrets-sys11s3

## Container image

CI publishes a multi-arch (linux/amd64, linux/arm64) image to
`ghcr.io/luiggi33/openbao-plugin-secrets-sys11s3`. Tags: `vX.Y.Z` (on git tags), `main`, and
`sha-<commit>`. The digest is printed in each run's job summary. OpenBao can download it
directly:

```hcl
plugin_directory = "/path/to/plugins"
plugin_auto_download = true
plugin "secret" "sys11s3" {
  image = "ghcr.io/luiggi33/openbao-plugin-secrets-sys11s3:v0.1.0@sha256:<digest>"
}
```

ghcr packages are private after the first push. Make the package public in the GitHub package
settings, or give OpenBao registry credentials.

## Usage

    # config (secret is never returned; iam_url defaults to https://iam.apis.syseleven.de)
    bao write sys11s3/config serviceaccount_secret=... [iam_url=https://iam.apis.syseleven.de]
    bao read sys11s3/config

    # accounts (org_id/project_id are immutable)
    bao write sys11s3/accounts/my-app org_id=ORG project_id=PROJ description="my app" \
        ttl=1h max_ttl=24h rotation_period=720h
    bao read sys11s3/accounts/my-app
    bao list sys11s3/accounts
    bao delete sys11s3/accounts/my-app

    # dynamic keys (leased, revoked on lease end)
    bao read sys11s3/creds/my-app

    # static key (no lease; created on first read if missing)
    bao read sys11s3/static-creds/my-app
    bao write -f sys11s3/rotate/my-app

With `rotation_period` > 0 the static key is rotated automatically (on the active node)
once `last_rotated + rotation_period` has passed. Rotation creates the new key first, then
deletes the old one.

## Known limitations

- A new S3 user comes with one key. It is adopted as the account's static key (any further
  keys in the create response are deleted). IAM forbids deleting a user's last key, which is
  why rotation always creates the new key before deleting the old one.
- What IAM does when deleting an S3 user that owns buckets is unknown. The IAM error is
  returned as is, and the local account entry is only removed if the IAM delete succeeded
  (or returned 404).

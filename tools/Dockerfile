# Scanner images used by .github/workflows/android-ci.yml.
# This file is never built. The workflow reads each FROM line by its stage name
# and runs that exact image. It is a Dockerfile only so that Dependabot's
# "docker" ecosystem opens update PRs for the tags and digests below.
# Keep one FROM per tool, with "tag@sha256:digest" and a stage name.

FROM ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f AS gitleaks
FROM ghcr.io/google/osv-scanner:v2.8.1@sha256:d643fe87a1690564aad3675d994a2b602b03ac8284f54ee832b2222d0c0c2612 AS osv-scanner
FROM semgrep/semgrep:1.190.0@sha256:7addb2e70ff1a67e571b3b5ace219c6148b3cb0ba533008a6e1cf5d6ef164402 AS semgrep

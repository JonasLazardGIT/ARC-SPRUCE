# syntax=docker/dockerfile:1.7

FROM golang:1.26.5-bookworm AS build

SHELL ["/bin/bash", "-o", "pipefail", "-c"]

ARG TARGETOS=linux
ARG TARGETARCH
ARG VCS_REF
ARG SOURCE_DIGEST
ARG GIT_MODIFIED

WORKDIR /src
ENV CGO_ENABLED=0 GOCACHE=/tmp/go-build

COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY commitment ./commitment
COPY credential ./credential
COPY decs ./decs
COPY internal ./internal
COPY issuance ./issuance
COPY lvcs ./lvcs
COPY ntru ./ntru
COPY piop ./piop
COPY prf ./prf
COPY workflow ./workflow

RUN test -n "$TARGETARCH" \
    && test "$(printf '%s' "$VCS_REF" | grep -Ec '^[0-9a-f]{40}$')" -eq 1 \
    && test "$(printf '%s' "$SOURCE_DIGEST" | grep -Ec '^[0-9a-f]{64}$')" -eq 1 \
    && { test "$GIT_MODIFIED" = true || test "$GIT_MODIFIED" = false; }
RUN GOOS="$TARGETOS" GOARCH="$TARGETARCH" go build -trimpath -buildvcs=false \
    -ldflags="-buildid= -X=arc-spruce.invalid/artifact/internal/buildinfo.ReleaseCommit=${VCS_REF} -X=arc-spruce.invalid/artifact/internal/buildinfo.ReleaseDirty=${GIT_MODIFIED} -X=arc-spruce.invalid/artifact/internal/buildinfo.SourceDigest=${SOURCE_DIGEST}" \
    -o /out/spruce ./cmd/spruce \
    && install -d -m 0755 -o 65532 -g 65532 /runtime-workspace

FROM scratch

COPY --from=build /out/spruce /usr/local/bin/spruce
COPY --from=build --chown=65532:65532 /runtime-workspace/ /workspace/
COPY LICENSE THIRD_PARTY_NOTICES.md /licenses/
COPY third_party/licenses /licenses/third-party/

WORKDIR /workspace
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/spruce"]
CMD ["profiles", "list"]

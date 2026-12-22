# The analyser and the Nim toolchain it was built with: the binary reads that
# toolchain's standard library and runs its `nim` (for the project's
# config.nims), at the paths of the build, so the image that runs it is the
# same base image. linux/amd64 only: the base image has no other platform.
FROM ghcr.io/zystem/nim:2.4.2-alpine@sha256:cf5ea1b07d979a70b8dc0aec4481981bd345ddbc9306c3092d703e2e565f93d4 AS build

RUN apk add --no-cache gcc musl-dev

WORKDIR /src
COPY nim_analyzer.nimble ./
COPY src src
RUN nimble build_analyzer

FROM ghcr.io/zystem/nim:2.4.2-alpine@sha256:cf5ea1b07d979a70b8dc0aec4481981bd345ddbc9306c3092d703e2e565f93d4

COPY --from=build /src/build/nim-analyzer /usr/local/bin/nim-analyzer
COPY LICENSE /usr/share/licenses/nim-analyzer/LICENSE

# The project to analyse is mounted here; it is only read.
WORKDIR /src
USER 65534:65534
ENTRYPOINT ["/usr/local/bin/nim-analyzer"]

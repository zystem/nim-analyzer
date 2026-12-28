# The analyser and the Nim toolchain it was built with: the binary reads that
# toolchain's standard library and runs its `nim` (for the project's
# config.nims), at the paths of the build, so the image that runs it is the
# same base image. linux/amd64 only: the base image has no other platform.
FROM ghcr.io/zystem/nim:2.4.4-alpine@sha256:684b8d15fa41f6ddc6430756040c11aea6c7fb173f3eb580d28179b6e7d47a4f AS build

RUN apk add --no-cache gcc musl-dev

WORKDIR /src
COPY nim_analyzer.nimble ./
COPY src src
RUN nimble build_analyzer

FROM ghcr.io/zystem/nim:2.4.4-alpine@sha256:684b8d15fa41f6ddc6430756040c11aea6c7fb173f3eb580d28179b6e7d47a4f

COPY --from=build /src/build/nim-analyzer /usr/local/bin/nim-analyzer
COPY LICENSE /usr/share/licenses/nim-analyzer/LICENSE

# The project to analyse is mounted here; it is only read.
WORKDIR /src
USER 65534:65534
ENTRYPOINT ["/usr/local/bin/nim-analyzer"]

#!/bin/bash
# Cross-compile fastdl.asi and wsock32.dll (32-bit, Windows XP compatible) in a container.
set -euo pipefail
cd "$(dirname "$0")"

IMAGE=${FASTDL_BUILD_IMAGE:-fastdl-won-mingw:bookworm}
if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
  docker build -q -t "$IMAGE" - <<'EOF' >/dev/null
FROM debian:bookworm-slim
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends gcc-mingw-w64-i686 \
    && rm -rf /var/lib/apt/lists/*
EOF
fi

docker run --rm --user "$(id -u):$(id -g)" -v "$PWD":/src -w /src "$IMAGE" bash -c 'set -euo pipefail
CFLAGS="-std=gnu99 -O2 -Wall -Wextra -Werror -shared -static-libgcc -fno-strict-aliasing"
LDFLAGS="-Wl,--major-subsystem-version,5,--minor-subsystem-version,1,--major-os-version,5,--minor-os-version,1,--nxcompat,--dynamicbase"
SRCS="fastdl.c core.c third_party/monocypher/monocypher.c third_party/monocypher/monocypher-ed25519.c"
i686-w64-mingw32-gcc $CFLAGS -o fastdl.asi $SRCS -lwininet $LDFLAGS
i686-w64-mingw32-gcc $CFLAGS -DFASTDL_PROXY -o wsock32.dll wsock32.def wsock32_proxy.c $SRCS -lwininet $LDFLAGS
i686-w64-mingw32-objdump -p fastdl.asi | grep -E "DLL Name|Subsystem|MajorOSystem|MajorSubsystem|MinorSubsystem|DllCharacteristics"'
ls -l fastdl.asi wsock32.dll

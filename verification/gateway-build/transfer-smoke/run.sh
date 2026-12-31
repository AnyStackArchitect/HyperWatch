#!/bin/sh
# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

# Compile stage only: build and run the storage and clipboard tests with the patched sources.
set -eu
cd /build/guacamole-server-1.6.0/src/protocols/rdp
export PKG_CONFIG_PATH=/opt/hyperwatch-gateway/freerdp/lib/pkgconfig
tests=/build/transfer-smoke
converter=/build/transfer-smoke-converter
mkdir -p "$converter"
cc -std=gnu17 -Wall -Wextra -Werror -O2 "$tests/converter.c" -o "$converter/gs"

# compile <program> <options>
compile() {
  program=$1; shift
  # shellcheck disable=SC2046
  cc -std=gnu17 -Wall -Wextra -Werror -Wno-unused-parameter -Wno-sign-compare -Wno-deprecated-declarations \
    -g -DHAVE_CONFIG_H -DCONVERTER_FOLDER="\"$converter\"" -I. -I../../.. -I../../common -I../../libguac \
    $(pkg-config --cflags freerdp3 freerdp-client3 winpr3 cairo) "$@" \
    -o "/build/$program" ../../common/.libs/libguac_common.a -L../../libguac/.libs -lguac \
    -L/opt/hyperwatch-gateway/freerdp/lib -lwinpr3 \
    -Wl,-rpath,/opt/hyperwatch-gateway/guacamole/lib:/opt/hyperwatch-gateway/freerdp/lib -lcairo -lpthread
}
# Linux gives each process other addresses, and only some of them suit
# ThreadSanitizer. With the others it ends before the program starts, so try
# again until the program has started. Whatever happens after that counts.
threads() {
  attempt=0
  while :; do
    status=0
    TSAN_OPTIONS="halt_on_error=1 exitcode=66 die_after_fork=0" timeout 900 "/build/$1" > "/build/$1.log" 2>&1 || status=$?
    attempt=$((attempt + 1))
    if grep -q "^started" "/build/$1.log" || [ "$attempt" -ge 500 ]; then break; fi
  done
  cat "/build/$1.log"
  [ "$status" -eq 0 ]
}
memory="-O1 -fsanitize=address,undefined -fno-sanitize-recover=all"
small="-include $tests/limits.h"
sources="fs.c upload.c download.c ls.c print-job.c"
printing="$sources $tests/print-limits.c -Wl,--wrap=pthread_create,--wrap=pthread_join,--wrap=kill,--wrap=prctl"
# The two shared sources are compiled again, so that the thread checks see what they do.
clipboard="-Wno-old-style-declaration channels/cliprdr.c ../../common/clipboard.c ../../common/iconv.c $tests/clipboard-reports.c"

# shellcheck disable=SC2086
{
  compile storage-limits $memory $small $sources "$tests/storage-limits.c"
  compile print-limits-memory $memory $small $printing
  # AddressSanitizer does not find data races. This one does, in guacd's print and storage sources and in the test.
  compile print-limits-threads -O1 -fsanitize=thread -no-pie -fno-pie $small $printing
  # The limits of the gateway, in a folder of the build
  compile print-limits -O2 -DGUAC_RDP_STORAGE_ROOT='"/build/transfer-smoke-root"' $printing
  compile clipboard-reports-memory $memory $clipboard
  compile clipboard-reports-threads -O1 -fsanitize=thread -no-pie -fno-pie $clipboard
}
timeout 300 /build/storage-limits
echo "== printing, small limits, address and undefined behavior checks"
timeout 600 /build/print-limits-memory
echo "== printing, small limits, thread checks"
threads print-limits-threads
echo "== printing, limits of the gateway"
timeout 900 /build/print-limits
echo "== clipboard, address and undefined behavior checks"
timeout 300 /build/clipboard-reports-memory
echo "== clipboard, thread checks"
threads clipboard-reports-threads

#!/usr/bin/env bash
#
# mayhem/build.sh — build the WSL fuzz harnesses (Linux-side sources only).
#
# Upstream's CMake is Windows-only (Visual Studio generator cross-compiling init to
# x86_64-linux-musl), so this compiles the Linux-side sources the harnesses need directly, with the
# flags upstream's CMakeLists.txt uses for them (LINUX_COMMON_FLAGS: -fms-extensions, _GNU_SOURCE,
# C++20), the base's ASan+UBSan and DWARF 3. Localization.h, which upstream generates at build time,
# is regenerated here from localization/strings with upstream's own tools/generateLocalizationHeader.ps1
# (PowerShell is cached in the image under /opt/toolchains/deps).
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${PWSH:=/opt/toolchains/deps/powershell-7.4.6/lib/pwsh}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"
OUT="$SRC/mayhem/out"          # gitignored (mayhem/.gitignore): objects + generated header
GEN="$OUT/gen"
mkdir -p "$GEN" "$OUT/fuzz" "$OUT/test"

# 1) Localization.h (generated; upstream does the same at configure time).
if [ ! -s "$GEN/Localization.h" ] || [ -n "$(find localization/strings tools/generateLocalizationHeader.ps1 -newer "$GEN/Localization.h" -print -quit)" ]; then
  HOME="$OUT/pwsh-home" "$PWSH" -NoProfile -NonInteractive -File tools/generateLocalizationHeader.ps1 \
      -OutFile "$GEN/Localization.h.tmp" >/dev/null
  mv "$GEN/Localization.h.tmp" "$GEN/Localization.h"
fi

DEFS="-D_GNU_SOURCE=1 -D_AMD64_ -D_POSIX_C_SOURCE=200809L -D_LARGEFILE64_SOURCE \
 -DWSL_PACKAGE_VERSION=\"1.0.0\" -DWSL_PACKAGE_VERSION_MAJOR=1 -DWSL_PACKAGE_VERSION_MINOR=0 -DWSL_PACKAGE_VERSION_REVISION=0"
INCS="-I$SRC/src/linux/init -I$SRC/src/linux/inc -I$SRC/src/shared/inc -I$SRC/src/shared/configfile \
 -I$SRC/src/linux/mountutil -I$SRC/src/linux/netlinkutil -I$SRC/src/linux/plan9 -I$GEN"
# Upstream builds against libc++, whose headers pull in <cstdint>/<cstring>/<functional>/<filesystem>
# transitively; the base's libstdc++ does not, so they are force-included (no source edits).
PREINC="-include cstdint -include cstring -include functional -include filesystem -include optional -include sstream -include condition_variable"
CXXCOMMON="-std=c++20 -fms-extensions -Wno-everything $PREINC $DEFS $INCS"
CCOMMON="-std=gnu99 -Wno-everything -D_GNU_SOURCE $INCS"

# Project sources the harnesses link (the parsers they reach).
LIB_CXX="src/shared/configfile/configfile.cpp src/linux/mountutil/mountflags.cpp src/linux/init/Localization.cpp \
 src/linux/init/DnsServer.cpp src/linux/netlinkutil/Address.cpp src/linux/netlinkutil/SyscallError.cpp \
 src/linux/netlinkutil/RuntimeErrorWithSourceLocation.cpp src/linux/netlinkutil/Utils.cpp \
 $(ls src/linux/plan9/*.cpp | tr '\n' ' ')"
LIB_C="src/linux/mountutil/mountutil.c"
HARNESSES="fuzz_configfile fuzz_mountinfo fuzz_strings fuzz_gns_json fuzz_socket_channel fuzz_plan9 fuzz_dns_server"

# build_set <dir> <cflags...>: compile the project sources + harness support into <dir>.
build_set() {
  local dir="$1"; shift
  local flags="$*"
  local objs=()
  for f in $LIB_CXX mayhem/harnesses/wsl_globals.cpp; do
    o="$dir/$(echo "$f" | tr / _).o"
    extra=""
    case "$f" in
      src/linux/plan9/*) extra="$P9_RELAX" ;;
      src/linux/netlinkutil/*) extra="-include format" ;;  # uses std::format, which libc++ pulls in transitively
    esac
    $CXX $CXXCOMMON $flags $extra -c "$f" -o "$o" &
    objs+=("$o")
  done
  for f in $LIB_C; do
    o="$dir/$(echo "$f" | tr / _).o"
    $CC $CCOMMON $flags -c "$f" -o "$o" &
    objs+=("$o")
  done
  wait
  for o in "${objs[@]}"; do [ -s "$o" ] || { echo "missing $o" >&2; exit 1; }; done
  printf '%s\n' "${objs[@]}" > "$dir/objs.list"
}

# 2) Sanitized fuzz build (project + harnesses), DWARF 3, with libFuzzer coverage instrumentation;
#    a second, coverage-free object set links the -standalone reproducers (no libFuzzer runtime).
#    UBSan's `enum` check is relaxed: every message header's MessageType is an LX_MESSAGE_TYPE enum
#    loaded straight from the wire, so it fires on nearly every malformed message before any parsing.
#    The 9P server (src/linux/plan9 and its harness) also relaxes two UBSan checks that fire on
#    every message by design: `alignment` (SpanReader reads packed wire fields in place, and
#    x86-64's epoll_event is packed) and `null` (its CONTAINING_RECORD list walk is the classic
#    &((T*)0)->field offsetof idiom). A real null dereference still faults and ASan reports it.
FZ="$SANITIZER_FLAGS $DEBUG_FLAGS"
P9_RELAX=""
if [ -n "$SANITIZER_FLAGS" ]; then
  FZ="$FZ -fno-sanitize=enum"
  P9_RELAX="-fno-sanitize=alignment,null"
fi
mkdir -p "$OUT/standalone"
build_set "$OUT/fuzz" "$FZ -fsanitize=fuzzer-no-link"
build_set "$OUT/standalone" "$FZ"
$CXX $FZ -c mayhem/lsan_off.cc -o "$OUT/fuzz/lsan_off.o"
$CC $FZ -c "$STANDALONE_FUZZ_MAIN" -o "$OUT/standalone/standalone_main.o"
mapfile -t FOBJS < "$OUT/fuzz/objs.list"
mapfile -t SOBJS < "$OUT/standalone/objs.list"
for h in $HARNESSES; do
  (
    rm -f "$OUT/$h" "$OUT/$h-standalone"
    extra=""; [ "$h" != fuzz_plan9 ] || extra="$P9_RELAX"
    $CXX $CXXCOMMON $FZ $extra -fsanitize=fuzzer-no-link -c "mayhem/harnesses/$h.cpp" -o "$OUT/fuzz/$h.o"
    $CXX $FZ $LIB_FUZZING_ENGINE "$OUT/fuzz/$h.o" "${FOBJS[@]}" "$OUT/fuzz/lsan_off.o" -o "$OUT/$h"
    $CXX $CXXCOMMON $FZ $extra -c "mayhem/harnesses/$h.cpp" -o "$OUT/standalone/$h.o"
    $CXX $FZ "$OUT/standalone/$h.o" "$OUT/standalone/standalone_main.o" "${SOBJS[@]}" "$OUT/fuzz/lsan_off.o" -o "$OUT/$h-standalone"
  ) &
done
wait
for h in $HARNESSES; do [ -x "$OUT/$h" ] && [ -x "$OUT/$h-standalone" ] || { echo "missing $h" >&2; exit 1; }; done

# 3) Known-answer self test of the same parsers, with normal (unsanitized) flags; test.sh runs it.
build_set "$OUT/test" "-O1 $COVERAGE_FLAGS"
mapfile -t TOBJS < "$OUT/test/objs.list"
rm -f "$OUT/wsl_selftest"
$CXX $CXXCOMMON -O1 $COVERAGE_FLAGS mayhem/harnesses/wsl_selftest.cpp "${TOBJS[@]}" -o "$OUT/wsl_selftest"
echo "build.sh: done"

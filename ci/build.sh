#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
set -ex
PREBUILD_SCRIPT_PATH="${PREBUILD_SCRIPT:-$(dirname "${BASH_SOURCE[0]}")/pre_build.sh}"
source "$PREBUILD_SCRIPT_PATH"

# load build args from file if environment variable is not set
if [ -z "${BUILD_ARGS:-}" ]; then
    BUILD_OPTIONS_FILE="${GITHUB_WORKSPACE}/ci/build_options.txt"
    BUILD_ARGS="$(sed -E 's/#.*$//' "$BUILD_OPTIONS_FILE" | sed '/^[[:space:]]*$/d' | tr '\n' ' ')"
fi


echo "Running build script..."
# Build/Compile audioreach-kernel
# The SDK in install/ is the one of the board that is built for, and its
# environment-setup file is named after the tune of the board.
env_setup=("${GITHUB_WORKSPACE}"/install/environment-setup-*)
if [ "${#env_setup[@]}" -ne 1 ] || [ ! -f "${env_setup[0]}" ]; then
    echo "Expected one environment-setup file in the SDK, found: ${env_setup[*]}" >&2
    exit 1
fi
source "${env_setup[0]}"

# Prepare Kernel module
cd $PKG_CONFIG_SYSROOT_DIR/lib/modules/*/build
# The kernel only loads a module whose version magic is its own release,
# and that release is the name of the directory of its modules, which
# carries a suffix that the tree of the SDK does not (7.4.0-rc4 against
# 7.4.0-rc4-g27cd2ba09b33). Take the suffix from the name of the directory.
KERNEL_RELEASE="$(basename "$(dirname "${PWD}")")"
KERNEL_VERSION="$(make -s kernelversion)"
KERNEL_LOCALVERSION="LOCALVERSION=${KERNEL_RELEASE#"${KERNEL_VERSION}"}"
echo "Building for the kernel ${KERNEL_RELEASE} (${KERNEL_LOCALVERSION})"

# make evaluates the configuration of the tree again, because the compiler
# of the SDK is not the one the kernel was built with, and the SDK has no
# pahole. Without it PAHOLE_VERSION becomes 0 and every option that needs
# pahole drops out: BTF and, because it needs BTF, sched_ext. The tree then
# describes another kernel than the one of the image (task_struct and
# struct module lose the fields of those options), and the module is built
# for that one. Tell Kconfig the version of pahole that the kernel was
# configured with, so that it decides the same as it did for the kernel.
# Prepare then also builds resolve_btfids for the host from tools/, and the
# tree of the SDK lacks the headers of x86 that it includes for that. The
# modules get no BTF, as the SDK has no vmlinux to generate it against, so
# the tool is not needed and its build is replaced by an empty rule.
KERNEL_PAHOLE=""
pahole_version="$(sed -n 's/^CONFIG_PAHOLE_VERSION=//p' .config)"
if ! command -v pahole >/dev/null && [ "${pahole_version:-0}" -gt 0 ]; then
    stubs="$(mktemp -d)"
    cat > "${stubs}/pahole" <<EOF_PAHOLE
#!/bin/sh
# Stands for the pahole that the kernel was configured with, for Kconfig only
[ "\$1" = "--version" ] && { echo "v$((pahole_version / 100)).$((pahole_version % 100))"; exit 0; }
echo "pahole is not available in the SDK" >&2
exit 1
EOF_PAHOLE
    chmod +x "${stubs}/pahole"
    KERNEL_PAHOLE="PAHOLE=${stubs}/pahole"
    echo "tools/bpf/resolve_btfids: ;" > "${stubs}/no-resolve-btfids.mk"
    export MAKEFILES="${stubs}/no-resolve-btfids.mk"
fi
config_shipped="$(mktemp)"
cp .config "${config_shipped}"
make ARCH=$ARCH CROSS_COMPILE=$CROSS_COMPILE modules_prepare ${KERNEL_LOCALVERSION} ${KERNEL_PAHOLE}
# A module built for a configuration other than the one of the image is
# loaded by the kernel and may corrupt it, so stop here. The text of the
# compiler is the one thing that is expected to differ.
if ! diff <(grep -v '^CONFIG_CC_VERSION_TEXT=' "${config_shipped}") \
          <(grep -v '^CONFIG_CC_VERSION_TEXT=' .config); then
    echo "modules_prepare changed the configuration of the kernel of the SDK" >&2
    exit 1
fi
cd -
make KERNEL_SRC=$PKG_CONFIG_SYSROOT_DIR/lib/modules/*/build/ modules ${BUILD_ARGS} ${KERNEL_LOCALVERSION} ${KERNEL_PAHOLE}
mkdir -p ${GITHUB_WORKSPACE}/build
cp -r audioreach-driver/*.ko ${GITHUB_WORKSPACE}/build/
# TEST-DEBUG: what the module was built with
TREE="$(echo "${PKG_CONFIG_SYSROOT_DIR}"/lib/modules/*/build)"
echo "TEST-DEBUG sdk=${SDK_NAME:-unset} env=${env_setup[0]##*/} tree=${TREE#"${PKG_CONFIG_SYSROOT_DIR}"}"
echo "TEST-DEBUG config-md5=$(md5sum < "${TREE}/.config" | cut -d' ' -f1)"
grep -w TSK_STACK_CANARY "${TREE}/include/generated/asm-offsets.h" | sed 's/^/TEST-DEBUG asm-offsets /' || true
grep -E '^CONFIG_(STACKPROTECTOR|STACKPROTECTOR_STRONG|ARM64_PTR_AUTH_KERNEL|ARM64_BTI_KERNEL|SHADOW_CALL_STACK|RANDSTRUCT[A-Z_]*|CC_VERSION_TEXT|GCC_PLUGINS|KASAN|PREEMPT_RT)[= ]' "${TREE}/.config" | sed 's/^/TEST-DEBUG config /' || true
cat audioreach-driver/.*.o.cmd 2>/dev/null | grep -o -e '-mstack-protector-guard[^ ]*' -e '-march=[^ ]*' -e '-mbranch-protection[^ ]*' -e '-fstack-protector[^ ]*' | sort | uniq -c | sed 's/^/TEST-DEBUG cflag /' || true
for ko in "${GITHUB_WORKSPACE}"/build/*.ko; do
    echo "TEST-DEBUG module ${ko##*/} size=$(stat -c %s "${ko}") $(strings -a "${ko}" | grep -m1 '^vermagic=')"
    ${OBJDUMP} -d "${ko}" | grep -A1 -m4 'mrs.*sp_el0' | sed "s/^/TEST-DEBUG canary ${ko##*/} /" || true
done
# Strip the debug information, as the image does for the module it ships
${STRIP} --strip-debug --remove-section=.comment --remove-section=.note ${GITHUB_WORKSPACE}/build/*.ko



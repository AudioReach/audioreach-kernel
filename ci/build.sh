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
source ${GITHUB_WORKSPACE}/install/environment-setup-armv8-2a-qcom-linux

# The kernel of the SDK is configured with BTF, and generating it needs
# resolve_btfids, a host tool that cannot be built from the kernel tree
# of the SDK, which does not carry the host headers of tools/arch/x86.
# The module loads without BTF, so build it without.
NO_BTF="CONFIG_DEBUG_INFO_BTF= CONFIG_DEBUG_INFO_BTF_MODULES="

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
make ARCH=$ARCH CROSS_COMPILE=$CROSS_COMPILE modules_prepare ${NO_BTF} ${KERNEL_LOCALVERSION}
cd -
make KERNEL_SRC=$PKG_CONFIG_SYSROOT_DIR/lib/modules/*/build/ modules ${BUILD_ARGS} ${NO_BTF} ${KERNEL_LOCALVERSION}
mkdir -p ${GITHUB_WORKSPACE}/build
cp -r audioreach-driver/*.ko ${GITHUB_WORKSPACE}/build/
${STRIP} --strip-debug --remove-section=.comment --remove-section=.note ${GITHUB_WORKSPACE}/build/*.ko



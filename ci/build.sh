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
make ARCH=$ARCH CROSS_COMPILE=$CROSS_COMPILE modules_prepare ${KERNEL_LOCALVERSION}
cd -
make KERNEL_SRC=$PKG_CONFIG_SYSROOT_DIR/lib/modules/*/build/ modules ${BUILD_ARGS} ${KERNEL_LOCALVERSION}
mkdir -p ${GITHUB_WORKSPACE}/build
cp -r audioreach-driver/*.ko ${GITHUB_WORKSPACE}/build/
# Strip the debug information, as the image does for the module it ships
${STRIP} --strip-debug --remove-section=.comment --remove-section=.note ${GITHUB_WORKSPACE}/build/*.ko



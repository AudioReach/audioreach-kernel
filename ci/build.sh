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
make ARCH=$ARCH CROSS_COMPILE=$CROSS_COMPILE modules_prepare
cd -
make KERNEL_SRC=$PKG_CONFIG_SYSROOT_DIR/lib/modules/*/build/ modules ${BUILD_ARGS}
mkdir -p ${GITHUB_WORKSPACE}/build
cp -r audioreach-driver/*.ko ${GITHUB_WORKSPACE}/build/



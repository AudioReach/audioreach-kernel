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
make ARCH=$ARCH CROSS_COMPILE=$CROSS_COMPILE modules_prepare ${NO_BTF}
cd -
make KERNEL_SRC=$PKG_CONFIG_SYSROOT_DIR/lib/modules/*/build/ modules ${BUILD_ARGS} ${NO_BTF}
mkdir -p ${GITHUB_WORKSPACE}/build
cp -r audioreach-driver/*.ko ${GITHUB_WORKSPACE}/build/



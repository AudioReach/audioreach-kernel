#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.

# Move outside the github workspace to avoid conflicts
cd ..

# copy the build artifacts to a temporary directory
for dir in /tmp/rootfs/lib/modules/*/; do
    mkdir -p "${dir}updates"
    cp -R build/* "${dir}updates/"
done

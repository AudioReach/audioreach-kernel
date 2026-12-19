#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.

# copy the modules of the build, which is in the workspace, into the image
copied=0
for dir in /tmp/rootfs/lib/modules/*/; do
    [ -d "${dir}" ] || continue
    mkdir -p "${dir}updates"
    cp -Rv build/* "${dir}updates/"
    copied=1
done
[ "${copied}" = 1 ] || echo "No kernel modules directory in the image, nothing copied"

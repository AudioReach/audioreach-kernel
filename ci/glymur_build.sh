#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
#
# ci/build.sh builds every target with the SDK that is installed for it. This
# script stays for the target definitions that still name it.
exec bash "$(dirname "${BASH_SOURCE[0]}")/build.sh" "$@"

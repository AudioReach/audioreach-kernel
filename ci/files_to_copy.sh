#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.

# TEST-DEBUG: which offset do the modules of the image read the stack canary at
canary_offsets() {
    perl -e '
        my %c;
        for my $f (@ARGV) {
            open(my $h, "<:raw", $f) or next;
            local $/;
            my @w = unpack("V*", <$h>);
            for (my $i = 0; $i < $#w - 6; $i++) {
                next unless ($w[$i] & 0xFFFFFFE0) == 0xd5384100;
                my $n = $w[$i] & 31;
                for my $j (1 .. 6) {
                    my $x = $w[$i + $j];
                    if (($x & 0xFFC00000) == 0xF9400000 && (($x >> 5) & 31) == $n) {
                        $c{(($x >> 10) & 0xfff) * 8}++;
                        last;
                    }
                }
            }
        }
        my @k = sort { $c{$b} <=> $c{$a} } keys %c;
        print join(" ", map { "$_=$c{$_}" } @k[0 .. ($#k < 5 ? $#k : 5)]), "\n";
    ' "$@"
}
{
    echo "TEST-DEBUG image=${IMAGE_NAME_LOCAL:-unknown}"
    for dir in /tmp/rootfs/lib/modules/*/; do
        echo "TEST-DEBUG moddir ${dir}: $(find "${dir}" -name '*.ko*' | wc -l) modules, extensions: $(find "${dir}" -name '*.ko*' | sed 's/.*\.ko/.ko/' | sort | uniq -c | tr '\n' ' ')"
        echo "TEST-DEBUG injected module offsets: $(canary_offsets build/audioreach_driver.ko)"
        if find "${dir}" -name '*.ko.zst' | grep -q . || find "${dir}" -name '*.ko.xz' | grep -q .; then
            apt-get update -qq >/dev/null 2>&1
            apt-get install -y -qq xz-utils zstd >/dev/null 2>&1
        fi
        scratch=$(mktemp -d)
        n=0
        while read -r m; do
            case "${m}" in
                *.ko) cp "${m}" "${scratch}/${n}.ko" ;;
                *.ko.zst) zstd -dcq "${m}" > "${scratch}/${n}.ko" ;;
                *.ko.xz) xz -dc "${m}" > "${scratch}/${n}.ko" ;;
                *) continue ;;
            esac
            n=$((n + 1))
        done < <(find "${dir}" -name '*.ko*' | sort | head -400)
        echo "TEST-DEBUG scanned ${n} image modules, canary offsets: $(canary_offsets "${scratch}"/*.ko)"
        for name in msm_kgsl snd-soc-core q6apm gpr qcom_q6v5_pas; do
            m=$(find "${dir}" -name "${name}.ko*" | head -1)
            [ -n "${m}" ] || continue
            case "${m}" in
                *.ko) cp "${m}" "${scratch}/one.ko" ;;
                *.ko.zst) zstd -dcq "${m}" > "${scratch}/one.ko" ;;
                *.ko.xz) xz -dc "${m}" > "${scratch}/one.ko" ;;
            esac
            echo "TEST-DEBUG ${name}: $(canary_offsets "${scratch}/one.ko") vermagic: $(grep -a -o 'vermagic=[ -~]*' "${scratch}/one.ko" | head -1)"
        done
        rm -rf "${scratch}"
    done
} 2>&1 || true

# copy the modules of the build, which is in the workspace, into the image
copied=0
for dir in /tmp/rootfs/lib/modules/*/; do
    [ -d "${dir}" ] || continue
    mkdir -p "${dir}updates"
    cp -Rv build/* "${dir}updates/"
    copied=1
done
[ "${copied}" = 1 ] || echo "No kernel modules directory in the image, nothing copied"

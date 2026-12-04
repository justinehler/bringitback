#!/usr/bin/env bash
# Builds the fs-ext test images with the real e2fsprogs tools (mkfs.ext2/3/4, e2fsck,
# debugfs). Needs no root: images are populated with `mkfs -d` and modified with
# `debugfs -w`, which can also write genuine JBD2 transactions (`jo`/`jw`/`jc`).
# The integration tests run this automatically (into the cargo target directory);
# binary images are never committed.
#
# Usage: crates/fs-ext/tests/fixtures/generate.sh OUT_DIR
#
# Output:
#   OUT_DIR/ext4.img  ext3.img  ext2.img  ext4-4k.img   the images
#   OUT_DIR/manifest.tsv                                what the tests expect
#
# Deletions are made the way the kernel leaves them:
#   * `rm` merges the dirent into the previous entry's rec_len (slack recovery) and
#     frees the inode with i_dtime set;
#   * for `journaled.txt` the live inode is then truncated the way ext4 does on
#     unlink (size 0, extent header with zero entries) and the pre-deletion inode-table
#     and directory blocks are only preserved in committed JBD2 transactions;
#   * `orphanage/orphan.dat` loses its name (its directory block is zapped);
#   * `overwritten.bin` / `partial.bin` have their freed blocks re-marked in use, as
#     if new data had been written over them.
set -euo pipefail
export PATH=/usr/sbin:/sbin:/usr/bin:/bin
export E2FSPROGS_FAKE_TIME=1700000000
export TZ=UTC
export LC_ALL=C

for tool in mkfs.ext2 mkfs.ext3 mkfs.ext4 e2fsck debugfs python3 sha256sum; do
    command -v "$tool" >/dev/null || { echo "generate.sh: $tool not found" >&2; exit 2; }
done
OUT=${1:?usage: generate.sh OUT_DIR}
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
WORK="$OUT/work"
rm -rf "$WORK"
mkdir -p "$WORK"
MANIFEST="$OUT/manifest.tsv"
: >"$MANIFEST.tmp"
UUID=0b1b0b1b-e4e4-4e4e-8a8a-5a5a5a5a5a5a
STAMP=@1700000000

# gen <path> <seed> <size>: deterministic pseudo-random content.
gen() {
    python3 -I - "$1" "$2" "$3" <<'PY'
import hashlib, sys
path, seed, size = sys.argv[1], sys.argv[2].encode(), int(sys.argv[3])
out, i = bytearray(), 0
while len(out) < size:
    out += hashlib.sha256(seed + i.to_bytes(8, "little")).digest()
    i += 1
open(path, "wb").write(bytes(out[:size]))
PY
}

sha() { sha256sum "$1" | cut -d' ' -f1; }
size() { stat -c %s "$1"; }
# record <kind> <image> <path-in-fs> <host-file> [expectation]
record() {
    printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$(size "$4")" "$(sha "$4")" "${5:-}" >>"$MANIFEST.tmp"
}
dbg() {
    local img=$1
    shift
    printf '%s\n' "$@" >"$WORK/cmds"
    debugfs -w -f "$WORK/cmds" "$img" >/dev/null 2>"$WORK/dbg.err" || { cat "$WORK/dbg.err"; exit 1; }
}
ino_of() { debugfs -R "imap $2" "$1" 2>/dev/null | sed -n 's/^Inode \([0-9]*\) .*/\1/p'; }
itable_block_of() { debugfs -R "imap $2" "$1" 2>/dev/null | sed -n 's/.*located at block \([0-9]*\),.*/\1/p'; }
first_block_of() { debugfs -R "bmap $2 0" "$1" 2>/dev/null | tail -n1; }
dump_block() { dd if="$1" of="$3" bs="$4" skip="$2" count=1 status=none; }
stamp_tree() { find "$1" -exec touch -h -d "$STAMP" {} +; }

########################################################################################
# ext4: 1 KiB blocks, 16 MiB (two block groups), metadata_csum, 64bit, flex_bg, HTree.
########################################################################################
build_ext4() {
    local root="$WORK/ext4-root" img="$OUT/ext4.img"
    rm -rf "$root" && mkdir -p "$root"/{docs/nested/deep,photos,big/htree,victims/gone-dir/sub,victims/orphanage}
    printf 'Hello, ext4!\n' >"$root/hello.txt"
    gen "$root/docs/readme.md" readme 3000
    gen "$root/docs/nested/deep/leaf.txt" leaf 777
    printf 'keep me\n' >"$root/docs/keep.txt"
    for i in $(seq 0 399); do printf 'entry %04d\n' "$i" >"$root/big/htree/file-$(printf %04d "$i").txt"; done
    # Sparse file with 9 data regions: more extents than fit in the inode (depth-1 tree).
    python3 -I - "$root/photos/sparse.bin" <<'PY'
import hashlib, sys
with open(sys.argv[1], "wb") as f:
    for i in range(9):
        f.seek(i * 65536)
        f.write(b"".join(hashlib.sha256(b"sparse%d-%d" % (i, j)).digest() for j in range(96)))
PY
    gen "$root/victims/slack-victim.txt" slack 5000
    gen "$root/victims/gone-dir/a.txt" gone-a 1500
    gen "$root/victims/gone-dir/b.txt" gone-b 2500
    gen "$root/victims/gone-dir/sub/c.txt" gone-c 4100
    gen "$root/victims/orphanage/orphan.dat" orphan 6000
    gen "$root/victims/journaled.txt" journaled 20000
    gen "$root/victims/overwritten.bin" overwritten 8192
    gen "$root/victims/partial.bin" partial 8192
    gen "$root/victims/survivor.txt" survivor 100
    stamp_tree "$root"

    mkfs.ext4 -q -F -b 1024 -I 256 -N 1024 -U "$UUID" -E "hash_seed=$UUID,root_owner=0:0" \
        -L bib-ext4 -d "$root" "$img" 16M
    e2fsck -fyD "$img" >/dev/null 2>&1 || true

    for f in hello.txt docs/readme.md docs/nested/deep/leaf.txt docs/keep.txt photos/sparse.bin \
        victims/survivor.txt big/htree/file-0000.txt big/htree/file-0399.txt; do
        record live ext4 "/$f" "$root/$f"
    done

    # Plain unlink: the name survives in the previous dirent's slack, the inode keeps
    # its extent tree (fast recovery).
    dbg "$img" "rm /victims/slack-victim.txt"
    record deleted ext4 /victims/slack-victim.txt "$root/victims/slack-victim.txt" fast

    # A deleted directory tree.
    dbg "$img" "rm /victims/gone-dir/sub/c.txt" "rmdir /victims/gone-dir/sub" \
        "rm /victims/gone-dir/a.txt" "rm /victims/gone-dir/b.txt" "rmdir /victims/gone-dir"
    record deleted ext4 /victims/gone-dir/a.txt "$root/victims/gone-dir/a.txt" fast
    record deleted ext4 /victims/gone-dir/b.txt "$root/victims/gone-dir/b.txt" fast
    record deleted ext4 /victims/gone-dir/sub/c.txt "$root/victims/gone-dir/sub/c.txt" fast

    # A deleted file whose name is lost: its directory block is zeroed.
    local orphan_ino orphanage
    orphan_ino=$(ino_of "$img" /victims/orphanage/orphan.dat)
    orphanage=$(ino_of "$img" /victims/orphanage)
    dbg "$img" "rm /victims/orphanage/orphan.dat" "rmdir /victims/orphanage" "zap_block -f <$orphanage> 0"
    record deleted ext4 "/\$Orphans/#$orphan_ino" "$root/victims/orphanage/orphan.dat" orphan

    # Freed blocks reused by other data.
    local ow pa
    ow=$(first_block_of "$img" /victims/overwritten.bin)
    pa=$(first_block_of "$img" /victims/partial.bin)
    dbg "$img" "rm /victims/overwritten.bin" "rm /victims/partial.bin" "setb $ow 8" "setb $pa 4"
    record deleted ext4 /victims/overwritten.bin "$root/victims/overwritten.bin" overwritten
    record deleted ext4 /victims/partial.bin "$root/victims/partial.bin" partial

    # ext4-style deletion preserved only in the JBD2 journal.
    local j jb db
    j=$(ino_of "$img" /victims/journaled.txt)
    jb=$(itable_block_of "$img" /victims/journaled.txt)
    db=$(first_block_of "$img" /victims)
    dump_block "$img" "$jb" "$WORK/pre-itable" 1024
    dump_block "$img" "$db" "$WORK/pre-dir" 1024
    cat "$WORK/pre-itable" "$WORK/pre-dir" >"$WORK/pre.bin"
    dbg "$img" "jo -c" "jw -b $jb,$db $WORK/pre.bin" "jc"
    dbg "$img" "rm /victims/journaled.txt" \
        "sif <$j> size 0" "sif <$j> blocks 0" "sif <$j> block[0] 0x0000F30A" \
        "sif <$j> block[3] 0" "sif <$j> block[4] 0" "sif <$j> block[5] 0" "sif <$j> block[6] 0"
    dump_block "$img" "$jb" "$WORK/post-itable" 1024
    dump_block "$img" "$db" "$WORK/post-dir" 1024
    cat "$WORK/post-itable" "$WORK/post-dir" >"$WORK/post.bin"
    dbg "$img" "jo -c" "jw -b $jb,$db $WORK/post.bin" "jw -r $ow" "jc" "jr"
    record deleted ext4 /victims/journaled.txt "$root/victims/journaled.txt" journal
    printf 'meta\text4\tjournaled_ino\t%s\n' "$j" >>"$MANIFEST.tmp"
    printf 'meta\text4\torphan_ino\t%s\n' "$orphan_ino" >>"$MANIFEST.tmp"

    e2fsck -fn "$img" >/dev/null 2>&1 || echo "note: e2fsck reports the expected deletion artefacts"
    }

########################################################################################
# ext3: 1 KiB blocks, block maps with single, double and triple indirection.
########################################################################################
build_ext3() {
    local root="$WORK/ext3-root" img="$OUT/ext3.img"
    rm -rf "$root" && mkdir -p "$root/dir"
    printf 'small ext3 file\n' >"$root/small.txt"
    # 300 KiB of block-stamped (compressible but position-unique) text: double indirect.
    python3 -I - "$root/dir/indirect.bin" <<'PY'
import sys
with open(sys.argv[1], "wb") as f:
    for b in range(300):
        f.write((b"indirect block %06d\n" % b) * 46 + b"#" * 12)
PY
    python3 -I - "$root/dir/triple.bin" <<'PY'
import hashlib, sys
with open(sys.argv[1], "wb") as f:
    f.write(b"".join(hashlib.sha256(b"head%d" % j).digest() for j in range(32)))
    f.seek(70 * 1024 * 1024)
    f.write(b"".join(hashlib.sha256(b"tail%d" % j).digest() for j in range(128)))
PY
    ln -s small.txt "$root/dir/fastlink"
    ln -s "$(printf 'x%.0s' $(seq 1 100))/target" "$root/dir/slowlink"
    gen "$root/dir/deleted.txt" ext3-deleted 3333
    stamp_tree "$root"
    mkfs.ext3 -q -F -b 1024 -I 256 -U "$UUID" -E "hash_seed=$UUID,root_owner=0:0" \
        -L bib-ext3 -d "$root" "$img" 8M
    for f in small.txt dir/indirect.bin dir/triple.bin; do record live ext3 "/$f" "$root/$f"; done
    printf 'symlink\text3\t/dir/fastlink\tsmall.txt\n' >>"$MANIFEST.tmp"
    printf 'symlink\text3\t/dir/slowlink\t%s\n' "$(readlink "$root/dir/slowlink")" >>"$MANIFEST.tmp"
    dbg "$img" "rm /dir/deleted.txt"
    record deleted ext3 /dir/deleted.txt "$root/dir/deleted.txt" fast
    }

########################################################################################
# ext2: 1 KiB blocks, 16 MiB (backup superblock in group 1), no journal.
########################################################################################
build_ext2() {
    local root="$WORK/ext2-root" img="$OUT/ext2.img"
    rm -rf "$root" && mkdir -p "$root/sub"
    printf 'ext2 says hi\n' >"$root/a.txt"
    gen "$root/sub/b.txt" ext2-b 20000
    gen "$root/sub/c.txt" ext2-c 1234
    stamp_tree "$root"
    mkfs.ext2 -q -F -b 1024 -I 128 -U "$UUID" -E "root_owner=0:0" -L bib-ext2 -d "$root" "$img" 16M
    for f in a.txt sub/b.txt; do record live ext2 "/$f" "$root/$f"; done
    dbg "$img" "rm /sub/c.txt"
    record deleted ext2 /sub/c.txt "$root/sub/c.txt" fast
    }

########################################################################################
# ext4 with 4 KiB blocks and inline data.
########################################################################################
build_ext4_4k() {
    local root="$WORK/ext4k-root" img="$OUT/ext4-4k.img"
    rm -rf "$root" && mkdir -p "$root/inline-dir"
    printf 'tiny inline file\n' >"$root/tiny.txt"
    gen "$root/medium.bin" medium 10000
    printf 'x\n' >"$root/inline-dir/x.txt"
    stamp_tree "$root"
    mkfs.ext4 -q -F -b 4096 -I 256 -O inline_data -U "$UUID" -E "hash_seed=$UUID,root_owner=0:0" \
        -L bib-ext4-4k -d "$root" "$img" 8M
    for f in tiny.txt medium.bin inline-dir/x.txt; do record live ext4-4k "/$f" "$root/$f"; done
    }

########################################################################################
# ext4 bigalloc: 4 KiB blocks, 64 KiB clusters (s_blocks_per_group > 8 * block size).
########################################################################################
build_ext4_bigalloc() {
    local root="$WORK/bigalloc-root" img="$OUT/ext4-bigalloc.img"
    rm -rf "$root" && mkdir -p "$root/dir"
    printf 'bigalloc small file\n' >"$root/small.txt"
    gen "$root/dir/large.bin" bigalloc-large 300000
    gen "$root/dir/doomed.bin" bigalloc-doomed 70000
    stamp_tree "$root"
    mkfs.ext4 -q -F -b 4096 -C 65536 -I 256 -O bigalloc,^resize_inode -U "$UUID" \
        -E "hash_seed=$UUID,root_owner=0:0" -L bib-bigalloc -d "$root" "$img" 64M
    for f in small.txt dir/large.bin; do record live ext4-bigalloc "/$f" "$root/$f"; done
    dbg "$img" "rm /dir/doomed.bin"
    record deleted ext4-bigalloc /dir/doomed.bin "$root/dir/doomed.bin" fast
    }

build_ext4
build_ext3
build_ext2
build_ext4_4k
build_ext4_bigalloc
rm -rf "$WORK"
mv "$MANIFEST.tmp" "$MANIFEST"

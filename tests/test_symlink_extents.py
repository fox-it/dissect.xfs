from __future__ import annotations

import io
import stat
import struct
from types import SimpleNamespace

import pytest

from dissect.xfs.c_xfs import c_xfs
from dissect.xfs.exceptions import NotASymlinkError
from dissect.xfs.xfs import INode


def symlink_inode(target: bytes, runs: list[tuple[int, int]], version: int = 5) -> INode:
    """Build ordinary in-memory symlink extents with 512-byte filesystem blocks."""
    block_size = 512
    disk = io.BytesIO(bytes(32 * block_size))
    extents = bytearray()
    logical_block = 0
    target_offset = 0

    for block, count in runs:
        extents.extend(struct.pack(">QQ", logical_block << 9, (block << 21) | count))
        logical_block += count
        capacity = count * block_size
        if version == 5:
            capacity -= len(c_xfs.xfs_dsymlink_hdr)
        chunk = target[target_offset : target_offset + capacity]
        disk.seek(block * block_size)
        if version == 5:
            header = c_xfs.xfs_dsymlink_hdr(
                sl_magic=c_xfs.XFS_SYMLINK_MAGIC,
                sl_offset=target_offset,
                sl_bytes=len(chunk),
                sl_owner=1,
                sl_blkno=block,
            )
            disk.write(c_xfs.xfs_dsymlink_hdr.dumps(header))
        disk.write(chunk)
        target_offset += len(chunk)

    assert target_offset == len(target)
    inode = c_xfs.xfs_dinode(
        di_magic=c_xfs.XFS_DINODE_MAGIC,
        di_mode=stat.S_IFLNK | 0o777,
        di_version=3 if version == 5 else 2,
        di_format=c_xfs.xfs_dinode_fmt.XFS_DINODE_FMT_EXTENTS,
        di_size=len(target),
        di_nblocks=logical_block,
        di_big_anextents=len(runs),
    )
    core_size = 0xB0 if version == 5 else 0x64
    inode_data = (c_xfs.xfs_dinode.dumps(inode)[:core_size] + extents).ljust(512, b"\x00")
    sb = SimpleNamespace(sb_inodesize=512, sb_agblklog=5, sb_agblocks=32)
    xfs = SimpleNamespace(fh=disk, version=version, block_size=block_size, sb=sb)
    ag = SimpleNamespace(xfs=xfs, num=0, _inum_bits=8, sb=sb, fh=io.BytesIO(bytes(512) + inode_data))
    return INode(ag, 1)


@pytest.mark.parametrize(
    ("size", "runs"),
    [
        (512, [(8, 2)]),
        (512, [(8, 1), (20, 1)]),
        (900, [(20, 1), (8, 1)]),
        (1023, [(8, 3)]),
        (1023, [(8, 2), (20, 1)]),
        (1023, [(8, 1), (20, 2)]),
        (1023, [(20, 1), (8, 1), (30, 1)]),
    ],
)
def test_remote_symlink_extents(size: int, runs: list[tuple[int, int]]) -> None:
    target = (b"/" + b"part/" * 205)[:size]
    inode = symlink_inode(target, runs)

    assert inode.dataruns == runs
    assert inode.link == target.decode()


@pytest.mark.parametrize("target", [b"../example/file", b"../example/\xff"])
def test_remote_symlink_single_block(target: bytes) -> None:
    assert symlink_inode(target, [(8, 1)]).link == target.decode(errors="surrogateescape")


def test_remote_symlink_split_character() -> None:
    # The first extent ends halfway through the UTF-8 character.
    target = b"/" + b"a/" * 227 + "\u00e9".encode() + b"/" + b"b/" * 282 + b"b"
    assert len(target) == 1023
    assert symlink_inode(target, [(20, 1), (8, 1), (30, 1)]).link == target.decode()


@pytest.mark.parametrize("runs", [[(8, 2)], [(20, 1), (8, 1)]])
def test_v4_remote_symlink(runs: list[tuple[int, int]]) -> None:
    target = b"/" + b"part/" * 204 + b"en"
    assert symlink_inode(target, runs, version=4).link == target.decode()


@pytest.mark.parametrize("version", [4, 5])
def test_local_symlink(version: int) -> None:
    target = b"../example/file"
    inode = symlink_inode(target, [(8, 1)], version=version)
    inode.inode.di_format = c_xfs.xfs_dinode_fmt.XFS_DINODE_FMT_LOCAL
    core_size = 0xB0 if version == 5 else 0x64
    inode._buf.seek(core_size)
    inode._buf.write(target)

    assert inode.link == target.decode()


def test_regular_file_is_not_symlink() -> None:
    inode = symlink_inode(b"file contents", [(8, 1)])
    inode.inode.di_mode = stat.S_IFREG | 0o644

    with pytest.raises(NotASymlinkError, match="is not a symlink"):
        _ = inode.link

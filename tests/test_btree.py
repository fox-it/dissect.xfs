from __future__ import annotations

import hashlib
import io
import struct
from types import SimpleNamespace
from typing import BinaryIO

import pytest

from dissect.xfs.c_xfs import c_xfs
from dissect.xfs.exceptions import Error
from dissect.xfs.xfs import XFS

BLOCK_SIZE = 4096
MAGIC = (c_xfs.XFS_BMAP_MAGIC, c_xfs.XFS_BMAP_CRC_MAGIC)
MAXRECS = (BLOCK_SIZE - 24) // 16  # key/pointer pairs of a long-form node block


def _node(level: int, ptrs: list[int]) -> bytes:
    header = struct.pack(">IHHQQ", c_xfs.XFS_BMAP_MAGIC, level, len(ptrs), 0, 0)
    keys = bytes(MAXRECS * 8)
    return header + keys + b"".join(struct.pack(">Q", ptr) for ptr in ptrs)


def _leaf(records: int, numrecs: int | None = None) -> bytes:
    header = struct.pack(">IHHQQ", c_xfs.XFS_BMAP_MAGIC, 0, records if numrecs is None else numrecs, 0, 0)
    return header + b"".join(bytes([number]) * 16 for number in range(records))


def _xfs(blocks: dict[int, bytes]) -> XFS:
    data = bytearray(BLOCK_SIZE * 16)
    for number, block in blocks.items():
        data[number * BLOCK_SIZE : number * BLOCK_SIZE + len(block)] = block

    xfs = XFS.__new__(XFS)
    xfs.fh = io.BytesIO(bytes(data))
    xfs.block_size = BLOCK_SIZE
    xfs._lblock_s = c_xfs.xfs_btree_lblock
    xfs.sb = SimpleNamespace(sb_agblocks=1 << 20, sb_agblklog=20)
    return xfs


def test_btree_walk() -> None:
    """Test a node of level 1 with two leaves."""
    xfs = _xfs({5: _node(1, [6, 7]), 6: _leaf(1), 7: _leaf(2)})
    assert len(list(xfs.walk_large_tree(5, 16, MAGIC))) == 3


@pytest.mark.parametrize(
    ("blocks", "match"),
    [
        pytest.param({5: _node(1, [6, 6]), 6: _leaf(1)}, "refers to block 6 twice", id="one-child-twice"),
        pytest.param({5: _node(1, [5])}, "refers to block 5 twice", id="node-points-at-itself"),
        pytest.param({5: _node(2, [6]), 6: _node(2, [7]), 7: _leaf(1)}, "level 2, expected 1", id="wrong-level"),
        pytest.param({5: _leaf(1, numrecs=MAXRECS + 1)}, "more than fit", id="too-many-records"),
        pytest.param({5: _node(17, [6])}, "level 17", id="too-deep"),
    ],
)
def test_btree_walk_damaged(blocks: dict[int, bytes], match: str) -> None:
    """Test that a tree that loops, fans out over one block, or claims more than fits is an error."""
    with pytest.raises(Error, match=match):
        list(_xfs(blocks).walk_large_tree(5, 16, MAGIC))


def test_btree_file(xfs_btree_bin: BinaryIO) -> None:
    """Test a file whose 5,990 extents are in a B+tree, against what Linux reads.

    Made on Linux (Debian 12) with ``mkfs.xfs -b size=4096``, writing every other 4 KiB block of the file.
    """
    node = XFS(xfs_btree_bin).get("/fragmented.bin")
    assert node.inode.di_format == c_xfs.xfs_dinode_fmt.XFS_DINODE_FMT_BTREE
    digest = hashlib.sha256(node.open().read()).hexdigest()
    assert digest == "471956ff38cd7ab322ed4c64e283682dc4eb86da34524d0b9cb5abfbeef674a3"

from __future__ import annotations

import gzip
from pathlib import Path
from typing import TYPE_CHECKING, BinaryIO

import pytest

if TYPE_CHECKING:
    from collections.abc import Iterator


def absolute_path(filename: str) -> Path:
    return Path(__file__).parent / filename


def gzip_file(filename: str) -> Iterator[BinaryIO]:
    with gzip.GzipFile(absolute_path(filename), "rb") as fh:
        yield fh


@pytest.fixture
def xfs_bin() -> Iterator[BinaryIO]:
    yield from gzip_file("_data/xfs.bin.gz")


@pytest.fixture
def xfs_sparse_bin() -> Iterator[BinaryIO]:
    yield from gzip_file("_data/xfs_sparse.bin.gz")


@pytest.fixture
def xfs_bigtime_bin() -> Iterator[BinaryIO]:
    yield from gzip_file("_data/xfs_bigtime.bin.gz")


@pytest.fixture
def xfs_symlink_bin() -> Iterator[BinaryIO]:
    yield from gzip_file("_data/xfs_symlink_test.bin.gz")


@pytest.fixture
def xfs_v4_bin() -> Iterator[BinaryIO]:
    # 16 MiB v4 filesystem made with mkfs.xfs -m crc=0 -i size=256 -p <protofile>, so every inode is version 2.
    # Holds a shortform directory /dir, an extent file /file, a btree file /btree (12 separate blocks), a symlink
    # /link and empty files whose mtime and atime (seconds, nanoseconds) were then written into the inode core:
    # ts_1960 (-315619200, 500000000 / -301233600, 250000000), ts_1969 (-1, 750000000 / -1, 0),
    # ts_1901 (-2147483648, 0 / -2147483648, 0) and ts_2038 (2147483647, 0 / 0, 0).
    yield from gzip_file("_data/xfs_v4.bin.gz")


@pytest.fixture
def xfs_v5_nobigtime_bin() -> Iterator[BinaryIO]:
    # The same layout and timestamps as xfs_v4.bin.gz, made with mkfs.xfs -m bigtime=0 -p <protofile>: version 3
    # inodes with legacy timestamps.
    yield from gzip_file("_data/xfs_v5_nobigtime.bin.gz")

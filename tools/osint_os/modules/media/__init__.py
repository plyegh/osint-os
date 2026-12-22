"""Media & geo modules (role ⑧). User files are never uploaded anywhere automatically."""

from __future__ import annotations

from ...core.module import Module
from .exif import Exif
from .gallerydl import GalleryDlMeta
from .hash_links import HashLinks
from .hashes import FileHashes
from .links import GeoLinks, ReverseImageLinks
from .overpass import Overpass
from .ytdlp import YtDlpMeta

MODULES: list[type[Module]] = [
    Exif,
    FileHashes,
    HashLinks,
    ReverseImageLinks,
    GeoLinks,
    Overpass,
    YtDlpMeta,
    GalleryDlMeta,
]

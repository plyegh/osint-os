"""Media & geo modules (role ⑧). User files are never uploaded anywhere automatically."""

from __future__ import annotations

from ...core.module import Module
from .exif import Exif
from .hashes import FileHashes
from .links import GeoLinks, ReverseImageLinks
from .overpass import Overpass

MODULES: list[type[Module]] = [Exif, FileHashes, ReverseImageLinks, GeoLinks, Overpass]

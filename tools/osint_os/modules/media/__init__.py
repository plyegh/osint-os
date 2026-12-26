"""Media & geo modules (role ⑧). User files are never uploaded anywhere automatically."""

from __future__ import annotations

from ...core.module import Module
from .chat_export import ChatExport
from .codes import Codes
from .document_text import DocumentText
from .email_file import EmailFile
from .exif import Exif
from .frames import Frames
from .gallerydl import GalleryDlMeta
from .hash_links import HashLinks
from .hashes import FileHashes
from .link_info import LinkInfo
from .link_packs import FieldLinks, KoreaLinks
from .links import GeoLinks, ReverseImageLinks
from .ocr import Ocr
from .overpass import Overpass
from .satellite_scenes import SatelliteScenes
from .signature import Signature
from .sun import SunPosition
from .transport import Aircraft, Vessel
from .ytdlp import YtDlpMeta

MODULES: list[type[Module]] = [
    Exif,
    DocumentText,
    Ocr,
    Codes,
    Signature,
    Frames,
    EmailFile,
    ChatExport,
    LinkInfo,
    FileHashes,
    HashLinks,
    ReverseImageLinks,
    GeoLinks,
    KoreaLinks,
    FieldLinks,
    SunPosition,
    Overpass,
    YtDlpMeta,
    GalleryDlMeta,
    Aircraft,
    Vessel,
    SatelliteScenes,
]

"""Document and encrypted-package file handling."""

from doccrypt.files.manager import (
    load_package,
    read_document,
    save_package,
    write_document,
)
from doccrypt.files.serialization import package_from_dict, package_to_dict

__all__ = [
    "load_package",
    "package_from_dict",
    "package_to_dict",
    "read_document",
    "save_package",
    "write_document",
]

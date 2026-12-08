"""Inspect the static layout of Windows Portable Executable files."""
import argparse
from collections import Counter
import hashlib
import json
from math import log2
import mmap
from pathlib import Path
import struct


def read_imports(image, sections, headers_size, directory_rva, directory_size, wide):
    """Read regular import descriptors and their file-backed lookup tables."""
    def locate(rva):
        if 0 < rva < headers_size:
            return rva, min(headers_size, len(image))
        for section in sections:
            delta = rva - section["rva"]
            if 0 <= delta < section["file_size"]:
                offset = section["file_offset"]
                return offset + delta, offset + section["file_size"]
        raise ValueError(f"import RVA {rva:#x} has no file-backed data")

    def name_at(rva, skip=0):
        start, limit = locate(rva)
        start += skip
        end = image.find(b"\0", start, limit)
        if end <= start:
            raise ValueError(f"invalid import name at RVA {rva:#x}")
        return image[start:end].decode("ascii", errors="backslashreplace")

    if directory_rva == 0 and directory_size == 0:
        return []
    start, limit = locate(directory_rva)
    if start + directory_size > limit:
        raise ValueError("import directory extends beyond file-backed data")
    width = 8 if wide else 4
    ordinal_mask = 1 << (width * 8 - 1)
    libraries = []
    for offset in range(start, start + directory_size - 19, 20):
        descriptor = struct.unpack_from("<IIIII", image, offset)
        if not any(descriptor):
            return libraries
        lookup, _, _, name_rva, address_table = descriptor
        library = name_at(name_rva)
        table, table_limit = locate(lookup or address_table)
        symbols = []
        for slot in range(table, table_limit - width + 1, width):
            value = int.from_bytes(image[slot:slot + width], "little")
            if value == 0:
                break
            if value & ordinal_mask:
                symbols.append({"ordinal": value & 0xFFFF})
            else:
                symbols.append({"name": name_at(value, skip=2)})
        else:
            raise ValueError(f"unterminated import lookup table for {library}")
        libraries.append({"library": library, "symbols": symbols})
    raise ValueError("unterminated import descriptor table")



def inspect_image(image):
    def unpack(layout, offset):
        if offset < 0 or offset + struct.calcsize(layout) > len(image):
            raise ValueError(f"truncated structure at file offset {offset:#x}")
        return struct.unpack_from(layout, image, offset)

    if image[:2] != b"MZ":
        raise ValueError("missing DOS signature")
    pe_offset, = unpack("<I", 0x3C)
    if pe_offset < 64 or image[pe_offset:pe_offset + 4] != b"PE\0\0":
        raise ValueError("missing or misplaced PE signature")
    coff = pe_offset + 4
    machine, count, _, _, _, optional_size, flags = unpack("<HHIIIHH", coff)
    optional = coff + 20
    table = optional + optional_size
    if optional_size < 20 or table + count * 40 > len(image):
        raise ValueError("truncated optional header or section table")
    magic, = unpack("<H", optional)
    if magic not in (0x10B, 0x20B):
        raise ValueError(f"unsupported optional-header type {magic:#x}")
    entry_rva, = unpack("<I", optional + 16)

    sections = []
    for index in range(count):
        name, virtual_size, rva, size, offset, _, _, _, _, permissions = unpack(
            "<8sIIIIIIHHI", table + index * 40
        )
        if size and offset + size > len(image):
            raise ValueError(f"section {index + 1} extends past end of file")
        frequencies = Counter()
        for start in range(offset, offset + size, 1024 * 1024):
            frequencies.update(image[start:min(start + 1024 * 1024, offset + size)])
        entropy = -sum((n / size) * log2(n / size) for n in frequencies.values())
        sections.append({
            "name": name.rstrip(b"\0").decode("ascii", errors="backslashreplace"),
            "rva": rva,
            "virtual_size": virtual_size,
            "file_offset": offset,
            "file_size": size,
            "entropy": round(entropy, 3) if size else None,
            "executable": bool(permissions & 0x20000000),
            "writable": bool(permissions & 0x80000000),
        })
    wide = magic == 0x20B
    directories = 112 if wide else 96
    if optional_size < directories:
        raise ValueError("truncated fixed optional header")
    headers_size, = unpack("<I", optional + 60)
    directory_count, = unpack("<I", optional + directories - 4)
    imports = []
    import_error = None
    if directory_count >= 2:
        try:
            if optional_size < directories + 16:
                raise ValueError("truncated import directory entry")
            import_rva, import_size = unpack("<II", optional + directories + 8)
            imports = read_imports(image, sections, headers_size, import_rva, import_size, wide)
        except ValueError as error:
            import_error = str(error)
    return {
        "imports": imports,
        "import_error": import_error,
        "format": "PE32+" if magic == 0x20B else "PE32",
        "machine": f"{machine:#06x}",
        "dll": bool(flags & 0x2000),
        "entry_point_rva": entry_rva,
        "sections": sections,
    }


def inspect(path):
    with path.open("rb") as source:
        if not source.read(1):
            raise ValueError("empty file")
        with mmap.mmap(source.fileno(), 0, access=mmap.ACCESS_READ) as image:
            return {
                "file": path.name,
                "sha256": hashlib.sha256(image).hexdigest(),
                "size": len(image),
                **inspect_image(image),
            }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("files", type=Path, nargs="+")
    args = parser.parse_args()
    reports = []
    for path in args.files:
        try:
            reports.append(inspect(path))
        except (OSError, ValueError) as error:
            reports.append({"file": path.name, "error": str(error)})
    print(json.dumps(reports, indent=2))
    return 2 if any("error" in report for report in reports) else 0


if __name__ == "__main__":
    raise SystemExit(main())


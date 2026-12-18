"""Portable Executable structure via pefile."""
import datetime

from multiav_plugin.process import EngineError

NAME = "pescan"
KIND = "data"
MAX_IMPORTS_PER_DLL = 50
MAX_EXPORTS = 100
SECURITY_DIRECTORY_INDEX = 4


def _pefile():
    try:
        import pefile
    except ImportError as err:
        raise EngineError("pefile is not installed") from err
    return pefile


def engine_version():
    return "pefile {0}".format(_pefile().__version__)


def _decode(value):
    if isinstance(value, bytes):
        return value.rstrip(b"\x00").decode("utf-8", "replace")
    return str(value)


def describe_sections(pe):
    return [{
        "name": _decode(section.Name),
        "virtual_address": hex(section.VirtualAddress),
        "virtual_size": section.Misc_VirtualSize,
        "raw_size": section.SizeOfRawData,
        "entropy": round(section.get_entropy(), 3),
        "md5": section.get_hash_md5(),
    } for section in pe.sections]


def describe_imports(pe):
    imports = {}
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        names = [_decode(imp.name) if imp.name else "ordinal {0}".format(imp.ordinal) for imp in entry.imports]
        imports[_decode(entry.dll)] = names[:MAX_IMPORTS_PER_DLL]
    return imports


def describe_exports(pe):
    directory = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
    if directory is None:
        return []
    return [_decode(symbol.name) for symbol in directory.symbols[:MAX_EXPORTS] if symbol.name]


def describe_header(pe):
    timestamp = pe.FILE_HEADER.TimeDateStamp
    compiled = datetime.datetime.fromtimestamp(timestamp, datetime.timezone.utc).isoformat()
    security = pe.OPTIONAL_HEADER.DATA_DIRECTORY[SECURITY_DIRECTORY_INDEX]
    return {
        "machine": hex(pe.FILE_HEADER.Machine),
        "compiled": compiled,
        "entry_point": hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint),
        "image_base": hex(pe.OPTIONAL_HEADER.ImageBase),
        "is_dll": pe.is_dll(),
        "is_signed": security.VirtualAddress != 0 and security.Size != 0,
        "imphash": pe.get_imphash(),
    }


def scan(path, timeout):
    pefile = _pefile()
    try:
        pe = pefile.PE(path, fast_load=False)
    except pefile.PEFormatError:
        return {"is_pe": False}
    try:
        return {
            "is_pe": True,
            "header": describe_header(pe),
            "sections": describe_sections(pe),
            "imports": describe_imports(pe),
            "exports": describe_exports(pe),
            "warnings": pe.get_warnings(),
        }
    finally:
        pe.close()

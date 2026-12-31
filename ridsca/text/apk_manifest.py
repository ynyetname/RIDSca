"""Reads an APK's ID, version, name, permissions and accessibility use, without `aapt`.

The manifest inside an APK is Android's binary XML: a list of strings, a list of attribute ids,
then the elements. The app's name is usually kept in resources.arsc, so that one value is looked up
there. No app code is read. Runs only in the parser process; a damaged or odd manifest raises, and
the caller reports it as unreadable.
Format: https://android.googlesource.com/platform/frameworks/base/+/main/libs/androidfw/include/androidfw/ResourceTypes.h"""

import struct
import zipfile

MAX_MANIFEST = 4 * 1024 * 1024
MAX_RESOURCES = 40 * 1024 * 1024
MAX_STRING = 1000  # so one huge string repeated many times cannot fill the memory
STRINGS, TABLE, XML, START_ELEMENT, ATTRIBUTE_IDS = 0x0001, 0x0002, 0x0003, 0x0102, 0x0180
PACKAGE, TYPE = 0x0200, 0x0201
UTF8 = 0x100
REFERENCE, TEXT_VALUE = 1, 3
# Android finds these attributes by id, so an app can blank or change their names to fool a reader.
LABEL_ID, NAME_ID, PERMISSION_ID, VERSION_NAME_ID = 0x01010001, 0x01010003, 0x01010006, 0x0101021C
ACCESSIBILITY = "android.permission.BIND_ACCESSIBILITY_SERVICE"
LAUNCHER = "android.intent.category.LAUNCHER"
LANGUAGES = (b"\0\0", b"en", b"hi")  # the default name, and what a phone set to English or Hindi shows


def _chunks(data, at):
    """Yields (kind, chunk) for each block from `at` to the end of `data`."""
    while at + 8 <= len(data):
        kind, _, size = struct.unpack_from("<HHI", data, at)
        if size < 8 or at + size > len(data):
            raise ValueError("Bad chunk size")
        yield kind, data[at : at + size]
        at += size


def _header(chunk):
    return struct.unpack_from("<H", chunk, 2)[0]


def _strings(chunk):
    """Returns a function that decodes one string of the pool by its index."""
    count, _styles, flags, start, _ = struct.unpack_from("<5I", chunk, 8)
    header = _header(chunk)

    def text(index):
        if not 0 <= index < count:
            return ""
        at = start + struct.unpack_from("<I", chunk, header + 4 * index)[0]
        if flags & UTF8:
            # Two lengths, characters then bytes; each takes 2 bytes when the high bit is set.
            at += 2 if chunk[at] & 0x80 else 1
            size = chunk[at]
            at += 1
            if size & 0x80:
                size = (size & 0x7F) << 8 | chunk[at]
                at += 1
            return bytes(chunk[at : at + min(size, MAX_STRING)]).decode("utf-8", "replace")
        size = struct.unpack_from("<H", chunk, at)[0]
        at += 2
        if size & 0x8000:
            size = (size & 0x7FFF) << 16 | struct.unpack_from("<H", chunk, at)[0]
            at += 2
        return bytes(chunk[at : at + min(size, MAX_STRING) * 2]).decode("utf-16-le", "replace")

    return text


def _attributes(chunk, text, ids):
    """Returns {attribute id, or its name when it has none: text, or a number for a reference}."""
    header = _header(chunk)
    start, size, count = struct.unpack_from("<3H", chunk, header + 8)
    if size < 20 or header + start + size * count > len(chunk):
        raise ValueError("Bad attribute table")
    found = {}
    for i in range(count):
        _, name, raw, _, _, kind, data = struct.unpack_from("<iiiHBBI", chunk, header + start + i * size)
        value = text(data) if kind == TEXT_VALUE else data if kind == REFERENCE else text(raw)
        found[ids[name] if 0 <= name < len(ids) else text(name)] = value
    return found


def parse(data):
    """Reads the manifest. A name kept in resources.arsc is returned as its number."""
    data = memoryview(data)
    kind, header, _ = struct.unpack_from("<HHI", data, 0)
    if kind != XML:
        raise ValueError("Not a binary manifest")
    text, ids, manifest, permissions, names, screen = None, (), None, [], [], None
    for kind, chunk in _chunks(data, header):
        if kind == STRINGS and text is None:
            text = _strings(chunk)
        elif kind == ATTRIBUTE_IDS:
            ids = struct.unpack_from(f"<{(len(chunk) - 8) // 4}I", chunk, 8)
        elif kind == START_ELEMENT:
            if text is None:
                raise ValueError("Element before strings")
            tag = text(struct.unpack_from("<i", chunk, _header(chunk) + 4)[0])
            found = _attributes(chunk, text, ids)
            if tag == "manifest" and manifest is None:
                manifest = found
            elif tag == "uses-permission" or tag.startswith("uses-permission-sdk-"):
                permissions.append(found.get(NAME_ID))
            elif tag == "service" and found.get(PERMISSION_ID) == ACCESSIBILITY:
                # Not a requested permission: an app that can read and control the screen
                # declares a service that is protected by it.
                permissions.append(ACCESSIBILITY)
            elif tag == "application":
                names.append(found.get(LABEL_ID))
            elif tag in {"activity", "activity-alias"}:
                screen = found.get(LABEL_ID)
            elif tag == "category" and found.get(NAME_ID) == LAUNCHER:
                names.append(screen)  # the name under the icon, when it differs from the app's
    if manifest is None:
        raise ValueError("No manifest element")

    def known(value):
        return value if isinstance(value, str) and value else "unknown"

    return {
        "package": known(manifest.get("package")),
        "version": known(manifest.get(VERSION_NAME_ID)),
        "permissions": [p for p in permissions if isinstance(p, str) and p],
        "names": [n for n in dict.fromkeys(names) if n][:10],
    }


def _entry(chunk, wanted):
    """(kind, value) of entry number `wanted` in one type block, or None."""
    flags = chunk[9]
    count, start = struct.unpack_from("<2I", chunk, 12)
    header, at = _header(chunk), None
    if flags & 1:  # sparse: pairs of entry number and position
        for i in range(count):
            number, position = struct.unpack_from("<2H", chunk, header + 4 * i)
            if number == wanted:
                at = position * 4
                break
    elif wanted < count:
        if flags & 2:
            position = struct.unpack_from("<H", chunk, header + 2 * wanted)[0]
            at = None if position == 0xFFFF else position * 4
        else:
            position = struct.unpack_from("<I", chunk, header + 4 * wanted)[0]
            at = None if position == 0xFFFFFFFF else position
    if at is None:
        return None
    size, entry_flags, key = struct.unpack_from("<HHI", chunk, start + at)
    if entry_flags & 8:  # compact: the value sits in the entry itself
        return entry_flags >> 8, key
    if entry_flags & 1:  # a style or list, not one value
        return None
    return struct.unpack_from("<BI", chunk, start + at + size + 3)


def resolve(data, number):
    """The texts a resource number stands for, in the default language, English and Hindi."""
    data = memoryview(data)
    kind, header, _ = struct.unpack_from("<HHI", data, 0)
    if kind != TABLE:
        raise ValueError("Not a resource table")
    text, packages = None, []
    for kind, chunk in _chunks(data, header):
        if kind == STRINGS and text is None:
            text = _strings(chunk)
        elif kind == PACKAGE:
            packages.append(chunk)
    texts, others, todo, seen = [], [], [number], set()
    while todo and len(seen) < 10:
        number = todo.pop(0)
        if number in seen:
            continue
        seen.add(number)
        for package in packages:
            if struct.unpack_from("<I", package, 8)[0] != number >> 24:
                continue
            for kind, chunk in _chunks(package, _header(package)):
                if kind != TYPE or chunk[8] != number >> 16 & 0xFF:
                    continue
                value = _entry(chunk, number & 0xFFFF)
                if value and value[0] == REFERENCE:
                    todo.append(value[1])
                elif value and value[0] == TEXT_VALUE and text:
                    (texts if bytes(chunk[28:30]) in LANGUAGES else others).append(text(value[1]))
    return list(dict.fromkeys(texts or others[:1]))


def _member(z, name, limit):
    with z.open(name) as f:
        data = f.read(limit + 1)
    if len(data) > limit:
        raise ValueError("Too large")
    return data


def read(path):
    with zipfile.ZipFile(path) as z:
        facts = parse(_member(z, "AndroidManifest.xml", MAX_MANIFEST))
        names = [n for n in facts["names"] if isinstance(n, str)]
        numbers = [n for n in facts["names"] if not isinstance(n, str)]
        if numbers:
            try:
                resources = _member(z, "resources.arsc", MAX_RESOURCES)
                for number in numbers:
                    names += resolve(resources, number)
            except Exception:
                pass  # the name stays unknown, and the service reports that
    facts["names"] = list(dict.fromkeys(names))
    return facts

"""Builds aegis-icons.ttf, the icon font of the macOS version (PLAN-MACOS.md, Q9).

It is a part of Microsoft's "Fluent UI System Icons" (MIT, see LICENSE.txt), changed in three ways:
only the icons Aegis uses are kept; each has the code point of the icon with the same use in
"Segoe Fluent Icons", so that ui/icon.slint and src/icons.rs hold for both systems; they are a
little larger in their square, as those of Segoe are.

The result is in the repository: run this only to change an icon. It needs fonttools.

    python build_icon_font.py FluentSystemIcons-Regular.ttf aegis-icons.ttf

The source is fonts/FluentSystemIcons-Regular.ttf of
https://github.com/microsoft/fluentui-system-icons, commit b9d852d0c2b4d4a8e3c23873b83afae8964d74e1
(sha256 8a8a6a93c3a41540ff88dfea6e070791f4513a0e26a72753cf55b5275fd7e1da).
"""

import sys

from fontTools import subset
from fontTools.pens.transformPen import TransformPen
from fontTools.pens.ttGlyphPen import TTGlyphPen
from fontTools.ttLib import TTFont, newTable
from fontTools.ttLib.scaleUpem import scale_upem
from fontTools.ttLib.tables._c_m_a_p import CmapSubtable

FAMILY = "Aegis Icons"
EM = 2048
SCALE = 1.15

# code point of "Segoe Fluent Icons": name in "Fluent UI System Icons"
ICONS = {
    0xE710: "add",
    0xE70F: "edit",
    0xE74D: "delete",
    0xE8C8: "copy",
    0xE72E: "lock_closed",
    0xE785: "lock_open",
    0xE721: "search",
    0xE713: "settings",
    0xE890: "eye",
    0xED1A: "eye_off",
    0xE8B1: "arrow_shuffle",
    0xE8D7: "key",
    0xE77B: "person",
    0xE71B: "link",
    0xE774: "globe",
    0xE70B: "note",
    0xE723: "attach",
    0xE8EC: "tag",
    0xE917: "clock",
    0xE81C: "history",
    0xE8B7: "folder",
    0xE838: "folder_open",
    0xE76C: "chevron_right",
    0xE70D: "chevron_down",
    0xE70E: "chevron_up",
    0xE76B: "chevron_left",
    0xE711: "dismiss",
    0xE73E: "checkmark",
    0xE7BA: "warning",
    0xE783: "error_circle",
    0xE946: "info",
    0xE712: "more_horizontal",
    0xE74E: "save",
    0xE8E5: "document_arrow_up",
    0xEA1A: "document_add",
    0xE777: "arrow_counterclockwise",
    0xE916: "timer",
    0xEE7E: "person_passkey",
    0xE773: "search_square",
    0xE96D: "chevron_up",
    0xE96E: "chevron_down",
    0xE784: "re_order_dots_vertical",
    0xE8A7: "open",
    0xE894: "dismiss",
    0xE72C: "arrow_clockwise",
    0xE968: "server",
    0xE77F: "clipboard_paste",
    0xE90A: "comment",
    0xED35: "puzzle_piece",
    0xEF60: "notepad",
    0xE704: "plug_connected",
    0xE779: "contact_card",
    0xE8A5: "document",
    0xE722: "camera",
    0xE8AF: "remote",
    0xE945: "flash",
    0xE8FE: "scan",
    0xE734: "star",
    0xE7F1: "storage",
    0xE7F4: "desktop",
    0xE715: "mail",
    0xF8B0: "options",
    0xF0E3: "clipboard_text_ltr",
    0xEC77: "desktop_checkmark",
    0xF736: "warning",
    0xEDA2: "hard_drive",
    0xE897: "document_question_mark",
    0xF5B4: "shield_lock",
    0xE756: "window_console",
    0xE749: "print",
    0xE71D: "apps_list",
    0xE768: "play",
    0xEC27: "globe_desktop",
    0xF012: "folder_zip",
    0xE825: "building_bank",
    0xE8CE: "map_drive",
    0xE7C1: "flag",
    0xEF40: "ram",
    0xE7B8: "box",
    0xE8DE: "folder_arrow_right",
    0xE8A6: "document_lock",
    0xED63: "pen",
    0xE8FF: "image",
    0xE8F1: "book",
    0xEA37: "list",
    0xE8D4: "person_key",
    0xE90F: "wrench",
    0xE80F: "home",
    0xE772: "laptop",
    0xEDFB: "calligraphy_pen",
    0xE8BE: "food_apple",
    0xF000: "book_globe",
    0xE8C7: "money",
    0xEB95: "certificate",
    0xE717: "phone",
    0xE7C3: "document_one_page",
}


def main(source, target):
    font = TTFont(source, recalcTimestamp=False)
    glyphs = {code: f"ic_fluent_{name}_20_regular" for code, name in ICONS.items()}

    options = subset.Options()
    options.layout_features = []
    options.hinting = False
    options.glyph_names = False
    options.notdef_outline = True
    cutter = subset.Subsetter(options)
    cutter.populate(glyphs=sorted(set(glyphs.values())))
    cutter.subset(font)
    scale_upem(font, EM)

    outlines = font.getGlyphSet()
    shift = EM / 2 * (1 - SCALE)
    drawn = {}
    for name in font.getGlyphOrder():
        pen = TTGlyphPen(None)
        outlines[name].draw(TransformPen(pen, (SCALE, 0, 0, SCALE, shift, shift)))
        drawn[name] = pen.glyph()
    for name, glyph in drawn.items():
        font["glyf"][name] = glyph
        glyph.recalcBounds(font["glyf"])
        font["hmtx"][name] = (EM, getattr(glyph, "xMin", 0))

    cmap = newTable("cmap")
    cmap.tableVersion = 0
    cmap.tables = []
    for platform, encoding in ((0, 3), (3, 1)):
        table = CmapSubtable.newSubtable(4)
        table.platformID, table.platEncID, table.language = platform, encoding, 0
        table.cmap = dict(glyphs)
        cmap.tables.append(table)
    font["cmap"] = cmap

    names = font["name"]
    names.names = []
    for number, text in {
        0: "Copyright (c) 2020 Microsoft Corporation. Part of Fluent UI System Icons, modified.",
        1: FAMILY,
        2: "Regular",
        3: "Aegis Icons Regular",
        4: "Aegis Icons Regular",
        5: "Version 1.0",
        6: "AegisIcons-Regular",
        13: "MIT License",
    }.items():
        names.setName(text, number, 3, 1, 0x409)

    for table, up, down in (("hhea", "ascent", "descent"), ("OS/2", "sTypoAscender", "sTypoDescender")):
        setattr(font[table], up, EM)
        setattr(font[table], down, 0)
    font["OS/2"].usWinAscent, font["OS/2"].usWinDescent = EM, 0
    for table in ("GSUB", "GDEF", "GPOS"):
        if table in font:
            del font[table]
    font.save(target)


if __name__ == "__main__":
    main(*sys.argv[1:])

"""PDF incident report export — stdlib only (Phase 3 v0.5).

Builds a minimal valid PDF 1.4 document by hand (no reportlab).
Text is escaped; non-ASCII is transliterated to '?' so the file
stays valid. Draft only, synthetic data, human review required.
"""
from __future__ import annotations


def _escape(text: str) -> str:
    safe = text.encode("ascii", "replace").decode("ascii")
    return safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _wrap(line: str, width: int = 96) -> list[str]:
    if len(line) <= width:
        return [line]
    out, current = [], ""
    for word in line.split():
        if len(current) + len(word) + 1 > width:
            out.append(current)
            current = word
        else:
            current = f"{current} {word}".strip()
    if current:
        out.append(current)
    return out or [""]


def markdown_to_pdf(markdown: str, title: str = "bankshield-ai Incident Report") -> bytes:
    lines: list[str] = []
    for raw in markdown.splitlines():
        lines.extend(_wrap(raw.replace("#", "").strip() or " "))
    # Paginate: 46 lines per A4-ish page
    pages = [lines[i:i + 46] for i in range(0, max(len(lines), 1), 46)] or [[""]]

    objects: list[bytes] = []

    def add(body: bytes) -> int:
        objects.append(body)
        return len(objects)  # 1-based object number

    font_id = add(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    page_ids = []
    content_ids = []
    for page_lines in pages:
        stream = ["BT /F1 11 Tf 48 800 Td 15 TL"]
        for line in page_lines:
            stream.append(f"({_escape(line)}) Tj T*")
        stream.append("ET")
        data = "\n".join(stream).encode("ascii", "replace")
        content_ids.append(add(b"<< /Length %d >>\nstream\n%s\nendstream"
                               % (len(data), data)))
        page_ids.append(None)  # filled below (needs Pages id)
    kids = []
    # Reserve ids: pages object comes after page objects
    pages_id = len(objects) + len(pages) + 1
    for idx, content_id in enumerate(content_ids):
        page_id = add(
            f"<< /Type /Page /Parent {pages_id} 0 R /MediaBox [0 0 595 842] "
            f"/Contents {content_id} 0 R "
            f"/Resources << /Font << /F1 {font_id} 0 R >> >> >>".encode())
        page_ids[idx] = page_id
        kids.append(f"{page_id} 0 R")
    add(f"<< /Type /Pages /Kids [{' '.join(kids)}] /Count {len(pages)} >>".encode())
    catalog_id = add(f"<< /Type /Catalog /Pages {pages_id} 0 R >>".encode())

    out = bytearray(b"%PDF-1.4\n")
    offsets = []
    for num, body in enumerate(objects, start=1):
        offsets.append(len(out))
        out += f"{num} 0 obj\n".encode() + body + b"\nendobj\n"
    xref_at = len(out)
    out += f"xref\n0 {len(objects) + 1}\n".encode()
    out += b"0000000000 65535 f \n"
    for offset in offsets:
        out += f"{offset:010d} 00000 n \n".encode()
    out += (f"trailer\n<< /Size {len(objects) + 1} /Root {catalog_id} 0 R "
            f"/Info << /Title ({_escape(title)}) >> >>\n"
            f"startxref\n{xref_at}\n%%EOF\n").encode()
    return bytes(out)

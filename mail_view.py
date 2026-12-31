"""Build mobile-readable MIME parts without forwarding the sender's markup."""

import re
from dataclasses import dataclass
from html import escape
from html.parser import HTMLParser
from urllib.parse import unquote, urlsplit

ORIGINAL_LIMIT = 12 * 1024**2
WIRE_LIMIT = 18 * 1024**2
MAX_FILES = 48
MAX_HTML = 80 * 1024
NO_TEXT = "표시할 텍스트가 없습니다. 원본 계정에서 메일을 확인하세요."
TRUNCATED = "[이후 내용은 원문에서 확인하세요.]"
PARSE_ERRORS = (
    LookupError,
    ValueError,
    TypeError,
    AssertionError,
    RecursionError,
    IndexError,
    AttributeError,
)


def web_link(value):
    """Accept only explicit web links. Never request their URLs here."""
    if not value or len(value) > 3000 or re.search(r"[\s\\\x00-\x1f\x7f]", value):
        return ""
    try:
        url = urlsplit(value)
        if url.scheme in ("https", "http") and url.hostname and url.username is None:
            return escape(value, quote=True)
    except ValueError:
        pass
    return ""


class ReadableHTML(HTMLParser):
    """Rebuild text, links, tables and local images using only our own tags."""

    skip = {
        "head",
        "style",
        "script",
        "template",
        "svg",
        "iframe",
        "title",
        "object",
        "noscript",
        "math",
        "audio",
        "video",
    }
    blocks = set(
        "article section blockquote br div p li tr h1 h2 h3 h4 h5 h6 hr table pre".split()
    )
    void = set(
        "br hr img input link meta source wbr area base col embed param track".split()
    )
    tags = blocks | set(
        "ul ol em strong b i u s span code th td tbody thead tfoot a sup sub".split()
    )
    styles = {
        "table": "border-collapse:collapse;width:100%;table-layout:fixed",
        "th": "text-align:left;border-bottom:1px solid #ccd4dc;padding:4px",
        "td": "vertical-align:top;padding:3px",
        "blockquote": "border-left:3px solid #adb7c2;padding-left:10px;margin:8px 0",
        "pre": "white-space:pre-wrap;overflow-wrap:anywhere",
    }

    def __init__(self, images):
        super().__init__()
        self.images = images
        self.used = set()
        self.hidden = []
        self.stack = []
        self.chunks = []
        self.html = []
        self.remaining = MAX_HTML

    def emit(self, html):
        size = len(html.encode("utf-8"))
        if size > self.remaining:
            self.remaining = -1
            return False
        self.remaining -= size
        self.html.append(html)
        return True

    def handle_starttag(self, tag, attrs):
        props = dict(attrs)
        style = re.sub(r"\s+", "", props.get("style") or "").lower()
        if (
            self.hidden
            or tag in self.skip
            or "hidden" in props
            or "display:none" in style
            or "visibility:hidden" in style
        ):
            if tag not in self.void and (not self.hidden or tag == self.hidden[-1]):
                self.hidden.append(tag)
            return
        if tag in self.blocks:
            self.chunks.append("\n")
        elif tag in ("td", "th"):
            self.chunks.append(" ")
        if tag == "img":
            alt = (props.get("alt") or "")[:500]
            if alt:
                self.chunks.append(f" {alt} ")
            src = (props.get("src") or "").strip()
            key = unquote(src[4:]).strip("<>") if src[:4].lower() == "cid:" else ""
            if key and key in self.images:
                if self.emit(
                    f'<img src="cid:{self.images[key]}" alt="{escape(alt)}" style="max-width:100%;height:auto">'
                ):
                    self.used.add(key)
            elif alt:
                self.emit(escape(alt))
            return
        if tag not in self.tags or len(self.stack) >= 40:
            return
        attrs = ""
        if tag == "a":
            link = web_link(props.get("href"))
            if not link:
                return
            attrs = f' href="{link}" rel="noreferrer noopener"'
        if tag in self.styles:
            attrs = f' style="{self.styles[tag]}"'
        if tag in ("th", "td"):
            for attr in ("colspan", "rowspan"):
                value = props.get(attr) or ""
                if re.fullmatch(r"[1-9][0-9]?", value):
                    attrs += f' {attr}="{value}"'
        if self.emit(f"<{tag}{attrs}>") and tag not in self.void:
            self.stack.append(tag)

    def handle_endtag(self, tag):
        if self.hidden:
            if tag == self.hidden[-1]:
                self.hidden.pop()
            return
        if tag in self.blocks:
            self.chunks.append("\n")
        if tag in self.stack:
            while self.stack:
                opened = self.stack.pop()
                self.html.append(f"</{opened}>")
                if opened == tag:
                    break

    def handle_data(self, data):
        if not self.hidden:
            self.chunks.append(re.sub(r"\s+", " ", data))
            self.emit(escape(data))

    def render(self, markup):
        self.feed(markup)
        self.close()
        lines = (" ".join(line.split()) for line in "".join(self.chunks).splitlines())
        text = "\n".join(line for line in lines if line)
        self.html.extend(f"</{tag}>" for tag in reversed(self.stack))
        return text, "".join(self.html)


def read_text(msg, subtype):
    try:
        part = msg.get_body(preferencelist=(subtype,))
        if part is None:
            return ""
        charset = part.get_content_charset() or "utf-8"
        raw = part.get_payload(decode=True) or b""
        for encoding in (charset, "utf-8", "cp949"):
            try:
                return raw.decode(encoding).replace("\x00", "").strip()
            except (LookupError, UnicodeError, ValueError):
                continue
        return raw.decode("utf-8", errors="replace").strip()
    except PARSE_ERRORS:
        return ""


def text_html(text):
    return (
        '<div style="white-space:pre-wrap;overflow-wrap:anywhere">'
        + escape(text).replace("\r\n", "\n").replace("\r", "\n").replace("\n", "<br>")
        + "</div>"
    )


def bodies(msg, images):
    plain = read_text(msg, "plain")
    markup = read_text(msg, "html")
    parser = ReadableHTML(images)
    visible = html = ""
    if markup:
        try:
            visible, html = parser.render(markup[: 1024**2])
        except PARSE_ERRORS:
            parser = ReadableHTML({})
    full = plain or visible or NO_TEXT
    text = full
    incomplete = not plain and len(markup) > 1024**2
    if len(full) > 12000 or incomplete:
        text = full[:12000] + "\n\n" + TRUNCATED
    if not (visible or parser.used) or parser.remaining < 0 or len(markup) > 1024**2:
        # Keep long plain messages readable in the rich alternative when they fit.
        rich = text_html(full[:MAX_HTML])
        if incomplete or len(rich.encode("utf-8")) > MAX_HTML:
            rich = text_html(text)
        return text, rich, set()
    if not visible and plain:
        html = text_html(text) + html
        if len(html.encode("utf-8")) > MAX_HTML:
            return text, text_html(text), set()
    return text, html, parser.used


def body_preview(msg):
    return bodies(msg, {})[0]


# A provider may reject the whole submission for an executable attachment.
# Unpromoted parts always stay in the original, including nested messages.
BLOCKED = frozenset(
    "ade adp apk appx appxbundle bat cab chm cmd com cpl diagcab diagcfg diagpkg dll dmg ex ex_ exe hta img ins iso isp jar jnlp js jse lib lnk mde mjs msc msi msix msixbundle msp mst nsh pif ps1 scr sct shb sys vb vbe vbs vhd vxd wsc wsf wsh xll sh url svg svgz eml msg".split()
)
KNOWN = {
    "pdf": "application/pdf",
    "jpg": "image/jpeg",
    "jpeg": "image/jpeg",
    "png": "image/png",
    "gif": "image/gif",
    "webp": "image/webp",
    "heic": "image/heic",
    "txt": "text/plain",
    "zip": "application/zip",
    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
}
INLINE = {
    "image/jpeg": b"\xff\xd8\xff",
    "image/png": b"\x89PNG\r\n\x1a\n",
    "image/gif": b"GIF8",
}


@dataclass
class File:
    name: str
    mime: str
    data: bytes
    key: str
    cid: str
    charset: str


def leaves(msg):
    """Do not promote files contained in another attached message."""
    if (
        msg.get_content_maintype() == "multipart"
        and msg.is_multipart()
        and not msg.is_attachment()
    ):
        for child in msg.iter_parts():
            yield from leaves(child)
    else:
        yield msg


def clean_name(name, mime, names):
    base = re.split(r"[\\/]", name or "")[-1]
    base = re.sub(r'[\x00-\x1f\x7f:*?"<>|\u202a-\u202e\u2066-\u2069]', "_", base).strip(
        " ."
    )
    if not base:
        ext = next((k for k, v in KNOWN.items() if v == mime), "bin")
        base = f"attachment-{len(names) + 1}.{ext}"
    stem, dot, suffix = base.rpartition(".")
    if not stem or len(suffix) > 20:
        stem, dot, suffix = base, "", ""
    stem = stem[:110]
    new = stem + dot + suffix
    i = 2
    while new.casefold() in names:
        new = f"{stem} ({i}){dot}{suffix}"
        i += 1
    names.add(new.casefold())
    return new


def copies(msg, budget):
    files = []
    names = {"original.eml"}
    skipped = 0
    seen = set()
    for part in leaves(msg):
        try:
            mime = part.get_content_type()
            name = part.get_filename()
            if not (
                part.is_attachment()
                or name
                or part.get_content_maintype() not in ("text", "multipart", "message")
            ):
                continue
            if len(files) >= MAX_FILES or budget <= 2048:
                skipped += 1
                continue
            name = clean_name(name, mime, names)
            ext = name.rpartition(".")[-1].casefold()
            if (
                part.is_multipart()
                or ext in BLOCKED
                or len(mime) > 128
                or not re.fullmatch(
                    r"(application|text|image|audio|video|font)/[a-z0-9.+_-]+", mime
                )
                or mime
                in (
                    "application/x-msdownload",
                    "application/x-dosexec",
                    "application/javascript",
                    "text/javascript",
                    "image/svg+xml",
                    "application/x-pkcs7-signature",
                    "application/pkcs7-signature",
                    "application/pgp-signature",
                )
            ):
                skipped += 1
                continue
            data = part.get_payload(decode=True)
            if not data or len(data) + 2048 > budget or part.defects:
                skipped += 1
                continue
            if mime == "application/octet-stream":
                mime = KNOWN.get(ext, mime)
            key = str(part.get("Content-ID", "")).strip().strip("<>")
            if (
                not key
                or key in seen
                or part.is_attachment()
                or mime not in INLINE
                or not data.startswith(INLINE[mime])
            ):
                key = ""
            if key:
                seen.add(key)
            charset = part.get_content_charset("") if mime.startswith("text/") else ""
            if not re.fullmatch(r"[a-z0-9_.-]{1,40}", charset):
                charset = ""
            files.append(
                File(
                    name,
                    mime,
                    data,
                    key,
                    f"image-{len(files) + 1}@relay.invalid",
                    charset,
                )
            )
            budget -= len(data) + 2048
        except PARSE_ERRORS:
            skipped += 1
    return files, skipped


def fill_message(out, raw, msg, sender, source, limit, *, allow_original=True):
    keep = allow_original and len(raw) <= ORIGINAL_LIMIT
    # Base64 contributes 78 wire bytes per 57 bytes plus MIME headers.
    budget = (min(limit, WIRE_LIMIT) - 512 * 1024) * 57 // 78 - len(raw)
    files, skipped = copies(msg, budget) if keep else ([], 0)
    images = {f.key: f.cid for f in files if f.key}
    text, html, used = bodies(msg, images)
    count = len(files) - len(used)
    notes = []
    if count:
        notes.append(f"첨부파일 {count}개는 이 메일에서 바로 열 수 있습니다.")
    if keep:
        notes.append("원본 메일은 original.eml에 그대로 보관했습니다.")
        if skipped:
            notes.append(
                f"크기나 형식 때문에 별도로 꺼내지 않은 첨부 {skipped}개는 원본에서 확인하세요."
            )
    else:
        notes.append("용량이 큰 메일입니다. 원본 계정에서 첨부를 확인하세요.")
    note = " ".join(notes)
    out.set_content(
        f"원래 보낸 사람: {sender}\n수신 계정: {source}\n\n{text}\n\n---\n{note}",
        cte="base64",
    )
    out.add_alternative(
        '<!doctype html><html lang="ko"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1"></head>'
        '<body style="margin:0;font:16px/1.6 -apple-system,BlinkMacSystemFont,Arial,sans-serif;overflow-wrap:anywhere;word-break:break-word">'
        '<div style="max-width:680px;margin:0 auto;padding:12px">'
        '<div style="font-size:14px;padding-bottom:12px;margin-bottom:16px;border-bottom:1px solid #cbd5e1">'
        f"<b>원래 보낸 사람</b> {escape(sender)}<br><b>수신 계정</b> {escape(source)}</div>"
        f'{html}<div style="font-size:14px;border-top:1px solid #cbd5e1;margin-top:20px;padding-top:12px">{escape(note)}</div>'
        "</div></body></html>",
        subtype="html",
        cte="base64",
    )
    rich = out.get_payload()[-1]
    for file in files:
        main, sub = file.mime.split("/")
        if file.key in used:
            rich.add_related(
                file.data,
                maintype=main,
                subtype=sub,
                cid=f"<{file.cid}>",
                disposition="inline",
                filename=file.name,
            )
        else:
            out.add_attachment(
                file.data,
                maintype=main,
                subtype=sub,
                filename=file.name,
                params={"charset": file.charset} if file.charset else None,
            )
    if used:
        rich.set_param("type", "text/html")
    if keep:
        out.add_attachment(
            raw, maintype="application", subtype="octet-stream", filename="original.eml"
        )
        # A small SMTP limit can prevent even the original alone from fitting.
        # Keep it whenever possible. Never submit a second copy to probe the limit.
        if budget < 0 and len(out.as_bytes()) > limit:
            out.clear_content()
            fill_message(out, raw, msg, sender, source, limit, allow_original=False)

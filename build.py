#!/usr/bin/env python3
"""Build sanitised full-text RSS feeds from a site's summary-only feed.

The source domain comes from the SOURCE_DOMAIN environment variable. Per run:
  1. Load the previously published all.xml. It is the only state.
  2. Read the source's summary feed for the latest article list.
  3. Fetch each article not already published and extract summary + body.
  4. Route images through an image proxy, because the source CDN rejects
     foreign Referers.
  5. Sanitise with an allowlist (nh3) and write all.xml plus one feed per section.

A run stops starting new article fetches after --time-budget minutes and
publishes what it has; the rest is picked up by the next run.
"""

from __future__ import annotations

import argparse
import datetime as dt
import email.utils
import http.client
import ipaddress
import os
import re
import secrets
import socket
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from html import escape
from pathlib import Path

import nh3
from bs4 import BeautifulSoup, NavigableString

SECTIONS = {
    "tech": "科技",
    "science": "科学",
    "movie": "影视",
    "game": "游戏",
    "comic": "动漫",
    "music": "音乐",
    "funny": "趣闻",
    "soft": "软件",
}
USER_AGENT = "fulltext-rss/1.0 (personal feed reader)"
SOURCE_TZ = dt.timezone(dt.timedelta(hours=8))

# wsrv.nl is an open-source image cache/resizer. It fetches without the reader's
# Referer and re-encodes the image, so only image bytes ever reach the reader.
# {url} is replaced by the percent-encoded original URL. Pass "none" to hotlink.
DEFAULT_IMAGE_PROXY = "https://wsrv.nl/?url={url}&w=1600&we&n=-1"

MAX_PAGE_BYTES = 5 * 1024 * 1024
MAX_FEED_BYTES = 16 * 1024 * 1024
REQUEST_DELAY = 1.0  # seconds between article requests, to be polite
FALLBACK_AFTER_HOURS = 6  # still failing after this long: publish the summary instead

RETRY_DELAYS = (3, 10)  # seconds to wait before the 2nd and 3rd attempt
SOCKET_TIMEOUT = 30  # seconds per socket operation (connect, each read)
# Wall-clock limit for one attempt, however slowly the server trickles data.
# Worst case per fetch: 3 attempts x REQUEST_TIMEOUT + 3 + 10 s of retry delays.
REQUEST_TIMEOUT = 60
DEFAULT_TIME_BUDGET_MIN = 12.0  # stop starting new article fetches after this


def _img_src_re(template: str) -> re.Pattern | None:
    """What image_url() produces from `template`: its text before {url}, a URL
    encoded with quote(safe=""), then its exact text after {url}. Nothing can be
    appended, e.g. wsrv.nl's default=<url>, which redirects the reader elsewhere."""
    if not template:
        return None
    prefix, suffix = template.split("{url}", 1)
    return re.compile(re.escape(prefix) + r"[A-Za-z0-9%._~-]+" + re.escape(suffix))


# img src values must match this exactly, so images reach the reader only
# through the proxy. None = proxy off: any http(s) image is allowed.
# Set by set_image_proxy().
IMG_SRC_RE = _img_src_re(DEFAULT_IMAGE_PROXY)

# Set by set_source().
SITE = ""
SOURCE_FEEDS: tuple[str, ...] = ()
ARTICLE_RE = re.compile(r"(?!)")


def set_source(domain: str) -> None:
    global SITE, SOURCE_FEEDS, ARTICLE_RE
    domain = domain.strip().lower()
    if not re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+", domain):
        raise ValueError("SOURCE_DOMAIN must be a bare domain like example.com")
    SITE = f"https://www.{domain}"
    # Two addresses serving the same summary feed; the second is the fallback.
    SOURCE_FEEDS = (f"https://rss.{domain}/", f"{SITE}/backend.php")
    ARTICLE_RE = re.compile(rf"^{re.escape(SITE)}/articles/([a-z]+)/(\d+)\.htm$")


# --------------------------------------------------------------------------- #
# Sanitiser: everything not listed here is removed.
# --------------------------------------------------------------------------- #
ALLOWED_TAGS = {
    "p", "br", "hr", "div", "span", "strong", "b", "em", "i", "u", "s", "del",
    "sub", "sup", "small", "h1", "h2", "h3", "h4", "h5", "h6", "blockquote",
    "ul", "ol", "li", "a", "img", "figure", "figcaption", "pre", "code",
    "table", "caption", "thead", "tbody", "tfoot", "tr", "th", "td",
}
REMOVE_WITH_CONTENT = {
    "script", "style", "iframe", "object", "embed", "noscript", "template",
    "form", "svg", "math", "video", "audio", "canvas", "select", "textarea",
    "button", "input",
}
ALLOWED_ATTRS = {
    "a": {"href", "title"},
    "img": {"src", "alt", "title", "width", "height"},
    "td": {"colspan", "rowspan"},
    "th": {"colspan", "rowspan"},
}
NUMERIC_ATTRS = {"width", "height", "colspan", "rowspan"}


IFRAME_SANDBOX = "allow-scripts allow-same-origin allow-presentation allow-popups"
# The only player URLs that may appear in the output. They are built by
# classify_media() from validated IDs, never copied from the page.
EMBED_SRC_RE = re.compile(
    r"^(?:https://www\.youtube\.com/embed/[A-Za-z0-9_-]{11}"
    r"|https://player\.vimeo\.com/video/\d{1,12}"
    r"|https://player\.bilibili\.com/player\.html\?bvid=BV[A-Za-z0-9]{10}&autoplay=0)$"
)


def set_image_proxy(template: str) -> None:
    """template: proxy URL template containing {url} once, or "" for no proxy."""
    global IMG_SRC_RE
    IMG_SRC_RE = _img_src_re(template)


def _attr_filter(tag: str, attr: str, value: str) -> str | None:
    if attr in NUMERIC_ATTRS:
        return value if value.isdigit() and len(value) <= 5 else None
    if tag == "iframe" and attr == "src":
        return value if EMBED_SRC_RE.match(value) else None
    if tag == "img" and attr == "src":
        # Enforced here, on the parse that decides the output: BeautifulSoup's
        # parser and nh3's (html5ever) disagree on edge cases such as odd
        # comments, CDATA and <image>, so the earlier rewrite can miss images.
        return value if IMG_SRC_RE is None or IMG_SRC_RE.fullmatch(value) else None
    return value


_COMMON = dict(
    attribute_filter=_attr_filter,
    url_schemes={"http", "https"},
    url_relative="deny",
    link_rel="noopener noreferrer nofollow",
    strip_comments=True,
)
# Only these exact values; the code adds them. (nh3's set_tag_attribute_values
# would emit them in a random order per process.)
_IMG_VALUES = {"loading": {"lazy"}, "referrerpolicy": {"no-referrer"}}

# For untrusted HTML from the source: no players of any kind.
SANITIZER = nh3.Cleaner(
    tags=ALLOWED_TAGS,
    clean_content_tags=REMOVE_WITH_CONTENT,
    attributes=ALLOWED_ATTRS,
    tag_attribute_values={"img": _IMG_VALUES},
    **_COMMON,
)

# For our own assembled output: additionally allows the sandboxed provider
# players media_html() builds. Iframes keep their src only if it matches
# EMBED_SRC_RE exactly. No <video>/<audio>: files from arbitrary hosts are only
# ever linked, never auto-loaded into the reader.
OUTPUT_SANITIZER = nh3.Cleaner(
    tags=ALLOWED_TAGS | {"iframe"},
    clean_content_tags=REMOVE_WITH_CONTENT - {"iframe"},
    attributes={**ALLOWED_ATTRS, "iframe": {"src", "width", "height", "title"}},
    tag_attribute_values={
        "img": _IMG_VALUES,
        "iframe": {"loading": {"lazy"}, "referrerpolicy": {"strict-origin-when-cross-origin"},
                   "sandbox": {IFRAME_SANDBOX}, "allowfullscreen": {""}},
    },
    **_COMMON,
)

# XML 1.0 forbids most control characters; strip them so the feed always parses.
_XML_BAD = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]")


def xml_text(s: str) -> str:
    return _XML_BAD.sub("", s or "")


def plain_title(s: str) -> str:
    """Titles and author names are plain text, but some readers render them as
    HTML: swap angle brackets for fullwidth look-alikes. Idempotent."""
    return (s or "").replace("<", "＜").replace(">", "＞")


def _gha() -> bool:
    return bool(os.environ.get("GITHUB_ACTIONS"))


def log(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


def warn(msg: str) -> None:
    # Shows up as an annotation in GitHub Actions; plain text elsewhere.
    print(("::warning::" if _gha() else "WARNING: ") + msg, file=sys.stderr, flush=True)


def error(msg: str) -> None:
    print(("::error::" if _gha() else "ERROR: ") + msg, file=sys.stderr, flush=True)


# --------------------------------------------------------------------------- #
# Networking
# --------------------------------------------------------------------------- #
def _check_public_url(url: str) -> None:
    """Refuse non-http(s) URLs and hosts resolving to private/internal addresses."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("refusing non-http(s) URL")
    port = parts.port or (443 if parts.scheme == "https" else 80)
    for info in socket.getaddrinfo(parts.hostname, port, proto=socket.IPPROTO_TCP):
        if not ipaddress.ip_address(info[4][0]).is_global:
            raise ValueError("refusing non-public address")


class _SafeRedirects(urllib.request.HTTPRedirectHandler):
    max_redirections = 5

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _check_public_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_OPENER = urllib.request.build_opener(_SafeRedirects())


def _fetch_once(url: str, max_bytes: int) -> bytes:
    deadline = time.monotonic() + REQUEST_TIMEOUT
    _check_public_url(url)
    req = urllib.request.Request(url, headers={
        "User-Agent": USER_AGENT,
        "Accept-Language": "zh-CN,zh;q=0.9",
    })
    chunks, size = [], 0
    with _OPENER.open(req, timeout=SOCKET_TIMEOUT) as resp:
        # read1 returns whatever has arrived, so the deadline is checked even
        # when a server sends the body a byte at a time.
        while chunk := resp.read1(64 * 1024):
            size += len(chunk)
            if size > max_bytes:
                raise ValueError("response too large")
            if time.monotonic() > deadline:
                raise TimeoutError("request took too long")
            chunks.append(chunk)
    return b"".join(chunks)


def _fetch_with_deadline(url: str, max_bytes: int) -> bytes:
    """One _fetch_once with a hard wall-clock limit, including DNS, connect and
    headers. An attempt that overruns is abandoned in its daemon thread (it can
    no longer affect anything and dies with the process)."""
    box: dict = {}

    def run() -> None:
        try:
            box["data"] = _fetch_once(url, max_bytes)
        except BaseException as e:  # noqa: BLE001 - handed to the caller
            box["error"] = e

    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(REQUEST_TIMEOUT)
    if t.is_alive():
        raise TimeoutError("request took too long")
    if "error" in box:
        raise box["error"]
    return box["data"]


def is_transient(e: Exception) -> bool:
    """Network hiccups worth retrying (dropped connections, timeouts, DNS
    failures, 5xx/429). Not 404s or our own refusals (ValueError)."""
    if isinstance(e, urllib.error.HTTPError):
        return e.code == 429 or e.code >= 500
    return isinstance(e, (urllib.error.URLError, ConnectionError, TimeoutError, socket.gaierror,
                          http.client.HTTPException))


def fetch(url: str, max_bytes: int = MAX_PAGE_BYTES) -> bytes:
    for delay in (*RETRY_DELAYS, None):
        try:
            return _fetch_with_deadline(url, max_bytes)
        except Exception as e:  # noqa: BLE001 - re-raised unless transient
            if delay is None or not is_transient(e):
                raise
            warn(f"{type(e).__name__} from {urllib.parse.urlsplit(url).path or '/'}; retrying in {delay}s")
            time.sleep(delay)
    raise AssertionError("unreachable")


_ENCODING_RE = re.compile(r"""encoding\s*=\s*["']([^"']*)["']""")


def parse_xml(raw: bytes) -> ET.Element:
    """Parse UTF-8 XML without a DOCTYPE.

    No DOCTYPE means no entity declarations, which rules out entity-expansion
    attacks against the XML parser. The check must see the same characters the
    parser does, so only UTF-8 is accepted: anything else (a UTF-16 BOM, a
    declared non-UTF-8 encoding, NUL bytes as in BOM-less UTF-16) is refused.
    """
    if raw.startswith((b"\xfe\xff", b"\xff\xfe")):
        raise ValueError("XML is not UTF-8; refusing to parse")
    text = raw.decode("utf-8")  # strict: UnicodeDecodeError (a ValueError) if not UTF-8
    if "\x00" in text:
        raise ValueError("XML contains NUL bytes; refusing to parse")
    body = text.removeprefix("\ufeff")
    if re.match(r"<\?xml[\s?]", body):
        # The XML declaration can't contain "<": everything before the first tag
        # covers it. Every encoding named there must be UTF-8 (or its subset ASCII).
        end = body.find("<", 1)
        decl = (body if end < 0 else body[:end]).lower()
        names = _ENCODING_RE.findall(decl)
        if decl.count("encoding") != len(names) or any(
                n.strip() not in ("utf-8", "utf8", "us-ascii") for n in names):
            raise ValueError("XML declares a non-UTF-8 encoding; refusing to parse")
    upper = text.upper()
    if "<!DOCTYPE" in upper or "<!ENTITY" in upper:
        raise ValueError("XML contains a DOCTYPE/ENTITY; refusing to parse")
    # Parse the checked text, not the bytes: given a str, expat ignores the
    # declared encoding, so it sees exactly the characters checked above.
    return ET.fromstring(body)


def _ts(rfc822: str | None) -> float | None:
    try:
        return email.utils.parsedate_to_datetime(rfc822).timestamp() if rfc822 else None
    except (TypeError, ValueError):
        return None


# --------------------------------------------------------------------------- #
# Inputs: source feed and previously published feed
# --------------------------------------------------------------------------- #
def read_source_feed() -> list[dict]:
    # Any failure of an address (network, HTTP status, not a feed, no usable
    # items) moves on to the next one; only the last address's error is fatal.
    for i, feed_url in enumerate(SOURCE_FEEDS):
        try:
            return _parse_source_feed(fetch(feed_url))
        except Exception as e:  # noqa: BLE001 - try the fallback address
            if i == len(SOURCE_FEEDS) - 1:
                raise
            warn(f"source feed address {i + 1} failed ({type(e).__name__}: {e}); trying the fallback")
    raise AssertionError("unreachable")


def _parse_source_feed(raw: bytes) -> list[dict]:
    root = parse_xml(raw)
    items, skipped = [], 0
    for it in root.iter("item"):
        link = (it.findtext("link") or "").strip()
        m = ARTICLE_RE.match(link)
        if not m:
            skipped += 1
            continue
        items.append({
            "id": m.group(2),
            "section": m.group(1),
            "url": link,
            "title": (it.findtext("title") or "").strip(),
            "pub": _ts(it.findtext("pubDate")),
            "rss_summary": it.findtext("description") or "",
        })
    if skipped:
        warn(f"skipped {skipped} source items with unexpected links")
    if not items:
        raise ValueError("source feed has no usable items")
    return items


NS = {
    "content": "http://purl.org/rss/1.0/modules/content/",
    "atom": "http://www.w3.org/2005/Atom",
    "dc": "http://purl.org/dc/elements/1.1/",
}
for _p, _u in NS.items():
    ET.register_namespace(_p, _u)


class UnusableFeed(ValueError):
    """The previous feed was fetched but can't be used as state."""


def load_previous(src: str | None, fresh: bool = False) -> tuple[dict[str, dict], bytes | None]:
    """Rebuild state from the last published all.xml (https URL or file path).

    Any failure (404, missing file, network error, not well-formed, not an RSS
    feed) raises, so the run aborts and the live feed stays as it is. With
    fresh=True, a feed that doesn't exist (HTTP 404, missing file) or can't be
    used (not well-formed, refused by parse_xml, not RSS) means starting empty
    instead; network errors and other HTTP statuses still abort, and a readable
    feed is still used.
    """
    if not src and fresh:
        log("no previous feed given; starting fresh as requested")
        return {}, None
    try:
        return _load_previous(src)
    except Exception as e:  # noqa: BLE001
        missing = isinstance(e, FileNotFoundError) or (
            isinstance(e, urllib.error.HTTPError) and e.code == 404)
        if not (fresh and (missing or isinstance(e, UnusableFeed))):
            raise
        warn(f"previous feed not loaded ({type(e).__name__}: {e}); starting fresh as requested")
        return {}, None


def _load_previous(src: str | None) -> tuple[dict[str, dict], bytes]:
    if not src:
        raise ValueError("no previous feed given (--site-url or --previous)")
    scheme = re.match(r"([A-Za-z][A-Za-z0-9+.-]*)://", src)
    if scheme and not src.startswith("https://"):
        raise ValueError("the previous feed URL must start with https://")
    if scheme:
        raw = fetch(f"{src}?t={int(time.time())}", MAX_FEED_BYTES)  # skip CDN cache
    else:
        raw = Path(src).read_bytes()
    try:
        root = parse_xml(raw)
    except (ET.ParseError, ValueError) as e:
        raise UnusableFeed(f"previous feed is unreadable: {e}") from e
    if root.tag != "rss" or root.find("channel") is None:
        raise UnusableFeed("previous feed is not an RSS feed")
    known = {}
    for it in root.iter("item"):
        link = (it.findtext("link") or "").strip()
        m = ARTICLE_RE.match(link)
        pub = _ts(it.findtext("pubDate"))
        if not m or pub is None:
            continue
        known[m.group(2)] = {
            "id": m.group(2), "section": m.group(1), "url": link,
            "title": plain_title(it.findtext("title")),
            "pub": pub,
            "source": plain_title(it.findtext(f"{{{NS['dc']}}}creator")),
            # Already HTML-escaped when the item was first built: kept as is.
            "summary": it.findtext("description") or "",
            # Our own earlier output, but sanitise again anyway.
            "content": OUTPUT_SANITIZER.clean(it.findtext(f"{{{NS['content']}}}encoded") or ""),
        }
    return known, raw


# --------------------------------------------------------------------------- #
# Article extraction
# --------------------------------------------------------------------------- #
def _abs(url: str, base: str) -> str:
    return urllib.parse.urljoin(base, url.strip())


YOUTUBE_HOSTS = {"youtube.com", "www.youtube.com", "m.youtube.com",
                 "youtube-nocookie.com", "www.youtube-nocookie.com"}
VIDEO_FILE_RE = re.compile(r"\.(?:mp4|webm|m4v|mov)$", re.I)


AUDIO_FILE_RE = re.compile(r"\.(?:mp3|m4a|aac|ogg|oga|opus|wav|flac)$", re.I)


def classify_media(src: str, tag: str = "iframe") -> dict | None:
    """Describe an embed: a short link + label, plus "iframe" (a sandboxed
    player URL) only for the known providers. `tag` is the element it came from
    (iframe, embed, object, video, audio), used for the label of unknown sources."""
    u = urllib.parse.urlsplit(src)
    if u.scheme not in ("http", "https") or not u.hostname:
        return None
    host = u.hostname.lower()
    q = urllib.parse.parse_qs(u.query)

    def first(key: str) -> str:
        return (q.get(key) or [""])[0]

    yt = None
    if host in YOUTUBE_HOSTS:
        m = re.fullmatch(r"/(?:embed|shorts)/([A-Za-z0-9_-]{11})/?", u.path)
        if m:
            yt = m.group(1)
        elif u.path == "/watch" and re.fullmatch(r"[A-Za-z0-9_-]{11}", first("v")):
            yt = first("v")
    elif host == "youtu.be":
        m = re.fullmatch(r"/([A-Za-z0-9_-]{11})", u.path)
        yt = m.group(1) if m else None
    if yt:
        return {"label": "视频（YouTube）", "link": f"https://www.youtube.com/watch?v={yt}",
                "iframe": f"https://www.youtube.com/embed/{yt}"}
    if host == "player.vimeo.com":
        m = re.fullmatch(r"/video/(\d{1,12})", u.path)
        if m:
            return {"label": "视频（Vimeo）", "link": f"https://vimeo.com/{m.group(1)}",
                    "iframe": f"https://player.vimeo.com/video/{m.group(1)}"}
    if host == "player.bilibili.com":
        if re.fullmatch(r"BV[A-Za-z0-9]{10}", first("bvid")):
            bvid = first("bvid")
            return {"label": "视频（哔哩哔哩）", "link": f"https://www.bilibili.com/video/{bvid}",
                    "iframe": f"https://player.bilibili.com/player.html?bvid={bvid}&autoplay=0"}
        if first("aid").isdigit():
            return {"label": "视频（哔哩哔哩）", "link": f"https://www.bilibili.com/video/av{first('aid')}"}
    if host in ("platform.twitter.com", "platform.x.com") and first("id").isdigit():
        # X embeds need X's own script, which readers don't run: link only.
        return {"label": "X 帖子", "link": f"https://x.com/i/status/{first('id')}"}
    # Anything else is linked, never embedded.
    if tag == "audio" or AUDIO_FILE_RE.search(u.path):
        return {"label": "音频", "link": src}
    if tag == "video" or VIDEO_FILE_RE.search(u.path):
        return {"label": "视频", "link": src}
    return {"label": f"嵌入内容（{host}）", "link": src}


def media_html(src: str, tag: str = "iframe") -> str:
    info = classify_media(src, tag)
    if info is None:
        return ""
    out = ""
    if "iframe" in info:
        out = (f'<iframe src="{escape(info["iframe"])}" width="640" height="360" '
               f'title="{escape(info["label"])}" loading="lazy" '
               f'referrerpolicy="strict-origin-when-cross-origin" sandbox="{IFRAME_SANDBOX}" '
               f'allowfullscreen=""></iframe>')
    return out + f'<p><a href="{escape(info["link"])}">▶ {escape(info["label"])}</a></p>'


def image_url(src: str, proxy: str) -> str:
    return proxy.replace("{url}", urllib.parse.quote(src, safe="")) if proxy else src


def extract_article(page: bytes, url: str, proxy: str) -> dict:
    soup = BeautifulSoup(page, "html.parser", from_encoding="utf-8")
    body = soup.select_one("#artibody")
    if body is None:
        raise ValueError("article body not found; page layout may have changed")
    summary = soup.select_one(".article-summary")

    for junk in soup.select(".topic, .article-topic, .article-global, script, style, ins"):
        junk.decompose()

    # Embedded players: swap each for a placeholder token. The untrusted HTML is
    # sanitised with no players allowed; then each token is replaced by a player
    # rebuilt from a validated ID (media_html), and the result is checked again.
    # Tokens end in "E" so that ...N1E is not a prefix of ...N10E.
    media: dict[str, str] = {}
    nonce = secrets.token_hex(6)
    token_re = re.compile(rf"MEDIA{nonce}N\d+E")
    for container in (summary, body):
        if container is None:
            continue
        for frame in container.find_all(["iframe", "video", "audio", "embed", "object"]):
            # find_all also lists elements nested in ones already handled.
            if frame.decomposed or not any(p is container for p in frame.parents):
                continue
            src = frame.get("src") or frame.get("data-src") or frame.get("data") or ""
            if not src:
                inner = frame.find(["source", "embed", "iframe"], src=True)
                src = inner["src"] if inner else ""
            replacement = media_html(_abs(src, url), frame.name) if src else ""
            if not replacement:
                frame.decompose()
                continue
            token = f"MEDIA{nonce}N{len(media)}E"
            media[token] = replacement
            frame.replace_with(NavigableString(token))

    for container in (summary, body):
        if container is None:
            continue
        for a in container.find_all("a", href=True):
            a["href"] = _abs(a["href"], url)
        for img in container.find_all(["img", "image"]):
            img.name = "img"  # nh3's parser turns <image> into <img>, so treat it as one
            src = img.get("data-original") or img.get("data-src") or img.get("src") or ""
            src = _abs(src, url) if src else ""
            if urllib.parse.urlsplit(src).scheme not in ("http", "https"):
                img.decompose()
                continue
            img["src"] = image_url(src, proxy)
            img["loading"] = "lazy"
            img["referrerpolicy"] = "no-referrer"

    def text_of(sel: str) -> str:
        el = soup.select_one(sel)
        return el.get_text(" ", strip=True) if el else ""

    source = text_of("header.title .meta .source span")
    pub = None
    m = re.search(r"(\d{4})年(\d{2})月(\d{2})日 (\d{2}):(\d{2})", text_of("header.title .meta span"))
    if m:
        pub = dt.datetime(*map(int, m.groups()), tzinfo=SOURCE_TZ).timestamp()

    summary_html = summary.decode_contents() if summary else ""
    footer = f'<p>稿源：{escape(source or "原站")} · <a href="{escape(url)}">原文链接</a></p>'
    content = SANITIZER.clean(summary_html + body.decode_contents() + footer)
    content = token_re.sub(lambda t: media.get(t.group(0), ""), content)
    summary_text = token_re.sub("", summary.get_text(" ", strip=True)) if summary else ""
    return {
        "title": text_of("header.title h1"),
        "source": source,
        "page_pub": pub,
        # <description> is read as HTML: get_text() decoded any entities, so
        # escape again or text like "&lt;img onerror=...&gt;" would become markup.
        "summary": escape(summary_text, quote=False),
        "content": OUTPUT_SANITIZER.clean(content),
    }


# --------------------------------------------------------------------------- #
# Output
# --------------------------------------------------------------------------- #
def build_feed(items: list[dict], *, title: str, link: str, self_url: str | None) -> bytes:
    rss = ET.Element("rss", version="2.0")
    ch = ET.SubElement(rss, "channel")
    ET.SubElement(ch, "title").text = title
    ET.SubElement(ch, "link").text = link
    ET.SubElement(ch, "description").text = "全文 RSS（非官方，经过净化）"
    ET.SubElement(ch, "language").text = "zh-cn"
    ET.SubElement(ch, "ttl").text = "30"
    if self_url:
        ET.SubElement(ch, f"{{{NS['atom']}}}link", href=self_url, rel="self",
                      type="application/rss+xml")
    if items:
        # Deterministic (newest item time, not "now") so unchanged runs produce
        # identical files and nothing needs to be redeployed.
        ET.SubElement(ch, "lastBuildDate").text = email.utils.formatdate(items[0]["pub"], usegmt=True)
    for it in items:
        e = ET.SubElement(ch, "item")
        ET.SubElement(e, "title").text = xml_text(it["title"])
        ET.SubElement(e, "link").text = it["url"]
        ET.SubElement(e, "guid", isPermaLink="true").text = it["url"]
        ET.SubElement(e, "pubDate").text = email.utils.formatdate(it["pub"], usegmt=True)
        ET.SubElement(e, "category").text = SECTIONS.get(it["section"], it["section"])
        if it.get("source"):
            ET.SubElement(e, f"{{{NS['dc']}}}creator").text = xml_text(it["source"])
        ET.SubElement(e, "description").text = xml_text(it.get("summary", ""))
        ET.SubElement(e, f"{{{NS['content']}}}encoded").text = xml_text(it["content"])
    ET.indent(rss, space=" ")
    return ET.tostring(rss, encoding="utf-8", xml_declaration=True)


def write_file(path: Path, data: bytes) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_bytes(data)
    os.replace(tmp, path)


def set_output(name: str, value: str) -> None:
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as f:
            f.write(f"{name}={value}\n")


# --------------------------------------------------------------------------- #
# Main
# --------------------------------------------------------------------------- #
_clock = time.monotonic  # replaced in tests


def summary_item(src: dict) -> dict:
    """The no-network fallback: the source feed's own summary."""
    summary = BeautifulSoup(src["rss_summary"], "html.parser").get_text(" ", strip=True)
    return {
        "id": src["id"], "section": src["section"], "url": src["url"],
        "title": plain_title(src["title"]), "pub": src["pub"] or time.time(), "source": "",
        "summary": escape(summary, quote=False),  # see extract_article
        "content": SANITIZER.clean(src["rss_summary"]),
    }


def _age_hours(src: dict) -> float:
    return (time.time() - (src["pub"] or time.time())) / 3600


def main() -> int:
    started = _clock()
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", type=Path, default=Path("work/public"))
    ap.add_argument("--site-url", default=os.environ.get("SITE_URL"),
                    help="public base URL of --out (feeds' self links; previous all.xml is read from here)")
    ap.add_argument("--previous", help="previous all.xml as https URL or file path "
                                       "(default: <site-url>/all.xml)")
    ap.add_argument("--image-proxy", default=os.environ.get("IMAGE_PROXY") or DEFAULT_IMAGE_PROXY,
                    help='image URL template containing {url}, or "none" to hotlink originals')
    ap.add_argument("--retention-days", type=float, default=7)
    ap.add_argument("--max-items", type=int, default=1000,
                    help="max items per feed (safety cap; some readers reject feeds over ~8 MB)")
    ap.add_argument("--max-fetch", type=int, default=200, help="max new articles fetched per run")
    ap.add_argument("--time-budget", type=float, default=DEFAULT_TIME_BUDGET_MIN, metavar="MINUTES",
                    help="stop starting new article fetches this long after the run started; "
                         "the rest is left for the next run")
    ap.add_argument("--fresh", action="store_true",
                    help="if the previous feed is missing or unreadable, start with an empty feed "
                         "instead of aborting (a readable previous feed is still used)")
    args = ap.parse_args()

    try:
        set_source(os.environ.get("SOURCE_DOMAIN", ""))
    except ValueError as e:
        error(str(e))
        return 1
    if args.image_proxy == "none":
        args.image_proxy = ""
    # The host must be complete before {url}, which must appear exactly once:
    # img src values are checked against the template (see _img_src_re).
    if args.image_proxy and not (args.image_proxy.count("{url}") == 1 and re.fullmatch(
            r"https://[A-Za-z0-9.-]+(?::\d+)?[/?].*", args.image_proxy.split("{url}", 1)[0], re.S)):
        error("--image-proxy must look like https://host/...{url}... (or be none)")
        return 1
    set_image_proxy(args.image_proxy)
    if args.time_budget <= 0:
        error("--time-budget must be positive")
        return 1
    base_url = None
    if args.site_url:  # lowercase the host so local and CI builds match byte for byte
        p = urllib.parse.urlsplit(args.site_url.rstrip("/") + "/")
        if p.scheme != "https" or not p.netloc:
            error("--site-url / SITE_URL must start with https://")
            return 1
        base_url = urllib.parse.urlunsplit((p.scheme, p.netloc.lower(), p.path, "", ""))
    previous = args.previous or (base_url + "all.xml" if base_url else None)
    args.out.mkdir(parents=True, exist_ok=True)

    # Fatal on either input: nothing is written, the live feed stays as it is.
    try:
        known, previous_raw = load_previous(previous, fresh=args.fresh)
    except Exception as e:  # noqa: BLE001
        error(f"cannot read the previously published feed: {type(e).__name__}: {e} "
              "(run with --fresh to start an empty feed)")
        return 1
    try:
        source_items = read_source_feed()
    except Exception as e:  # noqa: BLE001
        error(f"cannot read the source feed: {type(e).__name__}: {e}")
        return 1
    log(f"previous feed: {len(known)} items; source feed: {len(source_items)} items")

    # Unknown items past the fallback age go first, oldest first: otherwise slow
    # failures on the newest items could use up the time budget every run, and
    # older items would get neither a fetch nor a summary before they drop off
    # the source feed. Normal runs have none, so the order stays newest first.
    todo = [s for s in source_items if s["id"] not in known]
    overdue = sorted((s for s in todo if _age_hours(s) >= FALLBACK_AFTER_HOURS), key=lambda s: s["pub"])
    overdue_ids = {s["id"] for s in overdue}
    fetched = failed = 0
    for src in overdue + [s for s in todo if s["id"] not in overdue_ids]:
        if src["id"] in known:  # listed twice in the source feed
            continue
        if fetched >= args.max_fetch:
            break
        if _clock() - started >= args.time_budget * 60:
            left = sum(1 for s in source_items if s["id"] not in known)
            warn(f"time budget of {args.time_budget:g} min reached; {left} new articles left for the next run")
            break
        fetched += 1
        time.sleep(REQUEST_DELAY)
        try:
            art = extract_article(fetch(src["url"]), src["url"], args.image_proxy)
            known[src["id"]] = {
                "id": src["id"], "section": src["section"], "url": src["url"],
                "title": plain_title(src["title"] or art["title"]),
                "pub": src["pub"] or art["page_pub"] or time.time(),
                "source": plain_title(art["source"]), "summary": art["summary"], "content": art["content"],
            }
        except Exception as e:  # noqa: BLE001 - one bad article must not break the run
            failed += 1
            if _age_hours(src) < FALLBACK_AFTER_HOURS:
                warn(f"article {src['id']}: {type(e).__name__}: {e}; will retry next run")
                continue
            warn(f"article {src['id']}: {type(e).__name__}: {e}; publishing summary instead")
            known[src["id"]] = summary_item(src)

    # Every fetch failed (blocked?). Slow failures can use up the time budget on
    # the newest items, so older ones would never be tried and never fall back:
    # give every item past the fallback age its summary now, without fetching.
    # Only in this failure mode: in a normal run, items not reached because of
    # the time budget or --max-fetch are fetched in full by a later run.
    alert = fetched >= 3 and failed == fetched
    if alert:
        late = [s for s in source_items if s["id"] not in known and _age_hours(s) >= FALLBACK_AFTER_HOURS]
        for s in late:
            known[s["id"]] = summary_item(s)
        if late:
            warn(f"publishing summaries for {len(late)} more articles older than "
                 f"{FALLBACK_AFTER_HOURS} hours, without fetching them")

    # Retention: drop old items, except ones still in the source feed (they would
    # just be fetched again on the next run).
    cutoff = time.time() - args.retention_days * 86400
    in_source = {s["id"] for s in source_items}
    items = sorted(
        (v for k, v in known.items() if v["pub"] >= cutoff or k in in_source),
        key=lambda v: (v["pub"], v["id"]), reverse=True,
    )[: args.max_items]

    feeds = {"all.xml": ("全文 · 全部", SITE, items)}
    for sec, name in SECTIONS.items():
        feeds[f"{sec}.xml"] = (f"全文 · {name}", f"{SITE}/category/{sec}.htm",
                               [v for v in items if v["section"] == sec])
    outputs = {
        fname: build_feed(its, title=title, link=link, self_url=base_url + fname if base_url else None)
        for fname, (title, link, its) in feeds.items()
    }
    for fname, data in outputs.items():
        write_file(args.out / fname, data)

    changed = outputs["all.xml"] != previous_raw
    set_output("changed", "true" if changed else "false")
    log(f"done: fetched {fetched}, failed {failed}, published {len(items)}, changed {changed}")
    # Still publish (with summaries for articles over 6 hours old, so a lasting
    # block doesn't freeze the feed), but make the workflow fail visibly.
    set_output("fetch_alert", "true" if alert else "false")
    if alert:
        error("every article fetch failed this run (blocked?)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

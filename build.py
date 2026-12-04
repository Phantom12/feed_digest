#!/usr/bin/env python3
"""Build sanitised full-text RSS feeds from a site's summary-only feed.

The source domain comes from the SOURCE_DOMAIN environment variable. Per run:
  1. Load the previously published all.xml. It is the only state.
  2. Read the source's summary feed for the latest article list.
  3. Fetch each article not already published and extract summary + body.
  4. Route images through an image proxy, because the source CDN rejects
     foreign Referers.
  5. Sanitise with an allowlist (nh3) and write all.xml plus one feed per section.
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
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from html import escape, unescape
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


def _attr_filter(tag: str, attr: str, value: str) -> str | None:
    if attr in NUMERIC_ATTRS:
        return value if value.isdigit() and len(value) <= 5 else None
    if tag == "iframe" and attr == "src":
        return value if EMBED_SRC_RE.match(value) else None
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
    _check_public_url(url)
    req = urllib.request.Request(url, headers={
        "User-Agent": USER_AGENT,
        "Accept-Language": "zh-CN,zh;q=0.9",
    })
    with _OPENER.open(req, timeout=30) as resp:
        data = resp.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError("response too large")
    return data


def is_transient(e: Exception) -> bool:
    """Network hiccups worth retrying (dropped connections, timeouts, 5xx/429).
    Not 404s or our own refusals (ValueError)."""
    if isinstance(e, urllib.error.HTTPError):
        return e.code == 429 or e.code >= 500
    return isinstance(e, (urllib.error.URLError, ConnectionError, TimeoutError, http.client.HTTPException))


def fetch(url: str, max_bytes: int = MAX_PAGE_BYTES) -> bytes:
    for delay in (*RETRY_DELAYS, None):
        try:
            return _fetch_once(url, max_bytes)
        except Exception as e:  # noqa: BLE001 - re-raised unless transient
            if delay is None or not is_transient(e):
                raise
            warn(f"{type(e).__name__} from {urllib.parse.urlsplit(url).path or '/'}; retrying in {delay}s")
            time.sleep(delay)
    raise AssertionError("unreachable")


def parse_xml(raw: bytes) -> ET.Element:
    # No DOCTYPE means no entity declarations, which rules out entity-expansion
    # attacks against the XML parser.
    head = raw.upper()
    if b"<!DOCTYPE" in head or b"<!ENTITY" in head:
        raise ValueError("XML contains a DOCTYPE/ENTITY; refusing to parse")
    return ET.fromstring(raw)


def _ts(rfc822: str | None) -> float | None:
    try:
        return email.utils.parsedate_to_datetime(rfc822).timestamp() if rfc822 else None
    except (TypeError, ValueError):
        return None


# --------------------------------------------------------------------------- #
# Inputs: source feed and previously published feed
# --------------------------------------------------------------------------- #
def read_source_feed() -> list[dict]:
    for i, feed_url in enumerate(SOURCE_FEEDS):
        try:
            raw = fetch(feed_url)
            break
        except Exception as e:  # noqa: BLE001 - try the fallback address
            if i == len(SOURCE_FEEDS) - 1 or not is_transient(e):
                raise
            warn(f"source feed address {i + 1} failed ({type(e).__name__}); trying the fallback")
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


def load_previous(src: str | None) -> tuple[dict[str, dict], bytes | None]:
    """Rebuild state from the last published all.xml (https URL or file path).

    Returns ({}, None) when there is no previous feed yet. Network errors other
    than 404 propagate, so a hiccup never publishes a truncated feed.
    """
    if not src:
        return {}, None
    try:
        if src.startswith("https://"):
            raw = fetch(f"{src}?t={int(time.time())}", MAX_FEED_BYTES)  # skip CDN cache
        else:
            raw = Path(src).read_bytes()
    except urllib.error.HTTPError as e:
        if e.code == 404:
            log("no previous feed; starting fresh")
            return {}, None
        raise
    except FileNotFoundError:
        log("no previous feed; starting fresh")
        return {}, None
    try:
        root = parse_xml(raw)
    except (ET.ParseError, ValueError) as e:
        warn(f"previous feed unreadable ({e}); starting fresh")
        return {}, None
    known = {}
    for it in root.iter("item"):
        link = (it.findtext("link") or "").strip()
        m = ARTICLE_RE.match(link)
        pub = _ts(it.findtext("pubDate"))
        if not m or pub is None:
            continue
        known[m.group(2)] = {
            "id": m.group(2), "section": m.group(1), "url": link,
            "title": it.findtext("title") or "",
            "pub": pub,
            "source": it.findtext(f"{{{NS['dc']}}}creator") or "",
            "summary": it.findtext("description") or "",
            # Our own earlier output, but sanitise again anyway.
            "content": OUTPUT_SANITIZER.clean(
                upgrade_media_links(it.findtext(f"{{{NS['content']}}}encoded") or "")),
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


# Format used before players were embedded: '▶ 视频：<full url>'.
_OLD_MEDIA_LINK = re.compile(r'<p><a href="([^"]+)" rel="noopener noreferrer nofollow">▶ 视频：[^<]*</a></p>')


def upgrade_media_links(content: str) -> str:
    return _OLD_MEDIA_LINK.sub(lambda m: media_html(unescape(m.group(1))), content)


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
    media: dict[str, str] = {}
    nonce = secrets.token_hex(6)
    for container in (summary, body):
        if container is None:
            continue
        for frame in container.find_all(["iframe", "video", "audio", "embed", "object"]):
            src = frame.get("src") or frame.get("data") or ""
            if not src and frame.find("source"):
                src = frame.find("source").get("src") or ""
            replacement = media_html(_abs(src, url), frame.name) if src else ""
            if not replacement:
                frame.decompose()
                continue
            token = f"MEDIA{nonce}N{len(media)}"
            media[token] = replacement
            frame.replace_with(NavigableString(token))

    for container in (summary, body):
        if container is None:
            continue
        for a in container.find_all("a", href=True):
            a["href"] = _abs(a["href"], url)
        for img in container.find_all("img"):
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
    for token, replacement in media.items():
        content = content.replace(token, replacement)
    summary_text = summary.get_text(" ", strip=True) if summary else ""
    for token in media:
        summary_text = summary_text.replace(token, "")
    return {
        "title": text_of("header.title h1"),
        "source": source,
        "page_pub": pub,
        "summary": summary_text,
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
def main() -> int:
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
    args = ap.parse_args()

    try:
        set_source(os.environ.get("SOURCE_DOMAIN", ""))
    except ValueError as e:
        error(str(e))
        return 1
    if args.image_proxy == "none":
        args.image_proxy = ""
    if args.image_proxy and not (args.image_proxy.startswith("https://") and "{url}" in args.image_proxy):
        error("--image-proxy must start with https:// and contain {url}")
        return 1
    base_url = None
    if args.site_url:  # lowercase the host so local and CI builds match byte for byte
        p = urllib.parse.urlsplit(args.site_url.rstrip("/") + "/")
        base_url = urllib.parse.urlunsplit((p.scheme, p.netloc.lower(), p.path, "", ""))
    previous = args.previous or (base_url + "all.xml" if base_url else None)
    args.out.mkdir(parents=True, exist_ok=True)

    # Fatal on either input: nothing is written, the live feed stays as it is.
    try:
        known, previous_raw = load_previous(previous)
    except Exception as e:  # noqa: BLE001
        error(f"cannot read the previously published feed: {type(e).__name__}: {e}")
        return 1
    try:
        source_items = read_source_feed()
    except Exception as e:  # noqa: BLE001
        error(f"cannot read the source feed: {type(e).__name__}: {e}")
        return 1
    log(f"previous feed: {len(known)} items; source feed: {len(source_items)} items")

    fetched = failed = 0
    for src in source_items:
        if src["id"] in known:
            continue
        if fetched >= args.max_fetch:
            break
        fetched += 1
        time.sleep(REQUEST_DELAY)
        try:
            art = extract_article(fetch(src["url"]), src["url"], args.image_proxy)
            known[src["id"]] = {
                "id": src["id"], "section": src["section"], "url": src["url"],
                "title": src["title"] or art["title"],
                "pub": src["pub"] or art["page_pub"] or time.time(),
                "source": art["source"], "summary": art["summary"], "content": art["content"],
            }
        except Exception as e:  # noqa: BLE001 - one bad article must not break the run
            failed += 1
            age_h = (time.time() - (src["pub"] or time.time())) / 3600
            if age_h < FALLBACK_AFTER_HOURS:
                warn(f"article {src['id']}: {type(e).__name__}: {e}; will retry next run")
                continue
            warn(f"article {src['id']}: {type(e).__name__}: {e}; publishing summary instead")
            known[src["id"]] = {
                "id": src["id"], "section": src["section"], "url": src["url"],
                "title": src["title"], "pub": src["pub"] or time.time(), "source": "",
                "summary": BeautifulSoup(src["rss_summary"], "html.parser").get_text(" ", strip=True),
                "content": SANITIZER.clean(src["rss_summary"]),
            }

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
    if fetched >= 3 and failed == fetched:
        error("every article fetch failed this run (blocked?)")
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())

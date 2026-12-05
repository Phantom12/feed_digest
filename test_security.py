"""Offline checks: hostile HTML cannot survive into the feed, and the published
feed round-trips as state.

Run:  .venv/bin/python test_security.py
"""

import contextlib
import email.utils
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import urllib.error
import xml.etree.ElementTree as ET
from html import escape, unescape
from pathlib import Path

import build as m

m.set_source("example.com")
ARTICLE = "https://www.example.com/articles/tech/9.htm"
PROXY_PREFIX, PROXY_SUFFIX = m.DEFAULT_IMAGE_PROXY.split("{url}")
# What a proxied image address must look like, written out independently of build.py.
PROXIED_SRC = re.compile(re.escape(PROXY_PREFIX) + r"[A-Za-z0-9%._~-]+" + re.escape(PROXY_SUFFIX))


@contextlib.contextmanager
def patched(**attrs):
    """Temporarily replace attributes of the build module."""
    saved = {k: getattr(m, k) for k in attrs}
    for k, v in attrs.items():
        setattr(m, k, v)
    try:
        yield
    finally:
        for k, v in saved.items():
            setattr(m, k, v)


@contextlib.contextmanager
def image_proxy(template):
    with patched(IMG_SRC_RE=m.IMG_SRC_RE):
        m.set_image_proxy(template)
        yield


def raises(exc, fn, *args, **kwargs):
    try:
        fn(*args, **kwargs)
    except exc as e:
        return e
    raise AssertionError(f"expected {exc} from {fn.__name__}{args}")

PAYLOADS = [
    '<script>alert(1)</script>',
    '<img src="x" onerror="alert(1)">',
    '<img src="javascript:alert(1)">',
    '<a href="javascript:alert(1)">x</a>',
    '<a href="  JaVaScRiPt:alert(1)">x</a>',
    '<a href="data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==">x</a>',
    '<a href="vbscript:msgbox(1)">x</a>',
    '<iframe src="https://evil.example/"></iframe>',
    '<object data="https://evil.example/x.swf"></object>',
    '<embed src="https://evil.example/x.swf">',
    '<svg onload="alert(1)"><script>alert(1)</script></svg>',
    '<math><mtext><img src=x onerror=alert(1)></mtext></math>',
    '<form action="https://evil.example/"><input name="pw"></form>',
    '<div style="background:url(javascript:alert(1))">x</div>',
    '<p style="position:fixed;top:0;left:0;width:100%;height:100%">overlay</p>',
    '<meta http-equiv="refresh" content="0;url=https://evil.example/">',
    '<link rel="stylesheet" href="https://evil.example/x.css">',
    '<base href="https://evil.example/">',
    '<img src="https://ok.example/a.jpg" width="100" height="100%;x">',
    '<noscript><p title="</noscript><img src=x onerror=alert(1)>"></noscript>',
    '<!--<img src=x onerror=alert(1)>-->',
    '<a href="/relative">relative</a>',
    ']]></content:encoded><script>alert(1)</script>',
]

FORBIDDEN = [
    "<script", "onerror", "onload", "javascript:", "vbscript:", "data:text",
    "<iframe", "<object", "<embed", "<svg", "<math", "<form", "<input", "style=",
    "<meta", "<link", "<base", 'height="100%', "<video", "<audio",
]


def test_sanitizer():
    for p in PAYLOADS:
        out = m.SANITIZER.clean(p).lower()
        for bad in FORBIDDEN:
            assert bad not in out, f"{bad!r} survived in {out!r} (from {p!r})"
    assert 'href="/relative"' not in m.SANITIZER.clean('<a href="/relative">r</a>')
    with image_proxy(""):  # no proxy: any http(s) image
        ok = m.SANITIZER.clean('<p><a href="https://a.example/">a</a><img src="https://a.example/i.png" alt="i"></p>')
    assert 'href="https://a.example/"' in ok and 'src="https://a.example/i.png"' in ok
    # With a proxy, an image that doesn't go through it loses its src.
    assert "a.example" not in m.SANITIZER.clean('<img src="https://a.example/i.png">')
    proxied = escape(m.image_url("https://a.example/i.png", m.DEFAULT_IMAGE_PROXY))
    assert f'src="{proxied}"' in m.SANITIZER.clean(f'<img src="{proxied}">')


def test_feed_is_well_formed_with_hostile_text():
    item = {
        "id": "1", "section": "tech", "url": ARTICLE,
        "title": "a]]>b<script>\x00\x1f", "pub": 0, "source": "x&y",
        "summary": "s", "content": m.SANITIZER.clean("".join(PAYLOADS)),
    }
    xml = m.build_feed([item], title="t", link="https://x.example/", self_url=None)
    root = ET.fromstring(xml)  # raises if malformed
    assert root.find("./channel/item/title").text == "a]]>b<script>"


HOSTILE_PAGE = """<html><body><header class="title"><h1>T</h1><div class="meta">
<span>2026年12月04日 05:23</span><span class="source">稿源：<span>S</span></span></div></header>
<div class="article-summary"><div class="topic"><img src="https://img.example.com/t.png"></div>
<p onclick="x()">lead</p></div>
<div id="artibody"><script>alert(1)</script>
<p><img src="//img.example.com/a.jpg" onerror="alert(1)"></p>
<p><img src="javascript:alert(1)"><img src="data:image/png;base64,AAAA"></p>
<p><iframe src="//www.youtube.com/embed/abcDEF12345" onload="alert(1)" sandbox="allow-top-navigation"></iframe></p>
<iframe src="https://www.youtube.com.evil.example/embed/abcDEF12345"></iframe>
<iframe src="javascript:alert(1)"></iframe>
<iframe src="https://platform.twitter.com/embed/Tweet.html?dnt=true&amp;id=123456789&amp;lang=en"></iframe>
<video autoplay onplay="x()"><source src="https://v.example.com/clip.mp4"></video>
<video src="https://v.example.com/live/index.m3u8"></video>
<audio src="https://a.example.com/pod.mp3" autoplay controls></audio>
<object data="https://o.example.com/x.swf"></object>
<object data="data:text/html,&lt;script&gt;alert(1)&lt;/script&gt;"></object>
<p><a href="/articles/tech/1.htm" onmouseover="x()">rel</a></p>
<div style="position:fixed">x</div></div></body></html>"""

YT_IFRAME = ('<iframe src="https://www.youtube.com/embed/abcDEF12345" width="640" height="360" '
             'title="视频（YouTube）" loading="lazy" referrerpolicy="strict-origin-when-cross-origin" '
             f'sandbox="{m.IFRAME_SANDBOX}" allowfullscreen=""></iframe>')


def test_extract_hostile_page():
    proxy = "https://wsrv.nl/?url={url}&w=1600"
    with image_proxy(proxy):  # main() configures the sanitiser with the same template
        art = m.extract_article(HOSTILE_PAGE.encode(), ARTICLE, proxy)
    c = art["content"]
    allowed_here = {"<iframe"}  # exactly one, rebuilt by us (checked below)
    for bad in [b for b in FORBIDDEN if b not in allowed_here] + ["onclick", "onmouseover", "t.png",
                                                                 "autoplay", "allow-top-navigation"]:
        assert bad not in c.lower(), f"{bad!r} survived: {c}"
    assert 'src="https://wsrv.nl/?url=https%3A%2F%2Fimg.example.com%2Fa.jpg&amp;w=1600"' in c, c
    assert c.count("<img") == 1, c  # javascript:/data: images dropped
    # Players: YouTube rebuilt from its ID; the look-alike host and javascript: are not embedded.
    assert c.count("<iframe") == 1 and YT_IFRAME in c, c
    assert '<a href="https://www.youtube.com/watch?v=abcDEF12345" rel="noopener noreferrer nofollow">▶ 视频（YouTube）</a>' in c
    assert "▶ 嵌入内容（www.youtube.com.evil.example）" in c
    assert '<a href="https://x.com/i/status/123456789" rel="noopener noreferrer nofollow">▶ X 帖子</a>' in c
    # Files from arbitrary hosts are linked, never embedded.
    assert '<a href="https://v.example.com/clip.mp4" rel="noopener noreferrer nofollow">▶ 视频</a>' in c
    assert '<a href="https://v.example.com/live/index.m3u8" rel="noopener noreferrer nofollow">▶ 视频</a>' in c
    assert '<a href="https://a.example.com/pod.mp3" rel="noopener noreferrer nofollow">▶ 音频</a>' in c
    assert '<a href="https://o.example.com/x.swf" rel="noopener noreferrer nofollow">▶ 嵌入内容（o.example.com）</a>' in c
    assert "data:" not in c and "<object" not in c
    assert "MEDIA" not in c  # every placeholder was replaced
    assert 'href="https://www.example.com/articles/tech/1.htm"' in c
    assert art["source"] == "S" and art["title"] == "T"
    # Hotlink mode keeps the original URL.
    with image_proxy(""):
        art2 = m.extract_article(HOSTILE_PAGE.encode(), ARTICLE, "")
    assert 'src="https://img.example.com/a.jpg"' in art2["content"]


def test_previous_feed_round_trips():
    """The published feed is the only state: reading it back and rebuilding must
    give byte-identical output, or every run would redeploy."""
    art = m.extract_article(HOSTILE_PAGE.encode(), ARTICLE, m.DEFAULT_IMAGE_PROXY)
    items = [
        {"id": "9", "section": "tech", "url": ARTICLE, "title": m.plain_title("标题 & <x>"), "pub": int(time.time()),
         "source": art["source"], "summary": escape("a & <b>", quote=False), "content": art["content"]},
        {"id": "7", "section": "science", "url": "https://www.example.com/articles/science/7.htm",
         "title": "t2", "pub": int(time.time()) - 60, "source": "", "summary": "", "content": "<p>x</p>"},
    ]
    first = m.build_feed(items, title="t", link="https://x.example/", self_url="https://s.example/all.xml")
    m.log = m.warn = lambda msg: None  # expected messages; keep CI annotations clean
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "all.xml"
        path.write_bytes(first)
        known, raw = m.load_previous(str(path))
        assert raw == first
        assert set(known) == {"9", "7"} and known["9"]["section"] == "tech"
        again = sorted(known.values(), key=lambda v: (v["pub"], v["id"]), reverse=True)
        second = m.build_feed(again, title="t", link="https://x.example/", self_url="https://s.example/all.xml")
        assert first == second, "feed does not round-trip"
        assert known["9"]["summary"] == "a &amp; &lt;b&gt;"  # escaped once, not again on reload
        # A readable previous feed is used even when a fresh start is allowed.
        assert m.load_previous(str(path), fresh=True)[1] == first


def test_sanitizer_is_deterministic_across_processes():
    import subprocess
    import sys
    code = ("import build as m; m.set_source('example.com'); "
            "print(m.extract_article(open(0, 'rb').read(), 'https://www.example.com/articles/tech/9.htm', "
            "m.DEFAULT_IMAGE_PROXY)['content'])")
    outs = {subprocess.run([sys.executable, "-c", code], input=HOSTILE_PAGE.encode(), capture_output=True,
                           check=True, cwd=Path(__file__).parent).stdout for _ in range(6)}
    assert len(outs) == 1, "sanitised output differs between processes"
    assert b'loading="lazy" referrerpolicy="no-referrer"' in outs.pop()


def test_output_sanitizer_rejects_foreign_players():
    O = m.OUTPUT_SANITIZER.clean
    for hostile in [
        '<iframe src="https://evil.example/x" onload="alert(1)"></iframe>',
        '<iframe src="https://www.youtube.com/embed/abcDEF12345?autoplay=1"></iframe>',
        '<iframe src="https://www.youtube.com/embed/abcDEF12345" sandbox="allow-top-navigation"></iframe>',
        '<iframe srcdoc="<script>alert(1)</script>"></iframe>',
        '<video src="javascript:alert(1)" autoplay onplay="x()"></video>',
    ]:
        out = O(hostile).lower()
        for bad in ["evil", "autoplay", "onload", "onplay", "javascript:", "srcdoc", "<script",
                    "allow-top-navigation", "<video"]:
            assert bad not in out, f"{bad!r} survived: {out}"
    # Our own players pass through unchanged (apart from rel on links).
    assert YT_IFRAME in O(m.media_html("https://www.youtube.com/embed/abcDEF12345"))


def test_classify_media():
    c = m.classify_media
    assert c("https://youtu.be/abcDEF12345")["iframe"] == "https://www.youtube.com/embed/abcDEF12345"
    assert c("https://www.youtube-nocookie.com/embed/abcDEF12345")["link"] == "https://www.youtube.com/watch?v=abcDEF12345"
    assert c("https://player.vimeo.com/video/123")["iframe"] == "https://player.vimeo.com/video/123"
    assert c("https://player.bilibili.com/player.html?bvid=BV13RkqzJELJ&page=1")["iframe"] == \
        "https://player.bilibili.com/player.html?bvid=BV13RkqzJELJ&autoplay=0"
    assert "iframe" not in c("https://www.youtube.com/embed/short")  # bad ID: link only
    assert "iframe" not in c("https://youtube.com.evil.example/embed/abcDEF12345")
    assert c("https://platform.twitter.com/embed/Tweet.html?id=42")["link"] == "https://x.com/i/status/42"
    # Unknown sources: labelled link only, never a player.
    for src, tag, label in [
        ("https://cdn.example.com/a.MP4?x=1", "iframe", "视频"),
        ("https://cdn.example.com/live.m3u8", "video", "视频"),
        ("https://cdn.example.com/pod.mp3", "iframe", "音频"),
        ("https://cdn.example.com/play?id=1", "audio", "音频"),
        ("https://x.example/y", "object", "嵌入内容（x.example）"),
    ]:
        d = c(src, tag)
        assert d == {"label": label, "link": src}, (src, tag, d)
    assert c("javascript:alert(1)") is None and c("data:text/html,x") is None
    for d in (c("https://youtu.be/abcDEF12345"), c("https://player.vimeo.com/video/9"),
              c("https://player.bilibili.com/player.html?bvid=BV13RkqzJELJ")):
        assert m.EMBED_SRC_RE.match(d["iframe"]), d


def test_fetch_retries_only_transient_errors_and_falls_back():
    import http.client
    import urllib.error
    calls = []
    saved = m._fetch_once, m.RETRY_DELAYS, m.warn
    m.RETRY_DELAYS, m.warn = (0, 0), (lambda msg: None)

    def expect_raise(exc):
        try:
            m.fetch("https://a.example/")
        except exc:
            return
        raise AssertionError(f"expected {exc.__name__}")

    try:
        def flaky(url, max_bytes):
            calls.append(url)
            if len(calls) < 3:
                raise http.client.RemoteDisconnected("closed")
            return b"ok"
        m._fetch_once = flaky
        assert m.fetch("https://a.example/") == b"ok" and len(calls) == 3

        for exc, tries in [(ConnectionResetError(), 3),                                   # gives up after 3
                           (socket.gaierror(socket.EAI_AGAIN, "dns"), 3),                 # DNS retried
                           (TimeoutError("request took too long"), 3),                    # deadline retried
                           (urllib.error.HTTPError("u", 503, "busy", {}, None), 3),       # 5xx retried
                           (urllib.error.HTTPError("u", 404, "missing", {}, None), 1),    # 404 not retried
                           (ValueError("refusing non-public address"), 1)]:               # refusals not retried
            calls.clear()

            def failing(url, max_bytes, exc=exc):
                calls.append(url)
                raise exc
            m._fetch_once = failing
            expect_raise(type(exc))
            assert len(calls) == tries, (exc, calls)

        calls.clear()

        def first_address_down(url, max_bytes):
            calls.append(url)
            if url == m.SOURCE_FEEDS[0]:
                raise http.client.RemoteDisconnected("closed")
            return (b"<rss><channel><item><title>t</title>"
                    b"<link>https://www.example.com/articles/tech/5.htm</link></item></channel></rss>")
        m._fetch_once = first_address_down
        assert [i["id"] for i in m.read_source_feed()] == ["5"]
        assert calls == [m.SOURCE_FEEDS[0]] * 3 + [m.SOURCE_FEEDS[1]], calls

        # Any failure of the first address, not only network errors, tries the second.
        good = (b"<rss><channel><item><title>t</title>"
                b"<link>https://www.example.com/articles/tech/6.htm</link></item></channel></rss>")
        for first in [urllib.error.HTTPError("u", 403, "forbidden", {}, None),
                      socket.gaierror(socket.EAI_NONAME, "dns"),
                      b"<html><body>maintenance</body></html>",                      # not a feed
                      b"<html><body><p>broken",                                      # not XML
                      b"<rss><channel><item><link>https://elsewhere.example/1</link></item></channel></rss>"]:
            calls.clear()

            def first_bad(url, max_bytes, first=first):
                calls.append(url)
                if url != m.SOURCE_FEEDS[0]:
                    return good
                if isinstance(first, Exception):
                    raise first
                return first
            m._fetch_once = first_bad
            assert [i["id"] for i in m.read_source_feed()] == ["6"], first
            assert calls[-1] == m.SOURCE_FEEDS[1], (first, calls)
        # Both addresses failing is fatal.
        m._fetch_once = lambda url, max_bytes: b"<rss><channel></channel></rss>"
        raises(ValueError, m.read_source_feed)
    finally:
        m._fetch_once, m.RETRY_DELAYS, m.warn = saved


def test_source_domain_validation():
    for bad in ["", "localhost", "example.com/x", "https://example.com", "a b.com"]:
        try:
            m.set_source(bad)
        except ValueError:
            continue
        raise AssertionError(f"accepted bad domain {bad!r}")
    m.set_source("example.com")


def test_url_guard():
    for bad in ["file:///etc/passwd", "http://127.0.0.1/", "http://169.254.169.254/latest/",
                "http://10.0.0.1/", "http://[::1]/", "ftp://example.com/x"]:
        try:
            m._check_public_url(bad)
        except ValueError:
            continue
        raise AssertionError(f"URL guard allowed {bad}")


# --------------------------------------------------------------------------- #
# Whole runs of main() with the network replaced
# --------------------------------------------------------------------------- #
EMPTY_FEED = b"<rss><channel></channel></rss>"


def source_feed(n, age_hours=0.0, title="t{i}", summary="&lt;p&gt;summary {i}&lt;/p&gt;", first=1):
    """A source feed with items first..first+n-1 (title/summary are XML text)."""
    pub = email.utils.formatdate(time.time() - age_hours * 3600, usegmt=True)
    return ("<rss><channel>" + "".join(
        f"<item><title>{title.format(i=i)}</title>"
        f"<link>https://www.example.com/articles/tech/{i}.htm</link>"
        f"<pubDate>{pub}</pubDate><description>{summary.format(i=i)}</description></item>"
        for i in range(first, first + n)) + "</channel></rss>").encode()


def join_feeds(*feeds):
    return b"<rss><channel>" + b"".join(f.split(b"<channel>")[1].split(b"</channel>")[0] for f in feeds) + \
        b"</channel></rss>"


def article_page(summary="<p>lead</p>", body="<p>body</p>"):
    return (f'<html><body><header class="title"><h1>T</h1></header>'
            f'<div class="article-summary">{summary}</div><div id="artibody">{body}</div></body></html>').encode()


def run_main(args, fake_fetch, previous=EMPTY_FEED, clock=None):
    """Run build.main() in a temp dir. Returns (exit code, GitHub outputs, files, messages)."""
    msgs = []
    with tempfile.TemporaryDirectory() as d, patched(
            fetch=fake_fetch, REQUEST_DELAY=0, log=msgs.append, warn=msgs.append, error=msgs.append,
            IMG_SRC_RE=m.IMG_SRC_RE, _clock=clock or m._clock):
        d = Path(d)
        if previous is not None:
            (d / "prev.xml").write_bytes(previous)
        env = {"SOURCE_DOMAIN": "example.com", "GITHUB_OUTPUT": str(d / "gh_output")}
        saved_env = {k: os.environ.get(k) for k in [*env, "SITE_URL", "IMAGE_PROXY"]}
        saved_argv = sys.argv
        os.environ.update(env)
        os.environ.pop("SITE_URL", None)
        os.environ.pop("IMAGE_PROXY", None)
        sys.argv = ["build.py", "--out", str(d / "out"), "--previous", str(d / "prev.xml"), *args]
        try:
            rc = m.main()
        finally:
            sys.argv = saved_argv
            for k, v in saved_env.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
        out = d / "gh_output"
        outputs = dict(line.split("=", 1) for line in out.read_text().splitlines()) if out.exists() else {}
        files = {f.name: f.read_bytes() for f in (d / "out").glob("*.xml")}
    return rc, outputs, files, msgs


def items_of(xml):
    return ET.fromstring(xml).findall("./channel/item")


def test_description_and_title_are_plain_text():
    """<description> and <title> are read as HTML by some readers: text from the
    source (entities already decoded) must not turn into markup."""
    page = article_page(summary="<p>Use &lt;img src=x onerror=alert(1)&gt; &amp; co</p>")
    art = m.extract_article(page, ARTICLE, m.DEFAULT_IMAGE_PROXY)
    assert art["summary"] == "Use &lt;img src=x onerror=alert(1)&gt; &amp; co", art["summary"]
    assert m.plain_title("a <b> c") == "a ＜b＞ c" == m.plain_title(m.plain_title("a <b> c"))

    # Article path (items 1-2) and the 6-hour summary fallback (item 3), through main().
    # The source summary is HTML whose text is "&lt;img ...&gt;", i.e. "<img ...>" once decoded.
    summary = escape("<p>&lt;img src=x onerror=alert(1)&gt;</p>")
    feed = join_feeds(source_feed(2, title="&lt;script&gt;t{i}", summary=summary),
                      source_feed(1, age_hours=8, title="&lt;b&gt;old", summary=summary, first=3))

    def fake(url, max_bytes=0):
        if url.endswith("/3.htm"):
            raise urllib.error.HTTPError(url, 403, "Forbidden", {}, None)
        if "/articles/" in url:
            return page
        return feed
    rc, outputs, files, _ = run_main([], fake)
    assert rc == 0 and len(items_of(files["all.xml"])) == 3
    for it in items_of(files["all.xml"]):
        desc, title = it.findtext("description"), it.findtext("title")
        assert desc.startswith("Use &lt;img src=x onerror") or desc == "&lt;img src=x onerror=alert(1)&gt;", desc
        assert "<" not in title and ">" not in title and title.startswith("＜"), title
    # Reading the feed back does not escape again: byte-identical rebuild.
    rc2, outputs2, files2, _ = run_main(["--max-fetch", "0"], fake, previous=files["all.xml"])
    assert rc2 == 0 and outputs2["changed"] == "false" and files2 == files


DIFFERENTIALS = [  # parsed differently by BeautifulSoup and by nh3 (html5ever)
    '<image src="{src}">',
    '<!--> <img src="{src}"> -->',
    '<!---> <img src="{src}"> -->',
    '<![CDATA[ a > <img src="{src}"> ]]>',
]
IMAGE_BYPASSES = [d.format(src="https://t.example/p.gif") for d in DIFFERENTIALS]
# Start with the proxy prefix, but wsrv.nl redirects to default= when the fetch fails.
WSRV_DEFAULTS = [
    "https://wsrv.nl/?url=https%3A%2F%2Fx.invalid%2F&amp;default=https://evil.example/p.gif",
    "https://wsrv.nl/?url=https%3A%2F%2Fx.invalid%2F&amp;w=1600&amp;we&amp;n=-1&amp;default=https://evil.example/p.gif",
]


def test_images_only_through_proxy():
    frags = IMAGE_BYPASSES + [d.format(src=w) for d in DIFFERENTIALS for w in WSRV_DEFAULTS] + [
        '<p><img src="https://t.example/ok.png"></p>'] + [f'<p><img src="{w}"></p>' for w in WSRV_DEFAULTS]
    for frag in frags:
        page = article_page(body=f"<p>x</p>{frag}<p>y</p>")
        art = m.extract_article(page, ARTICLE, m.DEFAULT_IMAGE_PROXY)
        for img in re.findall(r"<img\b[^>]*>", art["content"]):
            src = re.search(r'\ssrc="([^"]*)"', img)
            assert src is None or PROXIED_SRC.fullmatch(unescape(src.group(1))), (frag, img)
        assert "https://t.example" not in art["content"].replace(PROXY_PREFIX + "https%3A", ""), (frag, art)
        assert "default=" not in unescape(art["content"]), (frag, art)
    # The check accepts exactly what image_url() produces, for awkward URLs too.
    for u in ["https://t.example/a b.png?x=1&y=é#f", "https://t.example/%41~_.-/"]:
        src = m.image_url(u, m.DEFAULT_IMAGE_PROXY)
        assert m.IMG_SRC_RE.fullmatch(src) and PROXIED_SRC.fullmatch(src), src
        assert f'src="{escape(src)}"' in m.SANITIZER.clean(f'<img src="{escape(src)}">')
    # The ordinary case is proxied, not dropped.
    art = m.extract_article(article_page(body='<p><img src="https://t.example/ok.png"></p>'), ARTICLE,
                            m.DEFAULT_IMAGE_PROXY)
    assert f'src="{PROXY_PREFIX}https%3A%2F%2Ft.example%2Fok.png' in art["content"], art
    # A previously published image that doesn't use the current proxy is dropped on reload.
    assert "t.example" not in m.OUTPUT_SANITIZER.clean('<img src="https://t.example/p.gif">')
    # Proxy "none": images are hotlinked and still work.
    with image_proxy(""):
        for frag in IMAGE_BYPASSES:
            art = m.extract_article(article_page(body=frag), ARTICLE, "")
            assert 'src="https://t.example/p.gif"' in art["content"], (frag, art)
    # Proxy templates must name a complete host before {url}.
    for bad in ["https://wsrv.nl{url}", "http://wsrv.nl/?url={url}", "https://wsrv.nl/", "https://{url}",
                "https://wsrv.nl/?url={url}&x={url}"]:
        rc, _, files, msgs = run_main(["--image-proxy", bad], lambda url, max_bytes=0: source_feed(1))
        assert rc == 1 and not files, (bad, msgs)


def test_nested_and_lazy_media():
    cases = {
        '<object><param name="movie" value="https://www.youtube.com/v/abcDEF12345">'
        '<embed src="https://www.youtube.com/v/abcDEF12345"></object>': "▶ 嵌入内容（www.youtube.com）",
        '<object data="https://o.example/a.swf"><embed src="https://o.example/a.swf"></object>':
            "▶ 嵌入内容（o.example）",
        '<video><iframe src="https://www.youtube.com/embed/abcDEF12345"></iframe></video>': YT_IFRAME,
        '<iframe data-src="https://www.youtube.com/embed/abcDEF12345"></iframe>': YT_IFRAME,
    }
    for frag, expected in cases.items():
        c = m.extract_article(article_page(body=f"<p>before</p>{frag}<p>after</p>"), ARTICLE, "")["content"]
        assert expected in c and c.count("▶") == 1 and "MEDIA" not in c, (frag, c)


def test_many_embeds_keep_their_order():
    ids = ["abcDEF%05d" % i for i in range(12)]
    frames = "".join(f'<p><iframe src="https://www.youtube.com/embed/{v}"></iframe></p>' for v in ids)
    c = m.extract_article(article_page(body=frames), ARTICLE, "")["content"]
    assert re.findall(r'embed/(abcDEF\d{5})"', c) == ids, c
    assert "MEDIA" not in c and not re.search(r"</a></p>\d", c), c


def test_time_budget_stops_new_fetches():
    now = [0.0]

    def fake(url, max_bytes=0):
        if "/articles/" in url:
            now[0] += 300  # every article takes 5 minutes
            return article_page()
        return source_feed(6)
    rc, outputs, files, msgs = run_main(["--time-budget", "12"], fake, clock=lambda: now[0])
    assert rc == 0 and outputs["changed"] == "true"
    assert len(items_of(files["all.xml"])) == 3, msgs  # started at 0, 5 and 10 minutes
    assert any("3 new articles left" in msg for msg in msgs), msgs


@contextlib.contextmanager
def local_server(handler):
    """A loopback HTTP server that runs handler(conn) for every connection."""
    srv = socket.create_server(("127.0.0.1", 0))

    def serve():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            threading.Thread(target=lambda: handler(conn), daemon=True).start()
    threading.Thread(target=serve, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{srv.getsockname()[1]}/"
    finally:
        srv.close()


def drip(conn, head, body_drip):
    try:
        conn.recv(65536)
        conn.sendall(head)
        for _ in range(100):
            time.sleep(0.2)
            conn.sendall(body_drip)
    except OSError:
        pass
    finally:
        conn.close()


def test_request_deadline_is_total():
    """A server trickling data must not hold a request beyond REQUEST_TIMEOUT,
    whether it trickles the body or the headers."""
    slow_body = lambda c: drip(c, b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n", b"x")
    slow_headers = lambda c: drip(c, b"HTTP/1.1 200 OK\r\n", b"X")
    with patched(REQUEST_TIMEOUT=1, SOCKET_TIMEOUT=5, RETRY_DELAYS=(), _check_public_url=lambda url: None):
        for handler in (slow_body, slow_headers):
            with local_server(handler) as url:
                t = time.monotonic()
                e = raises(TimeoutError, m.fetch, url)
                assert time.monotonic() - t < 3 and m.is_transient(e), handler
        # Normal responses still work through the chunked reader.
        ok = lambda c: (c.recv(65536), c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"), c.close())
        with local_server(ok) as url:
            assert m.fetch(url) == b"hello"
        big = lambda c: (c.recv(65536), c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\nhello world"),
                         c.close())
        with local_server(big) as url:
            raises(ValueError, m.fetch, url, 5)


def test_all_fetches_failing_still_publishes_and_alerts():
    def fake(url, max_bytes=0):
        if "/articles/" in url:
            raise urllib.error.HTTPError(url, 403, "Forbidden", {}, None)  # e.g. runner IPs blocked
        return source_feed(4, age_hours=8)  # past the 6-hour summary fallback
    rc, outputs, files, msgs = run_main([], fake)
    assert rc == 0 and outputs == {"changed": "true", "fetch_alert": "true"}, (rc, outputs)
    assert len(items_of(files["all.xml"])) == 4
    assert any("every article fetch failed" in msg for msg in msgs)
    # A normal run reports no alert.
    rc, outputs, files, _ = run_main([], lambda url, max_bytes=0:
                                     article_page() if "/articles/" in url else source_feed(4))
    assert rc == 0 and outputs == {"changed": "true", "fetch_alert": "false"}, outputs


def ids_of(xml):
    return sorted(int(it.findtext("link").rsplit("/", 1)[1][:-4]) for it in items_of(xml))


def test_slow_block_still_publishes_old_summaries():
    """Slow failures use up the time budget on the newest items. In that failure
    mode the older items still get their summaries; in a normal run that merely
    ran out of time, unreached items are left for a later full fetch."""
    young = source_feed(6, age_hours=1)                   # items 1-6, newest, tried first
    old = source_feed(6, age_hours=9, first=7)            # items 7-12, past the 6-hour fallback
    feed = join_feeds(young, old)
    now = [0.0]

    def slow_failure(url, max_bytes=0):
        if "/articles/" in url:
            now[0] += 193  # 3 attempts x 60 s + 13 s of retry delays
            raise TimeoutError("request took too long")
        return feed
    rc, outputs, files, msgs = run_main([], slow_failure, clock=lambda: now[0])
    assert rc == 0 and outputs["fetch_alert"] == "true", outputs
    assert ids_of(files["all.xml"]) == list(range(7, 13)), (ids_of(files["all.xml"]), msgs)

    now[0] = 0.0

    def slow_success(url, max_bytes=0):
        if "/articles/" in url:
            now[0] += 300
            return article_page()
        return feed
    rc, outputs, files, msgs = run_main([], slow_success, clock=lambda: now[0])
    assert rc == 0 and outputs["fetch_alert"] == "false", outputs
    # Old items are tried first and fetched in full; 10-12 (not reached) are left
    # for a later run, not summarised.
    assert ids_of(files["all.xml"]) == [7, 8, 9], (ids_of(files["all.xml"]), msgs)
    assert all("summary" not in it.findtext("description") for it in items_of(files["all.xml"]))


def test_old_items_are_tried_first():
    young = source_feed(6, age_hours=1)                   # items 1-6
    old = source_feed(3, age_hours=9, first=7)            # items 7-9, past the 6-hour fallback
    feed = join_feeds(young, old)
    now, order = [0.0], []

    def partial_block(url, max_bytes=0):                  # 2 and 8 work, the rest time out slowly
        if "/articles/" not in url:
            return feed
        i = int(url.rsplit("/", 1)[1][:-4])
        order.append(i)
        if i in (2, 8):
            return article_page(summary=f"<p>full {i}</p>")
        now[0] += 193
        raise TimeoutError("request took too long")
    rc, outputs, files, msgs = run_main([], partial_block, clock=lambda: now[0])
    assert rc == 0 and outputs["fetch_alert"] == "false", outputs  # not the all-failed mode
    assert order[:3] == [7, 8, 9], order
    published = {int(it.findtext("link").rsplit("/", 1)[1][:-4]): it.findtext("description")
                 for it in items_of(files["all.xml"])}
    assert {7, 8, 9} <= set(published), (published, msgs)
    assert published[8] == "full 8" and published[7] == "summary 7" and published[9] == "summary 9", published
    # Output is still ordered by publication time, newest first.
    pubs = [email.utils.parsedate_to_datetime(it.findtext("pubDate")) for it in items_of(files["all.xml"])]
    assert pubs == sorted(pubs, reverse=True), pubs

    # A normal run (nothing overdue) keeps the source order, newest first.
    order.clear()
    rc, _, files, _ = run_main([], lambda url, max_bytes=0: (order.append(url) or article_page())
                               if "/articles/" in url else young)
    assert rc == 0 and [int(u.rsplit("/", 1)[1][:-4]) for u in order] == [1, 2, 3, 4, 5, 6], order


def test_previous_feed_problems_abort_unless_fresh():
    with tempfile.TemporaryDirectory() as d, patched(warn=lambda msg: None):
        path = Path(d) / "all.xml"
        bad_files = [
            b'<!DOCTYPE x [<!ENTITY a "b">]><rss/>',
            b"<rss><channel><item>",                                     # not well-formed
            b"<html><body>Service unavailable</body></html>",           # well-formed, not RSS
            b"<rss><item/></rss>",                                       # no channel
        ]
        for content in bad_files:
            path.write_bytes(content)
            raises((ValueError, ET.ParseError), m.load_previous, str(path))
            assert m.load_previous(str(path), fresh=True) == ({}, None)
        raises(FileNotFoundError, m.load_previous, str(Path(d) / "missing.xml"))
        assert m.load_previous(str(Path(d) / "missing.xml"), fresh=True) == ({}, None)
        raises(ValueError, m.load_previous, None)
        assert m.load_previous(None, fresh=True) == ({}, None)
        # Only https:// counts as a URL; http:// is refused, not read as a file path.
        calls = []
        with patched(fetch=lambda url, max_bytes=0: calls.append(url) or b""):
            raises(ValueError, m.load_previous, "http://feeds.example.org/all.xml")
            assert not calls
        def failing_with(exc):
            def fake(url, max_bytes=0):
                raise exc
            return fake
        with patched(fetch=failing_with(urllib.error.HTTPError("u", 404, "Not Found", {}, None))):
            raises(urllib.error.HTTPError, m.load_previous, "https://s.example/all.xml")
            assert m.load_previous("https://s.example/all.xml", fresh=True) == ({}, None)
        # --fresh is for a feed that doesn't exist or can't be used, not for network trouble.
        for exc in [ConnectionResetError(), TimeoutError("request took too long"),
                    socket.gaierror(socket.EAI_AGAIN, "dns"), urllib.error.URLError("down"),
                    urllib.error.HTTPError("u", 503, "busy", {}, None),
                    urllib.error.HTTPError("u", 403, "forbidden", {}, None),
                    ValueError("refusing non-public address")]:
            with patched(fetch=failing_with(exc)):
                raises(type(exc), m.load_previous, "https://s.example/all.xml", fresh=True)
        raises(ValueError, m.load_previous, "http://feeds.example.org/all.xml", fresh=True)

    # Through main(): nothing is written without --fresh; with it the run publishes.
    fake = lambda url, max_bytes=0: article_page() if "/articles/" in url else source_feed(2)
    rc, outputs, files, msgs = run_main([], fake, previous=None)
    assert rc == 1 and not files and not outputs, msgs
    rc, outputs, files, _ = run_main(["--fresh"], fake, previous=None)
    assert rc == 0 and len(items_of(files["all.xml"])) == 2

    def previous_unreachable(url, max_bytes=0):
        if "/all.xml" in url:
            raise urllib.error.URLError("network down")
        return fake(url)
    with patched(RETRY_DELAYS=()):
        rc, outputs, files, msgs = run_main(["--fresh", "--previous", "https://s.example/all.xml"],
                                            previous_unreachable, previous=None)
    assert rc == 1 and not files and not outputs, msgs
    rc, _, files, _ = run_main(["--site-url", "http://feeds.example.org/"], fake)
    assert rc == 1 and not files


def test_parse_xml_only_accepts_utf8_without_doctype():
    bomb = ('<?xml version="1.0" encoding="UTF-16"?>'
            '<!DOCTYPE rss [<!ENTITY a "AAAAAAAAAA"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">]>'
            '<rss><channel><item><title>&b;</title>'
            '<link>https://www.example.com/articles/tech/5.htm</link></item></channel></rss>')
    plain = '<!DOCTYPE rss [<!ENTITY a "A">]><rss><channel><title>&a;</title></channel></rss>'
    for raw in [bomb.encode("utf-16"),                       # UTF-16 with BOM
                bomb.encode("utf-16-le"),                    # UTF-16 without BOM (valid UTF-8 + NULs)
                bomb.encode("utf-16-be"),
                plain.encode("utf-32"),
                ('<?xml version="1.0" encoding="ISO-8859-1"?>' + plain).encode(),
                b'<?xml version="1.0" encoding="cp037"?><rss/>',
                b'<?xml version="?>" encoding="UTF-16"?><rss/>',     # "?>" inside a quoted value
                b'<?xml version="1.0" encoding=UTF-16?><rss/>',
                plain.lower().encode(),                      # lowercase <!doctype
                b'<?xml version="1.0"?><rss>\xff</rss>']:    # not UTF-8
        raises(ValueError, m.parse_xml, raw)
    for enc in ["utf8", "UTF-8", "us-ascii"]:  # parsed as the checked UTF-8 text, whatever is declared
        doc = f'<?xml version="1.0" encoding="{enc}"?><rss><title>中文</title></rss>'.encode()
        assert m.parse_xml(doc).findtext("title") == "中文", enc
    for ok in [b"<rss/>", b"\xef\xbb\xbf<rss/>", b"<?xml version='1.0' encoding='utf-8'?>\n<rss/>",
               b'<?xml version="1.0" encoding="UTF8"?><rss/>', b'<?xml version="1.0" encoding="US-ASCII"?><rss/>',
               b'<?xml version="1.0" encoding="UTF-8" ?><rss/>', b'<?xml version="1.0"?><rss/>',
               b'<?xml-stylesheet href="s.xsl"?><rss/>']:
        assert m.parse_xml(ok).tag == "rss", ok
    with patched(fetch=lambda url, max_bytes=0: bomb.encode("utf-16"), warn=lambda msg: None):
        raises(ValueError, m.read_source_feed)



def gate_decide_code():
    """The gate job's decision script, taken from the workflow file (no YAML library)."""
    text = (Path(__file__).parent / ".github" / "workflows" / "build-feeds.yml").read_text(encoding="utf-8")
    block = re.search(r"^( +)DECIDE: \|\n((?:\1 +\S.*\n|[ \t]*\n)+)", text, re.M)
    assert block, "DECIDE block not found in the workflow"
    return textwrap.dedent(block.group(2))


def test_gate_skips_backup_only_after_a_recent_dispatched_success():
    code = gate_decide_code()
    me = 900

    def ago(minutes):
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - minutes * 60))

    def decide(body):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "runs.json"
            path.write_text(body if isinstance(body, str) else json.dumps({"workflow_runs": body}))
            p = subprocess.run([sys.executable, "-c", code, str(path)], capture_output=True, text=True,
                               env={**os.environ, "RUN_ID": str(me)})
        return p.returncode, p.stdout.strip()

    def run(i, event, conclusion, minutes):
        return {"id": i, "event": event, "conclusion": conclusion, "created_at": ago(minutes)}
    current = run(me, "schedule", None, 0)
    assert decide([current, run(1, "workflow_dispatch", "success", 10)]) == (0, "true")
    assert decide([current, run(1, "schedule", "success", 10)]) == (0, "false")       # e.g. a skipped backup
    assert decide([current, run(1, "workflow_dispatch", "failure", 10)]) == (0, "false")
    assert decide([current, run(1, "workflow_dispatch", None, 5)]) == (0, "false")    # still running
    assert decide([current, run(1, "workflow_dispatch", "success", 40)]) == (0, "false")
    assert decide([run(me, "workflow_dispatch", "success", 1)]) == (0, "false")       # only this run
    assert decide([current, run(2, "workflow_dispatch", "failure", 5),
                   run(1, "workflow_dispatch", "success", 20)]) == (0, "true")
    for bad in ['{"workflow_runs": [', '{"message": "Not Found"}',
                '{"workflow_runs": [{"id": 1, "event": "workflow_dispatch", "conclusion": "success", '
                '"created_at": "yesterday"}]}']:
        rc, out = decide(bad)
        assert rc != 0 or out not in ("true", "false"), (bad, rc, out)  # the step then fails open


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("pass", name)

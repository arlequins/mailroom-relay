import unittest
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from unittest.mock import Mock, patch

import forwarding
import mail_view
from test_forwarding import ACC, SOURCE, TARGET
from test_relay import Memory

PNG = b"\x89PNG\r\n\x1a\n\xff\x00"
PDF = b"%PDF-1.4\n\x00\x80\xff\r\n"


def sample():
    msg = EmailMessage(policy=policy.SMTP)
    msg["From"] = "Sender <sender@example.org>"
    msg["Subject"] = "확인 요청"
    msg.set_content("  ")
    return msg


def render(msg, limit=mail_view.WIRE_LIMIT, keep=True):
    raw = msg.as_bytes()
    parser = BytesParser(policy=policy.default)
    out = forwarding.wrap(raw, parser.parsebytes(raw), SOURCE, TARGET, "demo", limit)
    wire = out.as_bytes()
    parsed = parser.parsebytes(wire)
    assert len(wire) <= limit
    assert not any(part.defects for part in parsed.walk())
    files = list(parsed.iter_attachments())
    if keep:
        original = files.pop()
        assert original.get_filename() == "original.eml"
        assert original.get_payload(decode=True) == raw
    plain, rich = (parsed.get_body((kind,)).get_content() for kind in ("plain", "html"))
    return plain, rich, files, parsed


class MailViewTest(unittest.TestCase):
    def test_empty_text_html_and_direct_files(self):
        msg = sample()
        msg.add_alternative(
            "<p>안내 &amp; 확인</p><table><tr><th>이름</th><td>자료</td></tr></table>"
            '<a href="https://example.org/help?a=1&amp;b=2">열기</a>',
            subtype="html",
            charset="euc-kr",
        )
        msg.add_attachment(
            PDF, maintype="application", subtype="octet-stream", filename="자료 1월.pdf"
        )
        msg.add_attachment(PNG, maintype="image", subtype="png", filename="사진.png")
        text, rich, files, parsed = render(msg)
        self.assertEqual(parsed.get_content_type(), "multipart/mixed")
        self.assertEqual(
            parsed.get_payload(0).get_content_type(), "multipart/alternative"
        )
        self.assertIn("안내 & 확인", text)
        self.assertIn("안내 &amp; 확인", rich)
        self.assertIn("<table", rich)
        self.assertIn('href="https://example.org/help?a=1&amp;b=2"', rich)
        self.assertIn("첨부파일 2개", rich)
        self.assertEqual(
            [
                (p.get_filename(), p.get_content_type(), p.get_payload(decode=True))
                for p in files
            ],
            [("자료 1월.pdf", "application/pdf", PDF), ("사진.png", "image/png", PNG)],
        )
        self.assertTrue(all(p.is_attachment() for p in files))

    def test_embedded_images_do_not_duplicate_or_load_from_network(self):
        msg = sample()
        msg.add_alternative(
            '<p>확인</p><img src="cid:stamp%40here"><img src="cid:stamp@here">'
            '<img src="https://example.org/pixel" alt="설명"><img src="cid:not-found">',
            subtype="html",
        )
        msg.get_payload()[-1].add_related(
            PNG,
            maintype="image",
            subtype="png",
            cid="<stamp@here>",
            disposition="inline",
            filename="도장.png",
        )
        msg.add_attachment(
            PDF, maintype="application", subtype="pdf", filename="확인.pdf"
        )
        text, rich, files, parsed = render(msg)
        self.assertEqual(len(files), 1)
        self.assertEqual(files[0].get_filename(), "확인.pdf")
        related = parsed.get_body(("related",))
        markup, img = related.iter_parts()
        self.assertEqual(markup.get_content_type(), "text/html")
        self.assertEqual(img.get_content_disposition(), "inline")
        self.assertEqual(img.get_payload(decode=True), PNG)
        self.assertEqual(
            rich.count('src="cid:' + img["Content-ID"].strip("<>") + '"'), 2
        )
        self.assertNotIn("pixel", rich)
        self.assertNotIn("not-found", rich)
        self.assertIn("설명", text)

    def test_untrusted_markup_and_headers(self):
        msg = sample()
        msg["Bcc"] = "other@example.org"
        msg["Reply-To"] = "other@example.org"
        msg.add_alternative(
            "<style>noise</style><script>noise</script><iframe>noise</iframe>"
            '<div style="display: none">noise</div><form><input name="noise"></form>'
            '<a href="java&#x73;cript:bad()">눌러보기</a><a href="data:text/html,noise">열기</a>'
            '<p id="noise" style="color:white" onclick="noise">표시</p>'
            '<img alt="&lt;b&gt;태그" src="data:image/png,x">',
            subtype="html",
        )
        _, rich, _, parsed = render(msg)
        for bad in (
            "noise",
            "script",
            "iframe",
            "<input",
            "<form",
            "href=",
            "onclick",
            "data:",
            "color:white",
        ):
            self.assertNotIn(bad, rich)
        self.assertIn("표시", rich)
        self.assertIn("&lt;b&gt;태그", rich)
        self.assertFalse(parsed.get("Bcc"))
        self.assertFalse(parsed.get("Reply-To"))
        self.assertEqual(parsed["To"], TARGET)

    def test_attached_message_and_unsafe_files_stay_inside_original(self):
        msg = sample()
        inner = sample()
        inner.set_content("NESTED")
        inner.add_attachment(
            PDF, maintype="application", subtype="pdf", filename="nested.pdf"
        )
        msg.add_attachment(inner, filename="original.eml")
        msg.add_attachment(
            b"sample",
            maintype="application",
            subtype="octet-stream",
            filename="attachment.EXE",
        )
        for data in (PDF, PDF + b"two"):
            msg.add_attachment(
                data, maintype="application", subtype="pdf", filename="../sample.pdf"
            )
        text, rich, files, _ = render(msg)
        self.assertNotIn("NESTED", text + rich)
        self.assertEqual(
            [p.get_filename() for p in files], ["sample.pdf", "sample (2).pdf"]
        )
        self.assertIn("첨부 2개", text)

    def test_limited_space_keeps_original_and_fits_a_smaller_file(self):
        msg = sample()
        msg.add_attachment(
            b"a" * 700000, maintype="application", subtype="pdf", filename="large.pdf"
        )
        msg.add_attachment(PDF, maintype="application", subtype="pdf")
        text, _, files, _ = render(msg, limit=2 * 1024**2)
        self.assertEqual(len(files), 1)
        self.assertEqual(files[0].get_payload(decode=True), PDF)
        self.assertTrue(files[0].get_filename().endswith(".pdf"))
        self.assertIn("별도로 꺼내지 않은", text)

    def test_large_original_preserves_prior_policy(self):
        msg = sample()
        msg.set_content("본문")
        msg.add_attachment(
            PDF, maintype="application", subtype="pdf", filename="sample.pdf"
        )
        with patch.object(mail_view, "ORIGINAL_LIMIT", 64):
            text, html, files, _ = render(msg, keep=False)
        self.assertIn("용량이 큰 메일", text)
        self.assertIn("본문", html)
        self.assertNotIn("original.eml", html)
        self.assertEqual(files, [])

    def test_smtp_size_honored_and_no_replay(self):
        msg = sample()
        msg.set_content("안내 <확인> & 연락")
        msg.add_attachment(
            b"a" * 680000, maintype="application", subtype="pdf", filename="large.pdf"
        )
        smtp = Mock(esmtp_features={"size": "2000000"})
        raw = msg.as_bytes()
        store = Memory()
        for result in ("sent", "duplicate"):
            self.assertEqual(forwarding.deliver(store, smtp, raw, ACC, TARGET), result)
        smtp.send_message.assert_called_once()
        out = smtp.send_message.call_args.args[0]
        self.assertLess(len(out.as_bytes()), 2000000)
        self.assertEqual(
            [p.get_filename() for p in out.iter_attachments()], ["original.eml"]
        )
        self.assertIn(
            "안내 &lt;확인&gt; &amp; 연락", out.get_body(("html",)).get_content()
        )
        self.assertEqual(
            smtp.send_message.call_args.kwargs,
            dict(from_addr=SOURCE, to_addrs=[TARGET]),
        )

    def test_long_plain_body_and_korean_text_file_keep_their_contents(self):
        msg = sample()
        msg.set_content("a" * 13000 + "\n마지막 확인")
        msg.add_attachment("한글 문서", charset="euc-kr", filename="안내.txt")
        plain, rich, files, _ = render(msg)
        self.assertIn("이후 내용", plain)
        self.assertIn("<br>마지막 확인", rich)
        self.assertEqual(files[0].get_content_charset(), "euc-kr")
        self.assertEqual(files[0].get_content().strip(), "한글 문서")

    def test_malformed_and_missing_content_ids_fall_back_to_files(self):
        msg = sample()
        msg.set_content("확인")
        msg.add_alternative(
            '<img src="cid:no-such-id"><img src="cid:wrong-format">', subtype="html"
        )
        msg.get_payload()[-1].add_related(
            b"not an image",
            maintype="image",
            subtype="png",
            cid="<wrong-format>",
            disposition="inline",
            filename="wrong.png",
        )
        _, rich, files, _ = render(msg)
        self.assertNotIn("cid:", rich)
        self.assertIn("확인", rich)
        self.assertEqual(files[0].get_filename(), "wrong.png")

    def test_no_quoted_html_or_unknown_encodings_render_as_markup(self):
        msg = sample()
        msg.set_content(
            b"hello <script>sample</script>",
            maintype="text",
            subtype="plain",
            params={"charset": "unregistered-charset"},
        )
        _, rich, _, _ = render(msg)
        self.assertIn("&lt;script&gt;sample&lt;/script&gt;", rich)

    def test_server_limit_below_original_wire_size(self):
        msg = sample()
        msg.set_content("본문 유지")
        msg.add_attachment(
            b"x" * 150000, maintype="application", subtype="pdf", filename="notice.pdf"
        )
        text, rich, files, _ = render(msg, limit=250000, keep=False)
        self.assertIn("원본 계정", text)
        self.assertIn("본문 유지", rich)
        self.assertNotIn("original.eml", rich)
        self.assertEqual(files, [])

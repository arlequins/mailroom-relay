"""Classification never triggers an instruction embedded in a message."""

import re
import unicodedata
from email import policy
from email.parser import BytesHeaderParser
from email.utils import parseaddr

CATEGORIES = ("billing", "government", "career", "personal", "subscription", "security")
BLOCK = re.compile(
    r"광고|수신거부|혜택|캠페인|이벤트|추천공고|마케팅|개인정보\s*(수집|이용)|キャンペーン|お得|メルマガ|セール|クーポン|newsletter|promo\b|unsubscribe|sale\b|% off|welcome to|회원가입",
    re.IGNORECASE,
)
SECRET = re.compile(
    r"인증.?코드|일회용|임시.?비밀번호|암호 재설정|password reset|recovery code|verification code|ワンタイム|確認コード|パスワード再設定",
    re.IGNORECASE,
)
REPLY = re.compile(r"^(re|aw|답장|회신)\s*:", re.IGNORECASE)


def norm(s):
    return " ".join(unicodedata.normalize("NFKC", str(s)).casefold().split())


def classify(raw, rules):
    msg = BytesHeaderParser(policy=policy.default).parsebytes(raw)
    sender = parseaddr(str(msg.get("From", "")))[1].casefold()
    title = norm(msg.get("Subject", ""))
    if not sender or len(msg.get_all("From", [])) != 1 or msg.get("X-Mailroom-Digest"):
        return None
    if (
        sender in rules.get("excluded", [])
        or BLOCK.search(title)
        or SECRET.search(title)
    ):
        return None
    if (
        msg.get("List-Unsubscribe")
        or msg.get("List-Id")
        or norm(msg.get("Precedence", "")) in {"list", "bulk", "junk"}
    ):
        return None
    if norm(msg.get("Auto-Submitted", "no")) != "no":
        return None
    domain = sender.rpartition("@")[2]
    for spec in rules.get("matches", []):
        if spec["category"] not in CATEGORIES:
            raise ValueError("category")
        if sender not in spec.get("senders", []) and domain not in spec.get(
            "domains", []
        ):
            continue
        if any(norm(term) and norm(term) in title for term in spec.get("subjects", [])):
            return spec["category"]
    if sender in rules.get("contacts", []):
        return "personal"
    if (
        rules.get("include_replies")
        and REPLY.match(title)
        and (msg.get("In-Reply-To") or msg.get("References"))
        and not re.search(
            "noreply|no-reply|mailer-daemon|notification|bounce|automated", sender
        )
    ):
        return "personal"
    return None

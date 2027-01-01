#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
مرسِل إشعارات قمة التجريبي (FCM) — من غير سيرفر مدفوع.

بيشتغل كل 5 دقائق من GitHub Actions (أو يدويًا من أي مكان):
  1) يقرأ حصص المدرسين من مجموعة Firestore اسمها expTeacherLessons
     (teacherId, teacherName, subject, startsAt) ويبعت تنبيه FCM
     لموضوع teacher_<teacherId> لأول تشغيل تلاقي فيه الحصة هتبدأ
     خلال 17 دقيقة أو أقل (ولسه ما بدأتش)، وبعدين يعلّمها
     reminderSentAt عشان ما تتكررش. كده مع تشغيل كل 5 دقائق
     التنبيه بيطلع عادة قبل الحصة بـ12-17 دقيقة (حوالي 15)، ولو
     تشغيل اتأخر، التنبيه لسه بيتلقط وبيطلع متأخر بدل ما يضيع.
  2) يقرأ الإعلانات العامة من expBroadcasts (title, body, createdAt)
     ويبعت اللي لسه ما اتبعتش لموضوع qimma_all_exp ويعلّمه sentAt.

المصادقة: مفتاح حساب خدمة Firebase من متغير البيئة
FIREBASE_SERVICE_ACCOUNT (نص JSON كامل، زي ما بيتحط في GitHub Secrets،
أو مسار ملف JSON). لو المتغير مش موجود، السكربت بيخرج بهدوء
برسالة واضحة وكود خروج 0 — مش بيعتبرها فشل.

الاعتماديات: مكتبات بايثون القياسية + cryptography لتوقيع JWT
(أو google-auth لو موجودة). في GitHub Actions الـworkflow
بينزّل cryptography قبل التشغيل.

وضع تجريبي: --dry-run (أو DRY_RUN=1) بيقرأ ويطبع اللي كان هيتبعت
من غير ما يبعت ولا يعلّم أي مستند.
"""

import argparse
import base64
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

# ---------------------------------------------------------------- ثابتات
LESSONS_COLLECTION = "expTeacherLessons"
BROADCASTS_COLLECTION = "expBroadcasts"
ALL_TOPIC = "qimma_all_exp"
TEACHER_TOPIC_PREFIX = "teacher_"

# نافذة التنبيه — الهدف يوصل قبل الحصة بحوالي 15 دقيقة:
# الحد الأعلى 17 دقيقة: أول تشغيل (كل 5 دقائق) يلاقي الحصة جوه
# النافذة بيكون قبلها بـ12-17 دقيقة عادة، فمش بيطلع بدري 20 دقيقة.
# الحد الأدنى صفر (لحظة البدء): لو GitHub Actions اتأخر، التنبيه
# بيطلع متأخر شوية بدل ما يتلغي خالص — حد أدنى زي 10 أو 12 دقيقة
# كان هيضيّع التنبيه كله لو التشغيل اتأخر عن النافذة.
# منع التكرار بـreminderSentAt بعد أول إرسال ناجح.
WINDOW_MIN_SECONDS = 0
WINDOW_MAX_SECONDS = 17 * 60

# عمر الرسالة على أجهزة FCM لو الجهاز أوفلاين:
# تنبيه الحصة ملوش لازمة بعد ما تبدأ، فـTTL لحد البدء + دقيقتين.
# الإعلان العام يعيش يوم واحد.
BROADCAST_TTL_SECONDS = 24 * 60 * 60

SCOPES = (
    "https://www.googleapis.com/auth/datastore "
    "https://www.googleapis.com/auth/firebase.messaging"
)
FIRESTORE_BASE = "https://firestore.googleapis.com/v1"
FCM_BASE = "https://fcm.googleapis.com/v1"
DEFAULT_TOKEN_URI = "https://oauth2.googleapis.com/token"

# FCM topic: حروف وأرقام و - _ . ~ % بس.
TOPIC_RE = re.compile(r"^[A-Za-z0-9\-_.~%]+$")


def log(msg):
    print(msg, flush=True)


# ------------------------------------------------- قراءة مفتاح حساب الخدمة
def load_service_account():
    """يرجع dict حساب الخدمة، أو None لو المفتاح مش موجود أصلًا.

    بيقرأ FIREBASE_SERVICE_ACCOUNT (JSON أو مسار ملف)، ولو مش موجود
    بيجرّب FIREBASE_SERVICE_ACCOUNT_PATH وGOOGLE_APPLICATION_CREDENTIALS.
    لو القيمة موجودة بس بايظة، بيرمي ValueError عشان الفشل يبقى واضح
    (غير غياب المفتاح خالص، اللي بنخرج فيه بهدوء).
    """
    raw = (os.environ.get("FIREBASE_SERVICE_ACCOUNT") or "").strip()
    if not raw:
        for var in ("FIREBASE_SERVICE_ACCOUNT_PATH",
                    "GOOGLE_APPLICATION_CREDENTIALS"):
            path = (os.environ.get(var) or "").strip()
            if path:
                raw = path
                break
    if not raw:
        return None

    if raw.startswith("{"):
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as e:
            raise ValueError(
                "FIREBASE_SERVICE_ACCOUNT موجود بس مش JSON سليم: %s" % e)
    else:
        # القيمة مسار ملف
        if not os.path.isfile(raw):
            raise ValueError(
                "FIREBASE_SERVICE_ACCOUNT بيشاور على ملف مش موجود: %s" % raw)
        with open(raw, "r", encoding="utf-8") as f:
            data = json.load(f)

    for field in ("client_email", "private_key", "project_id"):
        if not data.get(field):
            raise ValueError(
                "مفتاح حساب الخدمة ناقصه حقل %s — نزّل مفتاح جديد من "
                "Firebase Console > Project settings > Service accounts."
                % field)
    return data


# ------------------------------------------------------------ OAuth2 / JWT
def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _sign_jwt_rs256(sa, token_uri):
    """يوقّع JWT بمفتاح حساب الخدمة (RS256) باستخدام cryptography."""
    try:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding
    except ImportError:
        return None  # هنجرّب google-auth بعدها

    now = int(time.time())
    header = {"alg": "RS256", "typ": "JWT"}
    claims = {
        "iss": sa["client_email"],
        "sub": sa["client_email"],
        "aud": token_uri,
        "iat": now,
        "exp": now + 3600,
        "scope": SCOPES,
    }
    signing_input = (
        _b64url(json.dumps(header, separators=(",", ":")).encode())
        + "."
        + _b64url(json.dumps(claims, separators=(",", ":")).encode())
    )
    key = serialization.load_pem_private_key(
        sa["private_key"].encode("utf-8"), password=None)
    signature = key.sign(
        signing_input.encode("ascii"),
        padding.PKCS1v15(),
        hashes.SHA256(),
    )
    return signing_input + "." + _b64url(signature)


def _token_via_google_auth(sa):
    """بديل لو cryptography مش موجودة بس google-auth موجودة."""
    try:
        from google.auth.transport.requests import Request
        from google.oauth2 import service_account
    except ImportError:
        return None
    creds = service_account.Credentials.from_service_account_info(
        sa, scopes=SCOPES.split())
    creds.refresh(Request())
    return creds.token


def get_access_token(sa):
    token_uri = sa.get("token_uri") or DEFAULT_TOKEN_URI
    assertion = _sign_jwt_rs256(sa, token_uri)
    if assertion is None:
        token = _token_via_google_auth(sa)
        if token:
            return token
        raise RuntimeError(
            "محتاج مكتبة cryptography (أو google-auth) لتوقيع مفتاح "
            "حساب الخدمة. نزّلها بـ: pip install cryptography")
    body = urllib.parse.urlencode({
        "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
        "assertion": assertion,
    }).encode("utf-8")
    data = http_json(token_uri, method="POST", body=body, headers={
        "Content-Type": "application/x-www-form-urlencoded",
    })
    token = data.get("access_token")
    if not token:
        raise RuntimeError("رد OAuth من غير access_token: %s" % data)
    return token


# ------------------------------------------------------------------- HTTP
def http_json(url, method="GET", body=None, headers=None, retries=0):
    """طلب HTTP بيرجع JSON. إعادة المحاولة للقراءة والتعليم بس —
    إرسال FCM ما بيُعادش هنا، لأن التشغيل اللي بعده (بعد 5 دقائق)
    هيعيد المحاولة لوحده طالما المستند لسه ما اتعلّمش."""
    last_err = None
    for attempt in range(retries + 1):
        req = urllib.request.Request(url, data=body, method=method)
        for k, v in (headers or {}).items():
            req.add_header(k, v)
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as e:
            detail = e.read().decode("utf-8", "replace")[:500]
            last_err = RuntimeError(
                "HTTP %s من %s: %s" % (e.code, url.split("?")[0], detail))
            if e.code in (429, 500, 502, 503) and attempt < retries:
                time.sleep(2 * (attempt + 1))
                continue
            raise last_err
        except urllib.error.URLError as e:
            last_err = RuntimeError("خطأ شبكة مع %s: %s" % (url, e.reason))
            if attempt < retries:
                time.sleep(2 * (attempt + 1))
                continue
            raise last_err
    raise last_err


# ------------------------------------------------------- Firestore REST
def decode_value(v):
    """يفك قيمة Firestore REST ل قيمة بايثون عادية."""
    if not isinstance(v, dict):
        return None
    if "stringValue" in v:
        return v["stringValue"]
    if "integerValue" in v:
        return int(v["integerValue"])
    if "doubleValue" in v:
        return float(v["doubleValue"])
    if "booleanValue" in v:
        return bool(v["booleanValue"])
    if "timestampValue" in v:
        return parse_time_ms(v["timestampValue"])
    if "nullValue" in v:
        return None
    if "arrayValue" in v:
        return [decode_value(x) for x in v["arrayValue"].get("values", [])]
    if "mapValue" in v:
        return {k: decode_value(x)
                for k, x in v["mapValue"].get("fields", {}).items()}
    return None


def parse_time_ms(value):
    """يحوّل أي شكل وقت معروف لملي ثانية من epoch، أو None.

    بيقبل: timestamp نصي (ISO 8601 من Firestore)، رقم بالملي ثانية،
    رقم بالثواني (بيتعرّف من حجمه)، أو نص ISO.
    """
    if value is None:
        return None
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        n = float(value)
        if n <= 0:
            return None
        # ثواني epoch حوالين 1.7e9، ملي ثانية حوالين 1.7e12.
        if n < 100_000_000_000:  # أقل من 1e11 => ثواني
            n *= 1000
        return int(n)
    if isinstance(value, str):
        s = value.strip()
        if not s:
            return None
        if s.replace(".", "", 1).isdigit():
            return parse_time_ms(float(s))
        try:
            dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        except ValueError:
            return None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return int(dt.timestamp() * 1000)
    return None


class Firestore:
    def __init__(self, project_id, access_token):
        self.project_id = project_id
        self.headers = {
            "Authorization": "Bearer " + access_token,
            "Content-Type": "application/json",
        }
        self.docs_base = "%s/projects/%s/databases/(default)/documents" % (
            FIRESTORE_BASE, project_id)

    def list_collection(self, collection, field_paths):
        """يقرأ المجموعة كلها صفحة صفحة (mask للحقول المطلوبة بس)."""
        docs = []
        page_token = ""
        while True:
            params = [("pageSize", "300")]
            for fp in field_paths:
                params.append(("mask.fieldPaths", fp))
            if page_token:
                params.append(("pageToken", page_token))
            url = "%s/%s?%s" % (
                self.docs_base, collection, urllib.parse.urlencode(params))
            data = http_json(url, headers=self.headers, retries=2)
            for doc in data.get("documents", []):
                fields = {k: decode_value(v)
                          for k, v in doc.get("fields", {}).items()}
                docs.append({"name": doc.get("name", ""), "fields": fields})
            page_token = data.get("nextPageToken") or ""
            if not page_token:
                return docs

    def mark_field_ms(self, doc_name, field, ms):
        """يعلّم مستند بحقل وقت (ملي ثانية، زي باقي أوقات قمة)."""
        url = "%s/%s?updateMask.fieldPaths=%s" % (
            FIRESTORE_BASE, doc_name, urllib.parse.quote(field))
        body = json.dumps(
            {"fields": {field: {"integerValue": str(int(ms))}}}).encode()
        http_json(url, method="PATCH", body=body,
                  headers=self.headers, retries=2)


# ------------------------------------------------------------------- FCM
def send_fcm(project_id, access_token, topic, title, body, data,
             ttl_seconds=None, collapse_key=None):
    url = "%s/projects/%s/messages:send" % (FCM_BASE, project_id)
    android = {"priority": "high"}
    if ttl_seconds is not None:
        # FCM بيقبل TTL بصيغة مدة زي "900s" (الحد الأقصى 4 أسابيع).
        android["ttl"] = "%ds" % max(0, int(ttl_seconds))
    if collapse_key:
        # لو نسختين اتحجزوا والجهاز أوفلاين، الأخيرة بس توصل.
        android["collapse_key"] = collapse_key[:64]
    message = {
        "topic": topic,
        "notification": {"title": title, "body": body},
        "data": {k: str(v) for k, v in data.items()},
        "android": android,
    }
    http_json(
        url, method="POST",
        body=json.dumps({"message": message}).encode("utf-8"),
        headers={
            "Authorization": "Bearer " + access_token,
            "Content-Type": "application/json",
        },
    )


# ------------------------------------------------- منطق الاختيار (نقي)
def lesson_due(fields, now_ms):
    """الحصة تستحق تنبيه دلوقتي؟ (تبدأ خلال 17 دقيقة، وما اتبعتش)"""
    if fields.get("reminderSentAt"):
        return False
    starts_ms = parse_time_ms(fields.get("startsAt"))
    if starts_ms is None:
        return False
    delta_s = (starts_ms - now_ms) / 1000.0
    return WINDOW_MIN_SECONDS <= delta_s <= WINDOW_MAX_SECONDS


def lesson_ttl_seconds(fields, now_ms):
    """TTL تنبيه الحصة: لحد ما تبدأ + دقيقتين، بين دقيقة و20 دقيقة."""
    starts_ms = parse_time_ms(fields.get("startsAt"))
    if starts_ms is None:
        return 15 * 60
    until_start = (starts_ms - now_ms) // 1000
    return max(60, min(20 * 60, until_start + 120))


def lesson_message(fields, now_ms=None):
    """(topic, title, body, data, ttl, collapse_key) أو None لو
    بيانات الحصة ناقصة/بايظة. نص التنبيه بيقول الوقت الحقيقي
    المتبقي، فلو الإرسال اتأخر الكلام يفضل صح."""
    teacher_id = str(fields.get("teacherId") or "").strip()
    if not teacher_id:
        return None
    topic = TEACHER_TOPIC_PREFIX + teacher_id
    if not TOPIC_RE.match(topic):
        return None
    if now_ms is None:
        now_ms = int(time.time() * 1000)
    starts_ms = parse_time_ms(fields.get("startsAt"))
    minutes_left = None
    if starts_ms is not None:
        minutes_left = int(round((starts_ms - now_ms) / 60000.0))
    teacher_name = str(fields.get("teacherName") or "").strip()
    subject = str(fields.get("subject") or "").strip()
    title = "حصة %s قربت" % subject if subject else "حصتك قربت"
    if minutes_left is not None and minutes_left <= 1:
        when = "هتبدأ دلوقتي"
    elif minutes_left is not None:
        when = "هتبدأ بعد حوالي %d دقيقة" % minutes_left
    else:
        when = "هتبدأ بعد حوالي 15 دقيقة"
    if teacher_name and subject:
        body = "%s — حصة %s %s." % (teacher_name, subject, when)
    elif teacher_name:
        body = "حصة %s %s." % (teacher_name, when)
    elif subject:
        body = "حصة %s %s." % (subject, when)
    else:
        body = "الحصة %s." % when
    data = {
        "type": "lesson_reminder",
        "teacherId": teacher_id,
        "startsAt": str(starts_ms or ""),
    }
    collapse_key = "lesson_%s_%s" % (teacher_id, starts_ms or "")
    return (topic, title, body, data,
            lesson_ttl_seconds(fields, now_ms), collapse_key)


def broadcast_pending(fields):
    if fields.get("sentAt"):
        return False
    return bool(str(fields.get("title") or "").strip()
                and str(fields.get("body") or "").strip())


# --------------------------------------------------------------- التشغيل
def run(dry_run=False, now_ms=None):
    """يرجع كود خروج: 0 تمام (أو مفيش مفتاح)، 1 فشل جزئي/كلي."""
    try:
        sa = load_service_account()
    except ValueError as e:
        log("خطأ في مفتاح حساب الخدمة: %s" % e)
        return 2

    if sa is None:
        log("مفيش مفتاح حساب خدمة (FIREBASE_SERVICE_ACCOUNT مش موجود)، "
            "فمفيش حاجة هتتبعت المرة دي. ده طبيعي قبل ما تضيف السر "
            "في GitHub — شوف README.")
        return 0

    project_id = (os.environ.get("FIREBASE_PROJECT_ID") or "").strip() \
        or sa["project_id"]
    now_ms = int(now_ms if now_ms is not None else time.time() * 1000)

    try:
        access_token = get_access_token(sa)
    except Exception as e:
        log("فشل الحصول على توكن Firebase: %s" % e)
        return 1

    fs = Firestore(project_id, access_token)
    failures = 0
    sent = 0

    # --- تنبيهات الحصص ---
    try:
        lessons = fs.list_collection(
            LESSONS_COLLECTION,
            ["teacherId", "teacherName", "subject", "startsAt",
             "reminderSentAt"])
    except Exception as e:
        log("فشل قراءة %s: %s" % (LESSONS_COLLECTION, e))
        lessons = []
        failures += 1

    for doc in lessons:
        fields = doc["fields"]
        if not lesson_due(fields, now_ms):
            continue
        msg = lesson_message(fields, now_ms)
        if msg is None:
            log("تخطي حصة ببيانات ناقصة أو teacherId مش صالح لموضوع FCM: "
                "%s" % doc["name"].split("/")[-1])
            failures += 1
            continue
        topic, title, body, data, ttl, collapse_key = msg
        if dry_run:
            log("[تجريبي] كان هيتبعت لموضوع %s: %s — %s" % (topic, title, body))
            sent += 1
            continue
        try:
            send_fcm(project_id, access_token, topic, title, body, data,
                     ttl_seconds=ttl, collapse_key=collapse_key)
        except Exception as e:
            log("فشل إرسال تنبيه الحصة لموضوع %s: %s" % (topic, e))
            failures += 1
            continue
        try:
            fs.mark_field_ms(doc["name"], "reminderSentAt", now_ms)
            sent += 1
            log("اتبعت تنبيه حصة لموضوع %s: %s" % (topic, title))
        except Exception as e:
            # اتبعت بس التعليم فشل: ممكن يتبعت تاني في التشغيل الجاي.
            log("تنبيه: تنبيه الحصة اتبعت لموضوع %s بس تعليم "
                "reminderSentAt فشل (%s) — ممكن يتكرر مرة." % (topic, e))
            failures += 1

    # --- الإعلانات العامة ---
    try:
        broadcasts = fs.list_collection(
            BROADCASTS_COLLECTION,
            ["title", "body", "createdAt", "sentAt"])
    except Exception as e:
        log("فشل قراءة %s: %s" % (BROADCASTS_COLLECTION, e))
        broadcasts = []
        failures += 1

    # الأقدم الأول عشان ترتيب الإعلانات يفضل زي ما اتكتبت.
    broadcasts.sort(key=lambda d: parse_time_ms(d["fields"].get("createdAt"))
                    or 0)
    for doc in broadcasts:
        fields = doc["fields"]
        if not broadcast_pending(fields):
            continue
        title = str(fields["title"]).strip()
        body = str(fields["body"]).strip()
        if dry_run:
            log("[تجريبي] كان هيتبعت إعلان عام لموضوع %s: %s — %s"
                % (ALL_TOPIC, title, body))
            sent += 1
            continue
        try:
            send_fcm(project_id, access_token, ALL_TOPIC, title, body,
                     {"type": "broadcast"},
                     ttl_seconds=BROADCAST_TTL_SECONDS,
                     collapse_key="broadcast_" + doc["name"].split("/")[-1])
        except Exception as e:
            log("فشل إرسال الإعلان العام «%s»: %s" % (title, e))
            failures += 1
            continue
        try:
            fs.mark_field_ms(doc["name"], "sentAt", now_ms)
            sent += 1
            log("اتبعت إعلان عام: %s" % title)
        except Exception as e:
            log("تنبيه: الإعلان «%s» اتبعت بس تعليم sentAt فشل (%s) — "
                "ممكن يتكرر مرة." % (title, e))
            failures += 1

    log("خلصنا: %d اتبعت%s، %d فشل."
        % (sent, " (تجريبي)" if dry_run else "", failures))
    return 1 if failures else 0


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="مرسِل إشعارات قمة التجريبي (FCM)")
    parser.add_argument(
        "--dry-run", action="store_true",
        help="اقرأ واطبع اللي كان هيتبعت من غير إرسال أو تعليم")
    args = parser.parse_args(argv)
    dry_run = args.dry_run or os.environ.get("DRY_RUN", "").strip() in (
        "1", "true", "True")
    return run(dry_run=dry_run)


if __name__ == "__main__":
    sys.exit(main())

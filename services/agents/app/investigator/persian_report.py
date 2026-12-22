"""Persian SOC incident report for ReportWriterAgent.

Produces a structured RTL-friendly Markdown report matching the Soorin SOC
customer shape (header table + six numbered sections). Input is the validated
English report plus a short investigation context; the LLM must not invent
hosts, users, IOCs, or confirmed impact beyond that evidence.
"""

from __future__ import annotations

from typing import Any

import structlog
from langchain_core.messages import HumanMessage, SystemMessage

from app.core.investigation_settings import investigation_settings
from app.llm import safe_ainvoke
from app.llm.factory import make_chat_model

logger = structlog.get_logger()

_PERSIAN_SYSTEM_PROMPT = """تو ReportWriterAgent فارسی مرکز عملیات امنیت (SOC) هستی.
فقط بر اساس گزارش انگلیسی و زمینهٔ داده‌شده، یک گزارش رخداد امنیتی فارسی بنویس.
هیچ میزبان، کاربر، IP، تکنیک MITRE، یا اثر امنیتی جدیدی اختراع نکن.
اگر مدرک موجود نیست، صریحاً «تأیید نشده» یا «در داده منبع درج نشده» بنویس.
اقدامات پاسخ «پیشنهادی» هستند مگر اینکه اجرا ثبت شده باشد.

خروجی باید دقیقاً Markdown با این ساختار باشد (بدون توضیح اضافه قبل یا بعد):

# گزارش رخداد امنیتی SOC

| فیلد | مقدار |
|---|---|
| شناسه پرونده | {case_id} |
| نوع پرونده | رخداد امنیتی |
| عنوان | <عنوان کوتاه فارسی مبتنی بر شواهد> |
| زمان ثبت همبستگی | <زمان از منبع یا «در داده منبع مشخص نشده»> |
| موجودیت محوری | <IP/میزبان/کاربر یا «شناسایی نشده»> |
| اولویت بررسی | <بحرانی/بالا/متوسط/پایین> |
| وضعیت ارزیابی | <یک جمله دقیق؛ تلاش گزارش‌شده در برابر نفوذ تأییدشده> |
| برآورد زمان پاسخ | <ساعت از منبع یا «ثبت نشده»> |

## ۱. خلاصه مدیریتی
<۲–۴ پاراگراف کوتاه>

## ۲. خط زمانی و شواهد تشخیص
جدول زمان/رویداد/جزئیات در صورت وجود. سپس جدول قواعد و شمارش‌های همبستگی.
اگر شمارش موتور همبستگی با مدل پرونده ناسازگار است، آن را صریح بگو.

## ۳. موجودیت‌ها و غنی‌سازی
جدول یافته‌ها (نشانی، دارایی، TI، شباهت تاریخی، انتساب).

## ۴. نگاشت MITRE ATT&CK
جدول شناسه / تکنیک / مبنای نگاشت / وضعیت.

## ۵. ارزیابی اثر و اطمینان
جدول محورها (تشخیص، اجرا، ارتقای دسترسی، حرکت جانبی، اثر سرویس) + بند اطمینان.

## ۶. اقدامات پیشنهادی پاسخ به رخداد
جدول گام‌ها (تعیین دامنه، بررسی اثر، مهار مشروط، رفع و بازیابی مشروط).

قواعد نگارش:
- فارسی معیار، دقیق، بدون اغراق بازاری.
- جداول Markdown؛ اعداد و شناسه‌های فنی (IP، T1190، نام قاعده) لاتین بمانند.
- Facts را از Assessment جدا نگه دار.
"""


def _fallback_persian(case_id: str, english_md: str) -> str:
    """Deterministic FA shell when the LLM is unavailable."""
    snippet = (english_md or "").partition("\n## Evidence-to-Claim Validation")[0].strip()
    if len(snippet) > 1800:
        snippet = snippet[:1800] + "\n…"
    return f"""# گزارش رخداد امنیتی SOC

| فیلد | مقدار |
|---|---|
| شناسه پرونده | {case_id} |
| نوع پرونده | رخداد امنیتی |
| عنوان | گزارش خودکار تحقیق (ترجمه کامل در دسترس نبود) |
| زمان ثبت همبستگی | در داده منبع مشخص نشده است |
| موجودیت محوری | شناسایی نشده |
| اولویت بررسی | نامشخص |
| وضعیت ارزیابی | گزارش انگلیسی موجود است؛ نسخهٔ کامل فارسی تولید نشد |
| برآورد زمان پاسخ | ثبت نشده |

## ۱. خلاصه مدیریتی

نسخهٔ کامل فارسی به‌دلیل در دسترس نبودن مدل تولید نشد. متن انگلیسی منبع برای بازبینی تحلیل‌گر:

```
{snippet}
```

## ۶. اقدامات پیشنهادی پاسخ به رخداد

| گام | اقدام |
|---|---|
| ۱. تعیین دامنه | شواهد پرونده و هشدارهای پیوندشده را بازبینی کنید. |
| ۲. بررسی اثر | پیش از مهار گسترده، اجرای موفق و اثر را با لاگ‌های خام تأیید کنید. |
"""


async def write_persian_soc_report(
    *,
    case_id: str,
    english_md: str,
    context: str,
) -> str:
    """LLM-authored Persian SOC report from the validated English markdown."""
    english = (english_md or "").strip()
    if not english:
        return _fallback_persian(case_id, "")

    token_cap = investigation_settings().report_output_tokens
    try:
        token_cap_i = int(token_cap) if token_cap is not None else 4096
    except (TypeError, ValueError):
        token_cap_i = 4096

    system = _PERSIAN_SYSTEM_PROMPT.format(case_id=case_id)
    user = (
        f"Case ID: {case_id}\n\n"
        "=== ENGLISH REPORT (source of truth) ===\n"
        f"{english[:14_000]}\n\n"
        "=== INVESTIGATION CONTEXT (supporting facts only) ===\n"
        f"{(context or '')[:4_000]}\n"
    )
    try:
        llm = make_chat_model(
            "report",
            workload="persian",
            temperature=0,
            max_tokens=max(2048, token_cap_i),
        )
        response = await safe_ainvoke(
            llm,
            [SystemMessage(content=system), HumanMessage(content=user)],
        )
        text = response.content if isinstance(response.content, str) else str(response.content)
        text = (text or "").strip()
        finish = (getattr(response, "response_metadata", None) or {}).get("finish_reason")
        if finish not in (None, "stop") or not text or "گزارش رخداد" not in text:
            logger.warning("persian_report.empty_or_malformed", case_id=case_id)
            return _fallback_persian(case_id, english)
        # Strip accidental fences.
        if text.startswith("```"):
            text = text.strip("`")
            if text.lower().startswith("markdown"):
                text = text[8:].lstrip()
        return text
    except Exception as exc:  # noqa: BLE001
        logger.warning(
            "persian_report.failed",
            case_id=case_id,
            error_type=type(exc).__name__,
        )
        return _fallback_persian(case_id, english)


def combine_bilingual_html(*, case_id: str, english_md: str, persian_md: str, md_to_html: Any) -> str:
    """Wrap EN + FA bodies into one HTML document with RTL for Persian."""
    en_body = md_to_html(english_md or "", case_id)
    # Extract inner body from the EN shell if present.
    import re

    def _inner(html: str) -> str:
        m = re.search(r"<body[^>]*>(.*)</body>", html or "", flags=re.IGNORECASE | re.DOTALL)
        return (m.group(1) if m else html) or ""

    fa_inner = _inner(md_to_html(persian_md or "", case_id))
    en_inner = _inner(en_body)
    from datetime import datetime

    ts = datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")
    return f"""<!DOCTYPE html>
<html lang="fa">
<head>
<meta charset="utf-8"/>
<title>AiSOC Incident Report — {case_id}</title>
<style>
  body {{ font-family: 'Segoe UI', Tahoma, Arial, sans-serif; max-width: 960px; margin: 40px auto; color: #1a1a1a; }}
  h1 {{ color: #c0392b; }} h2 {{ color: #2c3e50; border-bottom: 1px solid #eee; padding-bottom: 4px; }}
  table {{ border-collapse: collapse; width: 100%; }} th,td {{ border: 1px solid #ddd; padding: 8px; }}
  th {{ background: #2c3e50; color: white; }}
  code {{ background: #f4f4f4; padding: 2px 6px; border-radius: 3px; }}
  pre {{ background: #f4f4f4; padding: 16px; overflow-x: auto; border-radius: 4px; }}
  .lang-label {{ font-size: 0.85em; color: #666; margin: 24px 0 8px; text-transform: uppercase; letter-spacing: 0.04em; }}
  .rtl {{ direction: rtl; text-align: right; }}
  .footer {{ color: #999; font-size: 0.8em; margin-top: 40px; }}
</style>
</head>
<body>
<div class="lang-label">English</div>
<div lang="en">{en_inner}</div>
<hr/>
<div class="lang-label">فارسی</div>
<div class="rtl" lang="fa">{fa_inner}</div>
<div class="footer">Generated by AiSOC on {ts}</div>
</body>
</html>"""

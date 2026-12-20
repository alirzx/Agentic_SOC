# گزارش بررسی گروه‌بندی و dedupe صفحه Alerts — ۲۰ دسامبر ۲۰۲۶

> **سند مرجع (canonical) منطق کلید dedupe هشدارها.**
> این سند داخل git است تا هر کسی قبل از تغییر دادن کد گروه‌بندی آن را ببیند.
> قبل از هر تغییر در کلید dedupe یا outcome، بخش «هشدار نگهداری» و تست‌های محافظ انتهای سند را بخوانید.

## شرح مساله

### زمینه

صفحه `/alerts` برای جلوگیری از انبار شدن ردیف‌های تکراری، هشدارهایی را که «یک مشاهده‌ی واحد» هستند در یک گروه/کلید منطقی (Layer-2 logical identity با نام `alert_logical_key` و نسخه `alert:v2`) کنار هم قرار می‌دهد. این کلید از چند بخش ساخته می‌شود: tenant، source، rule، detection_type، security_domain، موجودیت اصلی (primary entity)، چند لنگر ثانویه (hosts/users/ips/hashes) و یک «outcome discriminator» که فقط باید از محتوای واقعی رویداد بیاید.

کلید dedupe باید پایدار باشد: تا وقتی محتوای واقعی رویداد یکی است، تغییر وضعیت کاری تحلیل‌گر (مثل `new` به `in_progress`) نباید آن را به دو هشدار جدا تبدیل کند. در مقابل، تفاوت واقعی در نتیجه‌ی رویداد (مثل HTTP 200 در برابر 404، یا `allowed` در برابر `blocked`، یا `granted_access` متفاوت) باید هشدارها را جدا نگه دارد.

### نشانه‌ها

در داده‌ی زنده‌ی `/alerts` این مشکلات دیده شد:

1. **تکرار هشدارهای یکسان با وضعیت متفاوت:** برای یک قاعده و یک host و یک زمان، دو ردیف جدا نمایش داده می‌شد که تنها تفاوت قابل مشاهده‌شان `status` یکی `new` و دیگری `in_progress` بود (نمونه: Ngrok Reverse Proxy روی `win-host-mhaag-attack-range-622`). در واقع هر دو یک مشاهده بودند و باید یک گروه می‌شدند.
2. **از دست رفتن هویت هشدارهای Risk-Based Alerting (RBA):** هشدارهای `Risk - 24 Hour Risk Threshold Exceeded` روی `win-dc-892` به سه ردیف جدا تبدیل می‌شدند و `primary_entity` آن‌ها `entity:unknown:<alert_id>` بود. چون `risk_object` و `risk_object_type` در سطح بالای `llm_payload` ذخیره می‌شوند، نه داخل `alert_fields`، کلید dedupe نمی‌توانست موجودیت واقعی (host) را ببیند و هر ردیف به‌خاطر `alert_id` یکتا کلید متفاوت می‌گرفت.
3. **ناهمخوانی خط زمینه (context line) در UI:** IPها مثل FQDN با `split(".")` کوتاه می‌شدند (مثلاً `10.0.76.64` به `10`)، GUIDها به‌عنوان host نمایش داده می‌شدند، و برای هشدارهای هویتی/ابری فیلدهای `src_ip`، `app` و `country` در خط زمینه نبود.

### رفتار مورد انتظار

- دو alert با یک tenant، یک قاعده، یک موجودیت و outcome یکسان که در پنجره زمانی dedupe هستند باید **یک کلید** بگیرند؛ حتی اگر `status`، `funnel_stage`، `correlation_decision_reason`، `disposition`، `severity`، `case_id` یا timestampهای ردیف متفاوت باشند.
- تفاوت واقعی در رویداد (نتیجه‌ی HTTP، `action=allowed` در برابر `blocked`، `reply_code_id` متفاوت، `granted_access` متفاوت، host یا user متفاوت، بازه زمانی بیرون از پنجره) باید **کلید جدا** بدهد.
- هشدارهای RBA باید موجودیت خود را از `risk_object` سطح بالای `llm_payload` بگیرند تا دوباره `entity:unknown:<id>` نشوند.
- وضعیت‌های چرخه حیات (`new`، `in_progress`، ...) بعد از گروه‌بندی روی ردیف برنده (winner) ادغام می‌شوند و نباید وارد کلید dedupe شوند.
- IP در خط زمینه یا به‌عنوان host هیچ‌وقت نباید بر اساس نقطه بریده شود؛ GUID هم نباید host یا artifact حساب شود.

### علت ریشه‌ای

#### علت ۱ — ورود فیلدهای متغیر سطح ردیف به outcome و کلید dedupe

تابع `_outcome_discriminator` در `services/api/app/services/dedup/alert_identity.py` کل دیکشنری ردیف alert را به `extract_outcome_discriminator` می‌داد. در نتیجه ستون‌های سطح ردیف مثل `status` (که در طول triage تغییر می‌کند) وارد outcome می‌شدند:

- ردیف با `status=new` → outcome شامل `new|status:0`
- ردیف با `status=in_progress` → outcome شامل `in_progress|status:0`

در نتیجه دو مشاهده‌ی یکسان کلید متفاوت می‌گرفتند و جدا می‌ماندند. علاوه بر `status`، فیلدهایی مثل `funnel_stage`، `correlation_decision_reason`، `disposition`، `severity`، `case_id`، `canonical_alert_id`، `occurrence_count`، timestampها و فیلدهای AI/assigned/snooze هم نباید دیده شوند. پلن قبلی `docs/plans/PLAN-20261217-1713-case-member-dedupe-and-witness-hardening.md` (خطوط ۴۲ و ۷۱) صریحاً `status` و `correlation_decision_reason` را داخل ورودی کلید گذاشته بود و همان باعث باگ Ngrok شد. طبق قانون پروژه آن پلن ویرایش نشد.

#### علت ۲ — خوانده نشدن `risk_object` از سطح بالای `llm_payload`

`extract_identity_entities` موجودیت‌ها را فقط از `alert_fields` (و چند جای محدود) می‌خواند. Splunk RBA فیلدهای `risk_object` و `risk_object_type` را در سطح بالای `llm_payload` قرار می‌دهد. بدون خواندن آن، هشدار Risk هیچ host/user معتبری نداشت و `_primary_entity_token` به fallback یعنی `entity:unknown:<alert_id>` می‌رسید. چون `alert_id` برای هر ردیف یکتاست، سه هشدار یک قاعده روی یک host سه کلید جدا می‌گرفتند.

#### علت ۳ — ناهمخوانی نرمال‌سازی host/context

در `services/api/app/services/alert_views.py` تابع `derived_host_expr` و `_short_host` IPها را مثل FQDN با نقطه می‌بریدند و GUIDها را host می‌پذیرفتند. در `AlertsView.tsx` نیز خط زمینه برای هشدارهای هویتی فیلدهای `src_ip`، `app` و `country` را نشان نمی‌داد و ترتیب بخش‌ها باعث می‌شد technique هنگام بریده شدن `truncate` از دست برود.

### دامنه و محدودیت‌ها

- تغییرات بدون migration و روی خواندن/پردازش موجود انجام شد.
- رکوردهای قدیمی دیتابیس تا اجرای دوباره «Remove duplicates» با کد جدید گروه‌بندی نمی‌شوند.
- اتصال مستقیم به Postgres در محیط بررسی ممکن نبود؛ بررسی با API زنده انجام شد: `GET /api/v1/alerts?page_size=500&duplicates=hide` (۴۱۲ ردیف) و endpoint جزئیات هر alert.
- کلید dedupe بدون تأیید کاربر تغییر نکرد؛ تغییر این بار با تأیید کاربر انجام شد (`docs/plans/PLAN-20261219-1040-alerts-page-redesign-remaining.md` می‌گوید کلید dedupe بدون تأیید مالک تغییر نکند).
- dedupe خودکار برای alertهای جدید و کنترل «Group by» اضافه نشد.
- تست `services/agents/tests/test_fused_alert_worker.py` اجرا نشد چون `langchain_core` در محیط نصب نیست. تست بصری UI انجام نشد.

## خلاصه

بخش زیادی از تکرارها رفتار درست است (entity متفاوت یا بازه زمانی متفاوت یا فیلد مادی متفاوت). اما دو باگ واقعی در کلید dedupe پیدا شد و اصلاح شد:

1. فیلدهای متغیر سطح ردیف مثل `status` وارد outcome و کلید dedupe می‌شدند.
2. هویت alertهای Risk-Based Alerting از `risk_object` سطح بالای `llm_payload` استفاده نمی‌کرد و به `entity:unknown:<id>` تبدیل می‌شد.

## دسته‌بندی یافته‌های داده زنده

| دسته | نمونه | نتیجه بررسی | قضاوت |
|---|---|---|---|
| C: باگ `status` در کلید | Ngrok Reverse Proxy روی `win-host-mhaag-attack-range-622` | هر دو `event_time=2026-12-06T17:04:05Z`، همان host، `reply_code_id=0`، فقط `status` یکی `new` و دیگری `in_progress` بود؛ کلید قدیمی در `outcome` مقدار `new\|status:0` و `in_progress\|status:0` داشت | باگ تأیید شد؛ اصلاح شد |
| C: باگ هویت Risk | Risk - 24 Hour Risk Threshold Exceeded روی `win-dc-892` | سه ردیف در بازه ۱۰ دقیقه‌ای؛ تنها تفاوت `primary_entity` به شکل `entity:unknown:<alert_id>` بود چون `risk_object` در `llm_payload` سطح بالا بود و خوانده نمی‌شد | باگ تأیید شد؛ اصلاح شد |
| فیلد مادی متفاوت | Windows Possible Credential Dumping روی `win-dc-177` | هر سه در یک case و یک زمان؛ `outcome` برابر `0x1000`، `0x1400`، `0x1038` (granted_access متفاوت) | جدا ماندن درست است |
| فیلد مادی متفاوت | System User Discovery With Whoami روی `win-dc-291` | `action=success` در برابر `blocked` و لیست کاربران متفاوت | جدا ماندن درست است |
| فیلد مادی متفاوت | Ngrok روی `win-dc-*` | `reply_code_id=0` در برابر `9501` و query متفاوت | جدا ماندن درست است |
| B: burst زمانی متفاوت | HTTP C2، PaperCut، Kerberoasting | فاصله رویدادها حدود ۳۸ تا ۳۹ دقیقه، بیرون از پنجره ۱۵ دقیقه‌ای | جدا ماندن منطقی است، ولی نمایش آن برای تحلیل‌گر پراکنده است |
| A: entity متفاوت | PowerShell 4104 روی دو host مختلف؛ C2 Named Pipe روی سه host | host متفاوت | جدا ماندن درست است |

### تأیید کلید جدید روی داده زنده

- Ngrok `4ba483a8...` و `e6842e1e...`: هر دو الان کلید `alert:v2:b3854b1c5ef16488eff...` می‌گیرند.
- سه alert Risk روی `win-dc-892`: همگی کلید `alert:v2:2272b01965e0bfa...` می‌گیرند.
- PowerShell 4104 روی `win-dc-tcontreras-attack-range-677` (`ab73617b...` و `ff598ad7...`): کلید یکسان `alert:v2:87716d83ab37bd3...`.

## تغییرات کد

### 1. کلید dedupe

- در `services/api/app/services/dedup/alert_identity.py`:
  - `_outcome_discriminator` فقط محتوای رویداد را می‌بیند و فیلدهای متغیر سطح ردیف (`status`، `funnel_stage`، `correlation_decision_reason`، `disposition`، `severity`، `case_id`، `canonical_alert_id`، `occurrence_count`، timestampها و فیلدهای AI/assigned/snooze) را با `_MUTABLE_ROW_FIELDS` حذف می‌کند.
  - `extract_identity_entities` از `risk_object`/`risk_object_type` سطح بالای `llm_payload` استفاده می‌کند.
  - پردازش فیلدهای آرایه‌ای (مثل `user` و `src` در Okta) اضافه شد.
  - GUID به‌عنوان host رد می‌شود.
- در `services/api/app/services/exact_dedupe.py`:
  - helper `merged_alert_status` اضافه شد و status فعال‌تر روی winner می‌ماند (مثلاً `new` + `in_progress` ← `in_progress`).
  - `correlation_decision_reason` از SELECT حذف شد چون دیگر ورودی کلید نیست.
- نسخه‌های `outcome_identity.py` در API (`services/api/app/_vendor/outcome_identity.py`)، agents (`services/agents/app/core/outcome_identity.py`) و correlation (`services/correlation/app/services/outcome_identity.py`) یکسان شدند (نسخه correlation یکسان‌سازی status داشت و در دو نسخه دیگر نبود).

### 2. خط زمینه

- IP دیگر مثل FQDN کوتاه نمی‌شود (`10.0.76.64` به `10` تبدیل نمی‌شود)؛ هم در Python و هم در SQL (`derived_host_expr`).
- GUID دیگر host/artifact نمی‌شود (نمونه Okta Multiple Users).
- artifact فقط IP معتبر از فیلدهای مقصد می‌گیرد؛ FQDN تکراری host دیگر artifact نمی‌شود.
- برای alertهای هویتی/ابری فیلدهای `src_ip`، `app` و `country`派生 شد و UI خط زمینه را به شکل user · src IP · app · country · technique نشان می‌دهد.
- SID خام در نمایش فشرده می‌شود (`s-1-5-21-…-500`) و tooltip مقدار کامل را نگه می‌دارد.
- ترتیب خط زمینه طوری شد که technique قبل از artifact بیاید و با بریده شدن `truncate` از دست نرود.
- بخش‌های تکراری خط زمینه حذف می‌شوند.

## هشدار نگهداری — چه چیزی را اشتباه تغییر ندهید

این بخش برای جلوگیری از تکرار باگ «تغییر اشتباه کد» است. حتی اگر این سند را نخوانید، کامنت‌های کنار کد همین قواعد را تکرار می‌کنند:

1. **فیلدهای چرخه حیات ردیف را به کلید dedupe اضافه نکنید:** `status` (ستون alert، نه `status_code` رویداد)، `funnel_stage`، `correlation_decision_reason`، `disposition`، `severity`، `case_id`، `canonical_alert_id`، `occurrence_count`، `snoozed_*`، `assigned_to_id` و timestampها نباید وارد `_outcome_discriminator` یا `alert_logical_key_parts` شوند. این فیلدها در `_MUTABLE_ROW_FIELDS` حذف می‌شوند؛ حذف یا کم کردن آن‌ها باگ Ngrok را برمی‌گرداند.
2. **`extract_outcome_discriminator` را با ردیف خام alert صدا نزنید:** همیشه اول فیلدهای متغیر ردیف را حذف کنید (الگوی `_outcome_discriminator` در `alert_identity.py`). در `outcome_identity.py`، `status`/`status_code`/`http_status` عمداً به‌عنوان outcome **رویداد** هستند (مثل 200 در برابر 404) و باید هشدارها را جدا کنند؛ این را با `alerts.status` سطح ردیف اشتباه نگیرید.
3. **خواندن `risk_object`/`risk_object_type` از سطح بالای `llm_payload` را حذف نکنید:** بدون آن، هشدارهای RBA به `entity:unknown:<id>` برمی‌گردند و هر ردیف جدا می‌شود.
4. **`_ALERT_ACTIVE_RANK` و `merged_alert_status` را حذف نکنید:** وضعیت‌های چرخه حیات بعد از گروه‌بندی روی winner ادغام می‌شوند، نه اینکه وارد کلید شوند.
5. **GUID را host یا artifact نکنید و IP را با نقطه نشکنید:** در `_norm_host`، `_short_host`، `derived_host_expr` و `buildContextParts` این رفتار عمدی است.
6. **معافیت `rule.status` / `output_fields` کاتالوگ را نگه دارید:** متادیتای کاتالوگ قاعده وارد outcome نباید بشود؛ در مقابل `status_code` واقعی رویداد باید کلید را جدا کند.
7. **سه نسخه `outcome_identity.py` را هم‌زمان و یکسان تغییر دهید** (API، agents، correlation).

### قفل‌های محافظ در تست

قبل از هر تغییر در این ناحیه این تست‌ها را اجرا کنید؛ همه باید پاس شوند:

```bash
cd services/api && .venv/Scripts/python.exe -m pytest tests/test_dedup_three_layer.py tests/test_exact_dedupe.py -q
cd services/correlation && .venv/Scripts/python.exe -m pytest tests/test_observations.py tests/test_merge_truncated_observations.py -q
```

تست‌های کلیدی `services/api/tests/test_dedup_three_layer.py`:
- `test_mutable_row_state_does_not_split_identity`
- `test_mutable_row_state_keeps_material_outcome_split`
- `test_catalog_rule_metadata_status_and_output_fields_do_not_split_identity`
- `test_event_status_code_still_splits_identity`
- `test_dedupe_winner_keeps_most_active_status`
- `test_risk_alert_uses_top_level_risk_object_for_identity`
- `test_guid_dest_is_not_host_and_list_fields_are_flattened`
- `test_artifact_skips_guid_and_fqdn_host_and_keeps_ip`

## بررسی migration 116 و کاتالوگ قواعد

- `services/api/migrations/116_correlation_rule_catalog_seed.sql` شامل ۲۱۸۱ قاعده است.
- ستون `status` کاتالوگ فقط وضعیت خود قاعده است (`production` / `experimental` / `deprecated`) و در `llm_payload` قرار نمی‌گیرد.
- ۲۵۱ قاعده `status` را در `output_fields` دارند، ولی در داده زنده `alert_fields.status` برای آن‌ها خالی است؛ در query مربوط به Splunk هم فیلد `status` از `rule_specific_json` حذف می‌شود.
- فیلدی با نام دقیق `output` در کاتالوگ وجود ندارد؛ فقط `output_tokens`، `total_output_tokens`، `has_output` و `has_suspicious_output` وجود دارد که جزو outcome markers نیستند و کلید را تغییر نمی‌دهند.
- تست regression اضافه شد که نشان می‌دهد `rule.status` کاتالوگ و فیلدهای output کلید را عوض نمی‌کنند، ولی `status_code` واقعی رویداد هنوز کلید را جدا می‌کند.

## بررسی فایل‌های پلن

- `docs/plans/PLAN-20261217-1713-case-member-dedupe-and-witness-hardening.md` (خط ۴۲ و ۷۱) صریحاً `status` و `correlation_decision_reason` را داخل ورودی کلید dedupe گذاشته بود. همین مورد باعث باگ Ngrok شد. طبق قانون پروژه پلن ویرایش نشد.
- `docs/plans/PLAN-20261219-1040-alerts-page-redesign-remaining.md` می‌گوید کلید dedupe بدون تأیید مالک تغییر نکند؛ این تغییر با تأیید کاربر انجام شد.
- پلن محلی `PLAN-alerts-page-default-views-and-filters` (خارج از مخزن git) تغییر کلید dedupe را خارج از آن کار و در آیتم جداگانه گذاشته بود.

## تست‌ها و محدودیت‌ها

- `services/api`: تست‌های `test_dedup_three_layer.py` و `test_exact_dedupe.py` ← **۷۲ passed**.
- `services/correlation`: تست‌های `test_observations.py` و `test_merge_truncated_observations.py` ← **۲۶ passed**.
- `apps/web`: `pnpm type-check` ← **پاس**.
- تست `services/agents/tests/test_fused_alert_worker.py` اجرا نشد چون `langchain_core` در محیط نصب نیست.
- تست بصری UI انجام نشد.
- اتصال مستقیم به Postgres در این محیط ممکن نبود؛ بررسی با API زنده انجام شد.
- رکوردهای قدیمی در دیتابیس تا اجرای دوباره «Remove duplicates» با کد جدید گروه‌بندی نمی‌شوند.
- dedupe خودکار برای alertهای جدید و کنترل «Group by» اضافه نشد.

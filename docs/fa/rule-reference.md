# مرجع قواعد NaaB Gate

خلاصهٔ فارسی؛ فرادادهٔ کامل هر قاعده (منطق تشخیص، سناریوهای مثبت کاذب و مثال‌ها) در
رجیستری `rules/registry/rules.json` و نسخهٔ انگلیسی `docs/en/rule-reference.md` است.
شدت/اطمینان، توصیف امضاست نه سطح امنیت کلی شما. هر قاعده به‌صورت جداگانه قابل استثناست
(به configuration.md مراجعه کنید).

## قواعد هسته (30 قاعده، به‌طور پیش‌فرض فعال؛ رجیستری 1.1.2)

| شناسه | قاعده | هدف بررسی | شدت/اطمینان |
|---|---|---|---|
| NG-001 | بایت تهی یا توالی CRLF تزریق هدر در رشتهٔ کوئری | QUERY_STRING | high/high |
| NG-002 | توالی پیمایش مسیر در کوئری (`../` و شکل‌های کدگذاری‌شده) | QUERY_STRING | high/medium |
| NG-003 | عبارت UNION SELECT در کوئری | QUERY_STRING | high/high |
| NG-004 | توابع تأخیر زمانی SQL مانند BENCHMARK و SLEEP | QUERY_STRING | high/high |
| NG-005 | ارجاع به information_schema و LOAD_FILE/OUTFILE | QUERY_STRING | high/high |
| NG-006 | توتولوژی بولی مانند `OR 1=1` | QUERY_STRING | high/medium |
| NG-007 | تگ script در کوئری | QUERY_STRING | high/high |
| NG-008 | طرح `javascript:` در کوئری | QUERY_STRING | medium/medium |
| NG-009 | تزریق هندلر رویداد HTML مانند `onerror=` | QUERY_STRING | high/medium |
| NG-010 | دسترسی به سوپرگلوبال‌های PHP مانند `$_GET` | QUERY_STRING | high/high |
| NG-011 | فراخوانی توابع اجرای کد سرور مانند `eval(` و `shell_exec(` | QUERY_STRING | high/medium |
| NG-012 | پروب php://filter و expect:// | QUERY_STRING | high/medium |
| NG-013 | فایل‌های حساس سیستمی در کوئری (etc/passwd و…) | QUERY_STRING | high/high |
| NG-014 | کدگذاری بیش‌ازحد UTF-8 و %u قدیمی | QUERY_STRING | medium/medium |
| NG-015 | رشتهٔ کوئری بیش‌ازحد بزرگ (≥ 8192) | QUERY_STRING | medium/medium |
| NG-016 | شکل‌های پیمایش در خط درخواست خام (THE_REQUEST) | THE_REQUEST | high/high |
| NG-017 | براکت‌های کدگذاری‌شده `%3C`/`%3E` در مسیر درخواست | THE_REQUEST | medium/medium |
| NG-018 | دسترسی به فایل `.env` (قالب‌های example مستثنا) | REQUEST_URI | critical/high |
| NG-019 | دسترسی به متادیتای کنترل نسخه و اعتبارنامه (`.git`، `.aws`، `.ssh` و…) | REQUEST_URI | high/high |
| NG-020 | دسترسی مستقیم به `.htaccess`/`.htpasswd` | REQUEST_URI | high/high |
| NG-021 | فایل‌های دامپ پایگاه‌داده و پشتیبان | REQUEST_URI | high/medium |
| NG-022 | فایل‌های پیکربندی سرور و `wp-config.php` | REQUEST_URI | high/medium |
| NG-023 | پروب phpinfo | REQUEST_URI | medium/high |
| NG-024 | URI بیش‌ازحد بزرگ (≥ 8192) | REQUEST_URI | medium/medium |
| NG-025 | بایت تهی/CRLF در هدر Cookie | HTTP_COOKIE | medium/medium |
| NG-026 | متد TRACK (فقط؛ TRACE و CONNECT رفتار هستهٔ آپاچی‌اند) | REQUEST_METHOD | medium/high |
| NG-027 | امضاهای تزریق در مسیر URI | REQUEST_URI | high/medium |
| NG-028 | مسیر باینری سیستمی یا `/etc/passwd` در URI | REQUEST_URI | high/high |
| NG-029 | بک‌اسلش خام در مسیر درخواست | THE_REQUEST | medium/medium |
| NG-030 | توالی تزریق دستور شل در کوئری (مانند `|whoami` و `;id`) | QUERY_STRING | high/medium |

## ماژول اختیاری بات‌ها (NG-101 تا NG-103)

به‌طور پیش‌فرض **غیرفعال** و فقط با افزودن فایل `bots.htaccess.optional` فعال می‌شود:

| شناسه | قاعده | هدف بررسی | شدت/اطمینان |
|---|---|---|---|
| NG-101 | امضاهای اسکنر آسیب‌پذیری در User-Agent | HTTP_USER_AGENT | low/medium |
| NG-102 | بایت تهی/CRLF در User-Agent | HTTP_USER_AGENT | low/medium |
| NG-103 | امضاهای تزریق در Referer | HTTP_REFERER | low/low | `curl`، مرورگرها و خزنده‌های موتور جستجو هرگز
مسدود نمی‌شوند؛ User-Agent و Referer قابل جعل‌اند و این ماژول فقط کاهش نویز است.

## برخوردهای شناخته‌شدهٔ مثبت کاذب

- نقاط پایانی جستجو که عین عبارت‌های حمله را دارند («union select» و…) — استثنای محدوده‌دار همان قاعده فقط روی همان مسیر.
- ابزارهای مدیریت پایگاه‌داده با خروجی GET (مانند phpMyAdmin) برای NG-005.
- دانلودهای عمومی با نام backup/dump (NG-021) یا مسیرهای آموزشی مانند `/bin/bash/…` ‏(NG-028) — تغییر نام یا استثنای محدوده‌دار.
- برنامه‌هایی که مسیر فایل‌سیستم را در GET می‌فرستند (NG-002) یا HTML خام در GET می‌پذیرند (NG-007/009).
- URLهای امضاشدهٔ بسیار بزرگ (NG-015/024) — انتقال به POST ترجیح دارد.

جزئیات و مثال‌های مثبت/منفی هر قاعده در رجیستری است و با آپاچی واقعی آزمایش می‌شود.

## مثبت کاذب شناخته‌شدهٔ NG-030

لیست‌های جداشده با `|` یا `;` که عضوشان یک واژهٔ دستوری است (`dog|cat`،
`sort|head`، `;env`، `|find`، `;echo …`) و متن جست‌وجویی که اسنیپت شل نقل می‌کند،
به‌صورت عمدی مطابقت می‌کنند — فهرست دستورها واژه‌های روزمره (env، echo، find،
head، tail، ps، dig، eval، exec) را هم شامل می‌شود. فقط روی همان مسیر، استثنای
محدود برای NG-030 بگذارید.


## ماژول اختیاری محدود کوکی (NG-104 تا NG-106)

پیش‌فرض **غیرفعال** است و فقط با افزودن `cookie.htaccess.optional` در آپاچی یا
`--with-cookie` در Nginx فعال می‌شود:

| ID | قانون | هدف | شدت/اطمینان |
|---|---|---|---|
| NG-104 | بار اسکریپت یا رویداد در هدر Cookie | HTTP_COOKIE | medium/medium |
| NG-105 | بار تزریق SQL در هدر Cookie | HTTP_COOKIE | medium/medium |
| NG-106 | بار traversal یا stream-wrapper در هدر Cookie | HTTP_COOKIE | medium/low |

فقط پس از تست staging/monitor فعال شود؛ کوکی نشست/توکن و ترجیحات مستعد مثبت
کاذب‌اند و کوکی کامل هرگز نباید لاگ شود.

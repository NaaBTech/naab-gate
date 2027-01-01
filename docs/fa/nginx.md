# نسخهٔ Nginx

نسخهٔ Nginx از همان رجیستری مرکزی قواعد (`rules/registry/rules.json`) ساخته می‌شود و
با مکانیزم بومی Nginx (`map` + گیت واحد `return 403`) اجرا می‌شود؛ ترجمهٔ مکانیکی سینتکس
آپاچی نیست و مستقل تست می‌شود.

## فایل‌های تولیدشده

- `dist/nginx/naab-gate-mode.conf` (داخل `http {}`): نگاشت حالت اجرا (`blocking` پیش‌فرض، `monitor`، `disabled`).
- `dist/nginx/naab-gate-exclusions-maps.conf` (داخل `http {}`): استثناهای تولیدشده از `config/nginx/exclusions.json`.
- `dist/nginx/naab-gate-maps.conf` (داخل `http {}`): نگاشت قواعد هسته.
- `dist/nginx/naab-gate-server.conf` (داخل `server {}`): ارزیابی قواعد و گیت واحد `return 403`.
- اختیاری: `naab-gate-bots-*.conf` (NG-101 تا NG-103)، `naab-gate-cookie-*.conf` (NG-104 تا NG-106، با `--with-cookie`)، `naab-gate-hardening.conf` و `naab-gate-logging.conf` (لاگ JSON).

## نصب خودکار و ایمن (پیشنهادی)

ابزار `scripts/install_nginx.py` به‌صورت پیش‌فرض در حالت dry-run اجرا می‌شود:

```bash
python scripts/install_nginx.py discover
python scripts/install_nginx.py install --nginx-conf /etc/nginx/nginx.conf --server-conf /etc/nginx/sites-enabled/example.conf
python scripts/install_nginx.py install --nginx-conf /etc/nginx/nginx.conf --server-conf /etc/nginx/sites-enabled/example.conf --yes
# ریلود فقط به‌صورت صریح و پس از موفقیت nginx -t:
python scripts/install_nginx.py install --nginx-conf /etc/nginx/nginx.conf --server-conf /etc/nginx/sites-enabled/example.conf --yes --reload
```

زیرفرمان‌های دیگر: `status` و `verify` فقط خواندنی‌اند (`--nginx-conf` لازم است و `--yes` ندارند)؛ `remove` به‌صورت پیش‌فرض dry-run است و با `--yes` اعمال می‌شود. این ابزار پشتیبان
می‌گیرد، با `nginx -t` اعتبارسنجی می‌کند و در صورت خطا تغییرات را به‌صورت خودکار برمی‌گرداند.

## نصب دستی

```nginx
# داخل http {}:
include /path/to/naab-gate/dist/nginx/naab-gate-mode.conf;
include /path/to/naab-gate/dist/nginx/naab-gate-exclusions-maps.conf;
include /path/to/naab-gate/dist/nginx/naab-gate-maps.conf;
# اختیاری:
# include /path/to/naab-gate/dist/nginx/naab-gate-logging.conf;

# داخل هر server {} برای محافظت:
include /path/to/naab-gate/dist/nginx/naab-gate-server.conf;
# اختیاری سخت‌گیری:
# include /path/to/naab-gate/dist/nginx/naab-gate-hardening.conf;
# اختیاری بات‌ها:
# include /path/to/naab-gate/dist/nginx/naab-gate-bots-server.conf;
```

نگاشت متغیرها: `QUERY_STRING` ← `$args`، `REQUEST_URI` ← `$uri` (مسیر رمزگشایی و
نرمال‌شده)، `THE_REQUEST` ← `$request_uri` (شکل خام)، هدرها ←
`$http_cookie`/`$http_user_agent`/`$http_referer`، متد ← `$request_method`.

```bash
nginx -t && nginx -s reload
curl -o /dev/null -w "%{http_code}\n" https://YOUR-SITE/                                  # 200
curl -o /dev/null -w "%{http_code}\n" "https://YOUR-SITE/?id=1%20UNION%20SELECT%201"      # 403
```

## حالت‌های اجرا و لاگ JSON

حالت‌های پشتیبانی‌شده: `blocking` (پیش‌فرض، خطای مقدار نامعتبر به آن برمی‌گردد)، `monitor`
(ثبت `would_block` بدون مسدودسازی) و `disabled`. جزئیات کامل قالب JSON، حذف پارامترهای
حساس و `set_real_ip_from`: [modes-and-logging.md](modes-and-logging.md).

## استثناهای کاربرمحور (ماندگار در بازتولید)

فایل‌های `dist/nginx/*.conf` را دستی ویرایش نکنید. استثناهای محدوده‌دار را بر اساس
`rule`، `hosts`، `methods`، `path_prefix` و `reason` در `config/nginx/exclusions.json`
تعریف کنید و سپس اجرا کنید:

```bash
python scripts/nginx_exclusions.py --check
python scripts/build.py
```

## محدودیت‌ها

- همان محدودیت‌های نسخهٔ آپاچی: بدون بازرسی بدنهٔ POST، بدون امتیازدهی/محدودسازی نرخ.
- قواعد طول (NG-015/024) فقط وقتی عمل می‌کنند که `large_client_header_buffers` بالا رفته باشد؛ در غیر این صورت خود Nginx با 414 رد می‌کند.
- خط مبنای قبلی روی Nginx 1.31.11، اجرای محلی 2026-12-28 روی Nginx 1.24.0 و CI لینوکس برای درخت ادغام‌شدهٔ v1.1 تست شده است. درخت‌های 1.1.1/1.1.2 منتشرنشده‌اند و هنوز تأیید CI راه دور روی کامیت ادغام دقیق خود را می‌خواهند.
- توجه: Nginx در هر درخواست همهٔ regexهای `map` را ارزیابی می‌کند، حتی در حالت `disabled` و برای قواعد استثناشده؛ `disabled` اجرا (enforcement) را متوقف می‌کند، نه هزینهٔ regex را.
- فایل‌های اختیاری کوکی: `naab-gate-cookie-maps.conf` داخل `http {}` و `naab-gate-cookie-server.conf` داخل `server {}` (با `--with-cookie`)؛ فایل‌های اختیاری بات‌ها: `naab-gate-bots-maps.conf` داخل `http {}` و `naab-gate-bots-server.conf` داخل `server {}` (با `--with-bots`)؛ سخت‌گیری با `--with-hardening` و لاگ با `--with-logging` فعال می‌شوند.
- LiteSpeed/OpenLiteSpeed همچنان **آزمایشی / تأییدنشده**‌اند؛ فقط تست staging و ادعای پشتیبانی نمی‌شود.

جزئیات انگلیسی: `docs/en/nginx.md` و رکوردهای تصمیم: `docs/architecture/nginx-edition.md` و `docs/architecture/modes-logging-exclusions.md`.

## کلیدگذاری `$server_name`

نقشهٔ حالت و نقشه‌های استثنا روی `$server_name` کلید می‌خورند که فقط اولین
`server_name` هاست مجازی منطبق است: هاست wildcard-first روی `*.example.org`
لفظی و catch-all روی `_` کلید می‌خورد. در `hosts` استثناها همین شکل‌ها و
شکل نقطهٔ انتهایی (`example.org.`) پذیرفته می‌شوند.

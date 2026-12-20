# نسخهٔ Nginx

نسخهٔ Nginx از همان رجیستری مرکزی قواعد (`rules/registry/rules.json`) ساخته می‌شود و
با مکانیزم بومی Nginx (`map` + ‏`return 403`) اجرا می‌شود؛ ترجمهٔ مکانیکی سینتکس
آپاچی نیست و مستقل تست شده است (۲۳۸ بررسی روی Nginx واقعی).

## نصب

```nginx
# داخل http {}:
include /path/to/naab-gate/dist/nginx/naab-gate-maps.conf;

# داخل هر server {} برای محافظت:
include /path/to/naab-gate/dist/nginx/naab-gate-server.conf;
```

اختیاری: فایل‌های `naab-gate-bots-*.conf` (قواعد NG-101 تا NG-103) و
`naab-gate-hardening.conf` (منع فایل‌های حساس + هدرهای امنیتی) را هم include کنید.

```bash
nginx -t && nginx -s reload
curl -o /dev/null -w "%{http_code}\n" https://YOUR-SITE/                                  # 200
curl -o /dev/null -w "%{http_code}\n" "https://YOUR-SITE/?id=1%20UNION%20SELECT%201"      # 403
```

## شناسهٔ قاعده در لاگ

```nginx
log_format naabgate '$time_iso8601 $request_method $request_uri $status $naab_rule';
access_log /var/log/nginx/naabgate-access.log naabgate;
```

در ابتدای هر `server {}` محافظت‌شده بنویسید: `set $naab_rule "";`

## استثنا

در Nginx مکانیزم معادل E-flag آپاچی وجود ندارد؛ برای استثنای یک قاعده، هم بلوک `map`
و هم خط `if` مربوط به آن را در کپی محلی خودتان کامنت کنید (بازتولید با بیلد آن‌ها را
برمی‌گرداند).

## محدودیت‌ها

- همان محدودیت‌های نسخهٔ آپاچی: بدون بازرسی بدنهٔ POST، بدون امتیازدهی/محدودسازی نرخ.
- قواعد طول (NG-015/024) فقط وقتی عمل می‌کنند که `large_client_header_buffers` بالا رفته باشد؛ در غیر این صورت خود Nginx با 414 رد می‌کند.
- روی Nginx 1.31.11 (محلی) و CI لینوکس تست شده است. LiteSpeed/OpenLiteSpeed همچنان **تأییدنشده**‌اند و ادعایی دربارهٔ آن‌ها نمی‌شود.

جزئیات انگلیسی: `docs/en/nginx.md` و رکورد تصمیم: `docs/architecture/nginx-edition.md`.

# لاگ‌گیری و عیب‌یابی

## با `.htaccess` تنها (هاست اشتراکی)

- **لاگ دسترسی:** هر درخواست مسدودشده با وضعیت `403` و URL ثبت می‌شود؛ شناسهٔ قاعده در آن نیست.
- **لاگ خطای آپاچی:** مسدودی‌های rewrite به‌طور پیش‌فرض لاگ نمی‌شوند. با دسترسی سرور می‌توانید
  موقتاً `LogLevel warn rewrite:trace3` بگذارید — بسیار پرحجم است و فقط برای پنجرهٔ کوتاه عیب‌یابی.

## با دسترسی سرور (پیشنهادی)

هر قاعده هنگام انطباق متغیرهای `NAAB_GATE_RULE`، `NAAB_GATE_SEVERITY`،
`NAAB_GATE_CONFIDENCE`، `NAAB_GATE_CATEGORY`، `NAAB_GATE_MODE` و `NAAB_GATE_DECISION`
(`blocked` یا `would_block`) را ست می‌کند. برای لاگ JSON ساخت‌یافته بدون رشتهٔ کوئری
(`%U` به‌جای `%U%q`)، از قالب آمادهٔ `dist/apache/naab-gate-logging.conf` (آپاچی) یا
`dist/nginx/naab-gate-logging.conf` (Nginx) استفاده کنید. جزئیات کامل:
[modes-and-logging.md](modes-and-logging.md).

## چه چیزهایی هرگز لاگ نمی‌شود

گذرواژه‌ها، هدر `Authorization`، کوکی کامل، توکن نشست، رشته‌های کوئری (در قالب JSON
پیش‌فرض) و بدنهٔ POST توسط NaaB Gate لاگ نمی‌شوند. در فرمت سفارشی خودتان هم آن‌ها را
اضافه نکنید.

## حالت `monitor` (فقط تشخیص) و عیب‌یابی امن

حالت `monitor` درخواست‌های مشکوک را بدون مسدودسازی با تصمیم `would_block` ثبت می‌کند.
توجه: در هاست اشتراکیِ صرفاً `.htaccess`، ثبت فایل لاگ JSON ساخت‌یافته همچنان نیازمند
دسترسی `CustomLog` در سطح سرور/VHost است. روند ایمن: فعال‌کردن `monitor` یا کلید خاموش
اضطراری، بررسی لاگ JSON، افزودن استثنای محدوده‌دار، سپس بازگشت به `blocking`.
جزئیات انگلیسی: `docs/en/logging.md`.

## ارسال به syslog و Fail2ban

لاگ JSON امنیتی را می‌توان به‌جای فایل (یا کنار آن) به syslog فرستاد؛ محتوای
لاگ عوض نمی‌شود (بدون رشتهٔ کوئری، کوکی، `Authorization` و بدنهٔ POST).
در Nginx داخل `server {}`:

```nginx
access_log syslog:server=unix:/dev/log,tag=naab_gate,nohostname naabgate_json if=$naab_log;
```

در آپاچی (سطح سرور/VirtualHost، کنار `LogFormat` آماده):

```apache
CustomLog "|/usr/bin/logger -t naab-gate -p local1.info" naabgate_json env=NAAB_GATE_RULE
```

برای Fail2ban (ممنوعیت موقت IPهای تکراری) فقط خطوط
`decision":"blocked"` را match کنید، هرگز `would_block` (حالت monitor نباید
کسی را بن کند):

```ini
# /etc/fail2ban/filter.d/naab-gate.conf
[Definition]
failregex = ^.*"client_ip":"<HOST>".*"mode":"blocking","decision":"blocked"\}$
ignoreregex =
```

جیل نمونه با `maxretry = 10` و `bantime = 1h` و مسیر لاگ JSON خودتان در
نسخهٔ انگلیسی آمده است؛ محافظه‌کار شروع کنید، چون آدرس NAT/پروکسی مشترک
می‌تواند کاربران نامرتبط را با هم بن کند و پشت CDN، `client_ip` فقط وقتی
IP واقعی است که `mod_remoteip` / `set_real_ip_from` با بازه‌های پروکسی
خودتان تنظیم شده باشد. قبل از فعال‌سازی با `fail2ban-regex` روی لاگ واقعی
تست کنید. جزئیات کامل: `docs/en/logging.md`.

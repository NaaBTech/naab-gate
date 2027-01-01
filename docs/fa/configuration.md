# پیکربندی NaaB Gate

هستهٔ NaaB Gate فایل پیکربندی یا وابستگی اجرایی ندارد. همهٔ تنظیمات در `.htaccess`
و **قبل از** بلوک `# BEGIN NAAB GATE` انجام می‌شود.

## استثنای هر قاعده (مدیریت مثبت کاذب)

استثناها با مکانیزم E-flag در mod_rewrite ساخته می‌شوند:

```apache
<IfModule mod_rewrite.c>
    RewriteEngine On
    # غیرفعال‌کردن قاعدهٔ NG-003 فقط در مسیر /search/ :
    RewriteCond %{REQUEST_URI} ^/search/ [NC]
    RewriteRule .* - [E=NAAB_GATE_EXCLUDE_NG003:1]
</IfModule>
```

> **توجه مهم:** از `SetEnv` برای استثنا استفاده نکنید. روی Apache 2.4.72 به‌صورت تجربی
> بررسی شده که `SetEnv` در مرحلهٔ fixup اعمال می‌شود — یعنی **بعد** از اجرای rewrite —
> و شرط‌های `%{ENV:...}` در پاس اول مقدار خالی می‌بینند؛ بنابراین استثنای SetEnv بی‌صدا
> عمل نمی‌کند. E-flag در همان پاس rewrite مقدار را ست می‌کند و روش درست است.

## حالت‌های اجرا (`blocking`، `monitor`، `disabled`)

- `blocking` (پیش‌فرض و حالت امن برای مقدار نامعتبر): مسدودسازی با کد `403`.
- `monitor`: تشخیص و ثبت `would_block` بدون مسدودسازی درخواست.
- `disabled`: عبور بدون بازرسی و بدون نیاز به حذف نصب.

در آپاچی قبل از بلوک هسته:

```apache
<IfModule mod_rewrite.c>
    RewriteEngine On
    RewriteRule .* - [E=NAAB_GATE_MODE:monitor]
</IfModule>
```

جزئیات کامل اولویت، پیکربندی Nginx و لاگ JSON: [modes-and-logging.md](modes-and-logging.md).

## کلید خاموش اضطراری

```apache
<IfModule mod_rewrite.c>
    RewriteEngine On
    RewriteRule .* - [E=NAAB_GATE_DISABLE:1]
</IfModule>
```

این میان‌بر معادل `NAAB_GATE_MODE:disabled` است و قواعد هسته و بات‌ها را موقتاً
غیرفعال می‌کند (فقط برای عیب‌یابی). پس از تشخیص، فوراً آن را حذف کنید.

## قواعد استفاده از استثنا

- ابتدا مثبت کاذب را بازتولید و قاعدهٔ مربوط را شناسایی کنید ([troubleshooting.md](troubleshooting.md)).
- محدوده را تا حد امکان کوچک نگه دارید (پیشوند مسیر، نه کل سایت).
- پس از استثنا، هم درخواست سالم و هم یک درخواست مشکوک مشابه را دوباره آزمایش کنید.

## ماژول‌های اختیاری

| فایل | محتوا |
|---|---|
| `cookie.htaccess.optional` | قواعد NG-104 تا NG-106 — بازرسی محدود بار کوکی (اسکریپت/رویداد، SQLi و traversal/wrapper)؛ پیش‌فرض خاموش و فقط پس از تست staging/monitor فعال شود؛ کوکی کامل هرگز لاگ نشود |
| `bots.htaccess.optional` | قواعد NG-101 تا NG-103 — امضاهای اسکنرها در User-Agent؛ فقط کاهش نویز، هرگز `curl` و خزنده‌های موتور جستجو را مسدود نمی‌کند |
| `hardening.htaccess.optional` | منع دسترسی به `.env`، دامپ‌ها و لاگ‌ها، `Options -Indexes` و هدرهای امنیتی — نیازمند مجوزهای `AllowOverride` بیشتر؛ روی استیجینگ آزمایش شود |
| `wordpress.htaccess.optional` | منع `readme.html` و نصب‌کنندهٔ وردپرس پس از راه‌اندازی |

## کارهایی که نباید انجام دهید

- الگوهای داخل بلوک تولیدشده را دستی ویرایش نکنید؛ تغییرات قاعده باید در
  `rules/registry/rules.json` اعمال و با `python scripts/build.py` تولید شود.
- یک دیوار آتش امضایی دیگر (مثل 8G/7G) را کنار NaaB Gate در همان فایل قرار ندهید.

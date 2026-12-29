# NaaB Gate — دیوار آتش سبک درخواست‌های وب

**NaaB Gate** یک دیوار آتش مستقل و سبک برای درخواست‌های HTTP است که توسط **NaaB Tech**
توسعه یافته است.

> درخواست‌های مخرب را قبل از رسیدن به برنامه‌تان متوقف کنید.

## وضعیت نسخه

**آخرین نسخهٔ منتشرشده:** نسخهٔ پایدار `1.0.0` (تگ `v1.0.0` روی کامیت `9057be7`؛
GitHub Actions CI `50745004015` سبز: 39/39 آزمون واحد، 309/309 یکپارچه‌سازی Apache،
290/290 یکپارچه‌سازی Nginx؛ دارایی‌های انتشار با دانلود و SHA-256 تأیید شده‌اند).
**نسخهٔ فعلی این درخت: `1.1.2`** (2026-12-28؛ هنوز تگ یا منتشر نشده و `1.1.0` نیز هرگز منتشر نشد — آخرین نسخهٔ
منتشرشده همان `1.0.0` بالاست). افزودن حالت‌های اجرا (`blocking`، `monitor`،
`disabled`)، لاگ JSON ساخت‌یافته، استثناهای کاربرمحور Nginx، نصب‌کنندهٔ خودکار و ایمن
Nginx (`scripts/install_nginx.py`)، کورپوس مستقل حمله/سالم، تست fuzz قطعی، بررسی ایمنی
regex، ارزیابی مستقل کیفیت قواعد، اعتبارسنجی متادیتا و مستندات حفاظت پیشرفتهٔ اختیاری
(ModSecurity/CRS بدون وابستگی اجباری).
استیجینگ واقعی وردپرس 7.2 + ووکامرس 11.4.1 راستی‌آزمایی شده است (56 فلو، بدون مثبت
کاذب تأییدشده). آزمایش طولانی‌مدت ترافیک شبه‌تولید همچنان باقی مانده است.
LiteSpeed/OpenLiteSpeed همچنان **تأییدنشده**‌اند و پشتیبانی از آن‌ها ادعا نمی‌شود.
جزئیات در `CHANGELOG.md` آمده است.

## این محصول چیست؟

NaaB Gate درخواست‌های مشکوک را در سطح وب‌سرور (Apache 2.4 یا Nginx) و قبل از اجرای برنامه — بدون
نیاز به PHP، پایگاه‌داده یا دسترسی روت (در نسخهٔ آپاچی) — مسدود می‌کند. برای سایت‌های شخصی و تجاری،
WordPress، برنامه‌های PHP و هاست اشتراکی طراحی شده است.

## محدودیت مهم (حتماً بخوانید)

نسخه `.htaccess` فقط **آدرس URL، رشتهٔ کوئری و چند هدر منتخب** را بررسی می‌کند و
**بدنهٔ درخواست (داده‌های POST)** را نمی‌بیند. این محصول جایگزین ModSecurity نیست و
محافظت کامل در برابر همهٔ حملات SQL Injection‏، XSS یا RCE را ادعا نمی‌کند.
فهرست کامل محدودیت‌ها: [limitations.md](limitations.md)

## شروع سریع

1. از فایل `.htaccess` فعلی خود نسخهٔ پشتیبان بگیرید.
2. بلوک هسته را طبق [installation.md](installation.md) نصب کنید.
3. با چند درخواست نمونه بررسی کنید: صفحه اصلی باید `200` و درخواست آزمایشی
   `/.env` باید `403` برگرداند.

## مستندات

- راهنمای ساده (شروع از اینجا): [simple-guide.md](simple-guide.md)
- نصب: [installation.md](installation.md)
- پیکربندی و استثناهای هر قاعده: [configuration.md](configuration.md)
- حالت‌های اجرا و لاگ JSON: [modes-and-logging.md](modes-and-logging.md)
- حفاظت پیشرفتهٔ اختیاری (ModSecurity/CRS): [advanced-protection.md](advanced-protection.md)
- مرجع قواعد: [rule-reference.md](rule-reference.md)
- سخت‌گیری و هدرها: [hardening.md](hardening.md)
- وردپرس: [wordpress.md](wordpress.md)
- نسخهٔ Nginx: [nginx.md](nginx.md)
- لاگ‌گیری: [logging.md](logging.md)
- کارایی: [performance.md](performance.md)
- سازگاری پلتفرم‌ها: [compatibility.md](compatibility.md)
- محدودیت‌های امنیتی: [limitations.md](limitations.md)
- عیب‌یابی: [troubleshooting.md](troubleshooting.md)
- به‌روزرسانی و حذف: [updating-and-removal.md](updating-and-removal.md)
- جزئیات کامل انگلیسی (از جمله حالت پیشرفتهٔ سرور): `docs/en/`؛ ماتریس پوشش ترجمه‌ها:
  `docs/research/documentation-parity.md`

## مجوز

AGPL-3.0 — فایل `LICENSE` و اطلاعیه برند در `NOTICE` را ببینید.

> صفحات `docs/en/advanced.md` و `docs/en/release-process.md` فقط به انگلیسی‌اند.

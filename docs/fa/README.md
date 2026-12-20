# NaaB Gate — دیوار آتش سبک درخواست‌های وب

**NaaB Gate** یک دیوار آتش مستقل و سبک برای درخواست‌های HTTP است که توسط **NaaB Tech**
توسعه یافته است.

> درخواست‌های مخرب را قبل از رسیدن به برنامه‌تان متوقف کنید.

## وضعیت نسخه

نسخهٔ پایدار `1.0.0` (تگ `v1.0.0` روی کامیت ادغام در `main`؛ انتشار در صفحهٔ Releases).
هسته با Apache 2.4.72/2.4.54 و 2.4.68 (لینوکس/CI) آزمایش شده است (۲۸۸ بررسی یکپارچه‌سازی
آپاچی + ۲۶۹ بررسی Nginx روی `main` فعلی؛ ۲۵۸/۲۳۸ در تگ `v1.0.0`؛ GitHub Actions لینوکس با موفقیت کامل شد) و روی
استیجینگ واقعی وردپرس ۷.۲ + ووکامرس ۱۱.۴.۱ نیز راستی‌آزمایی شده است (۵۶ فلو، بدون مثبت
کاذب تأییدشده). آزمایش طولانی‌مدت ترافیک شبه‌تولید همچنان باقی مانده است.
LiteSpeed/OpenLiteSpeed همچنان **تأییدنشده**‌اند و در محدودهٔ پشتیبانی 1.0.0 نیستند.
جزئیات انتشار در `CHANGELOG.md` آمده است.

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

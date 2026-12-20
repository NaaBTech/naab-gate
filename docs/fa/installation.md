# نصب NaaB Gate

## پیش‌نیازها

- Apache 2.4 با ماژول `mod_rewrite` فعال
- فعال بودن فایل‌های `.htaccess` برای پوشهٔ سایت
- مؤثر بودن حداقل یکی از `FollowSymLinks` یا `SymLinksIfOwnerMatch` در تنظیمات پوشه
  (معمولاً توسط هاست فعال است؛ در غیر این صورت آپاچی با خطای `AH00670` اجرای
  `RewriteRule` در `.htaccess` را ممنوع می‌کند — از هاست خود بپرسید)
- فایل `.htaccess` بدون BOM باشد (ذخیره به‌صورت UTF-8 بدون BOM)؛ آپاچی فایل BOMدار را
  با خطای ۵۰۰ رد می‌کند و نصاب هم آن را به‌صورت امن رد می‌کند
- نیازی به PHP، پایگاه‌داده یا دسترسی روت نیست

## گام‌های نصب

1. **پشتیبان‌گیری:** از `.htaccess` فعلی خود یک کپی بگیرید (مثلاً
   `.htaccess.backup-2026-12-18`). همهٔ مسیرهای بازگشت به همین نسخه وابسته‌اند.
2. **روش پیشنهادی (اسکریپت نصب):**

   ```bash
   # حالت تعاملی و هدایت‌شده (ابتدا طرح را نشان می‌دهد، فقط با y اعمال می‌کند)
   python scripts/install.py

   # پیش‌نمایش بدون تغییر (Dry-run)
   python scripts/install.py install --target /path/to/site/.htaccess

   # نصب واقعی (ابتدا یک نسخهٔ پشتیبان زمان‌دار ساخته می‌شود)
   python scripts/install.py install --target /path/to/site/.htaccess --yes

   # بررسی وضعیت
   python scripts/install.py status --target /path/to/site/.htaccess
   ```

   برای مسیر مبتدی و کوتاه بدون ترمینال: [simple-guide.md](simple-guide.md).

   اسکریپت بلوک علامت‌گذاری‌شده را در ابتدای فایل و **قبل از** قواعد موجود (از جمله
   پرمالینک‌های وردپرس) درج می‌کند، بقیهٔ محتوا را دست‌نخورده حفظ می‌کند و نصب دوباره را رد می‌کند.

3. **روش دستی:** کل بلوک بین `# BEGIN NAAB GATE` تا `# END NAAB GATE` در فایل
   `dist/apache/.htaccess` را در بالای `.htaccess` سایت خود بچسبانید.

## بررسی صحت نصب

```bash
curl -o /dev/null -w "%{http_code}\n" https://YOUR-SITE/                 # انتظار: 200
curl -o /dev/null -w "%{http_code}\n" "https://YOUR-SITE/?id=1%20UNION%20SELECT%201"  # انتظار: 403
curl -o /dev/null -w "%{http_code}\n" https://YOUR-SITE/.env              # انتظار: 403
```

سپس مسیرهای حیاتی سایت (ورود، جستجو، فرم تماس، خرید) را دستی آزمایش کنید.
اگر درخواست سالمی `403` گرفت، [troubleshooting.md](troubleshooting.md) را بخوانید
و کل بلوک را حذف نکنید.

## نصب در زیرپوشه

بلوک را در `.htaccess` همان پوشه‌ای قرار دهید که می‌خواهید محافظت شود
(برای وردپرس در زیرپوشه، `.htaccess` همان زیرپوشه). بلوک به `RewriteBase` وابسته نیست
و در هر عمقی کار می‌کند.

## به‌روزرسانی و حذف

- به‌روزرسانی: ابتدا `remove` و سپس `install` (هر دو با `--yes` و با پشتیبان خودکار).
- حذف کامل و بازگشت (Rollback): [updating-and-removal.md](updating-and-removal.md)
  یا بازگرداندن فایل پشتیبان پیش از نصب.

## ماژول‌های اختیاری

فایل‌های `.optional` (بات‌ها، سخت‌گیری سرور، پروفایل وردپرس) فقط پس از مطالعهٔ
[configuration.md](configuration.md) و به‌صورت جداگانه فعال می‌شوند.

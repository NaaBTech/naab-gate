# حالت‌های اجرا و لاگ‌گیری ساخت‌یافتهٔ امنیتی

NaaB Gate از 3 حالت اجرای یکسان در **Apache 2.4** و **Nginx** پشتیبانی می‌کند:

| حالت | بازرسی | مسدودسازی؟ | مقدار `decision` | کاربرد |
|---|---|---|---|---|
| `blocking` (پیش‌فرض) | فعال | بله (`HTTP 403`) | `blocked` | اجرای تولیدی (سازگار با نسخه‌های قبلی) |
| `monitor` | فعال | خیر (درخواست عبور می‌کند) | `would_block` | کشف مثبت کاذب پیش از فعال‌سازی مسدودسازی |
| `disabled` | غیرفعال | خیر | `disabled` | غیرفعال‌سازی موقت بدون حذف نصب |

**پیش‌فرض ایمن (Fail-safe):** اگر متغیر حالت تنظیم نشده، خالی یا اشتباه تایپی باشد، NaaB Gate به‌صورت پیش‌فرض در حالت **`blocking`** عمل می‌کند.

**اولویت:** `disabled` > استثنای قاعده > `monitor` / `blocking`.

## پیکربندی در Apache 2.4

متغیر `NAAB_GATE_MODE` را **قبل از** بلوک `# BEGIN NAAB GATE` با E-flag تنظیم کنید (هرگز از `SetEnv` استفاده نکنید):

```apache
<IfModule mod_rewrite.c>
    RewriteEngine On
    RewriteRule .* - [E=NAAB_GATE_MODE:monitor]
</IfModule>
```

> **محدودیت آپاچی در `.htaccess`:** در `.htaccess` نمی‌توان `LogFormat` یا `CustomLog` تعریف کرد. روی هاست اشتراکی نشان‌گرهای محیطی (`NAAB_GATE_RULE`, `NAAB_GATE_SEVERITY`, `NAAB_GATE_CONFIDENCE`, `NAAB_GATE_CATEGORY`, `NAAB_GATE_MODE`, `NAAB_GATE_DECISION`) همچنان ست می‌شوند، اما جمع‌آوری لاگ JSON نیازمند دسترسی مدیر سرور برای افزودن `dist/apache/naab-gate-logging.conf` در `<VirtualHost>` یا پیکربندی اصلی سرور است.
>
> **نکتهٔ `Action`/CGI:** وقتی Apache PHP را با `mod_actions`/CGI اجرا می‌کند، درخواست‌های `200` در حالت `monitor` ممکن است در `%{NAAB_GATE_RULE}e` مقدار `"-"` ثبت کنند و مقدار واقعی در `REDIRECT_NAAB_GATE_*` باقی بماند (در حالی که شرط `env=NAAB_GATE_RULE` همچنان عمل می‌کند). برای این محیط‌ها، قالب اختیاری و کامنت‌شدهٔ `naabgate_json_cgi` در `dist/apache/naab-gate-logging.conf` ارائه شده است.

## پیکربندی در Nginx

فایل `dist/nginx/naab-gate-mode.conf` را در `http {}` قرار دهید یا با `map $server_name $naab_mode` اختصاصی جایگزین کنید. توجه: `$server_name` فقط اولین `server_name` هاست مجازی منطبق است؛ برای `server_name example.org *.example.org;` کلید `example.org` است، هاست wildcard-first روی `*.example.org` لفظی و catch-all روی `_` کلید می‌خورد. همین کلیدگذاری برای `hosts` در استثناها هم برقرار است (شکل‌های wildcard/`_` و نقطهٔ انتهایی پذیرفته می‌شوند):

```nginx
map $server_name $naab_mode {
    default "blocking";
    staging.example.com "monitor";
    legacy.example.com "disabled";
}
```

برای ثبت لاگ JSON، فایل `dist/nginx/naab-gate-logging.conf` را در `http {}` و خط زیر را در هر `server {}` قرار دهید:

```nginx
access_log /var/log/nginx/naabgate-security.jsonl naabgate_json if=$naab_log;
```

## حریم خصوصی و ایمنی در برابر تزریق لاگ

- **رشتهٔ کوئری ثبت نمی‌شود** (فقط مسیر `%U` / `$uri` — توکن‌ها و گذرواژه‌های داخل GET ثبت نمی‌شوند).
- **هدرهای `Cookie`، `Authorization` و بدنهٔ POST هرگز ثبت نمی‌شوند.**
- Nginx از `escape=json` بومی (RFC 8259) استفاده می‌کند؛ Apache 2.4 کاراکترهای خطرناک را escape می‌کند (بایت‌های کنترلی ممکن است به شکل `\xHH` ثبت شوند).
- `X-Forwarded-For` به‌صورت کورکورانه پذیرفته **نمی‌شود**؛ فقط پس از تعیین IP/CIDR پروکسی مورد اعتماد در `mod_remoteip` یا `set_real_ip_from` از IP فورواردشده استفاده کنید.

جزئیات کامل: [../en/modes-and-logging.md](../en/modes-and-logging.md).

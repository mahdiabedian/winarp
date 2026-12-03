# Cloudflare Worker برای ثبت کلید WARP MASQUE

مرورگر به‌صورت مستقیم به دلیل نبود هدرهای CORS نمی‌تواند به `api.cloudflareclient.com` درخواست بفرستد. این Worker یک پروکسی کوچک و بدون نیاز به بیلد است که یک حساب رایگان WARP با کلید ECDSA P-256 (حالت MASQUE) ثبت کرده و خروجی JSON سازگار با `usque` را برمی‌گرداند.

## روش ۱: کپی-پیست در داشبورد Cloudflare (ساده‌ترین)

1. وارد پنل رایگان [Cloudflare Workers](https://dash.cloudflare.com/) شوید.
2. گزینه‌ی **Create** → **Create Worker** را بزنید و یک نام انتخاب کنید (مثلاً `winarp-warp`).
3. روی **Deploy** کلیک کنید، سپس **Edit code** را بزنید.
4. تمام کد داخل فایل `worker.js` این پوشه را کپی و جایگزین کد پیش‌فرض کنید.
5. روی **Deploy** کلیک کنید.
6. آدرس Worker (مثلاً `https://winarp-warp.<your-subdomain>.workers.dev/`) را در صفحه‌ی WinARP در فیلد **Registration API URL** وارد کنید.

## روش ۲: استقرار با Wrangler CLI

در یک پوشه‌ی موقت یا کنار `worker.js`:

```bash
npm i -g wrangler
wrangler login
wrangler deploy worker/worker.js --name winarp-warp --compatibility-date 2025-01-01
```

## نکته‌ی مهم برای اینترنت ایران

دامنه‌ی پیش‌فرض `*.workers.dev` در بسیاری از اپراتورهای ایران فیلتر یا کند است:

- **بهترین کار:** یک دامنه‌ی شخصی به Cloudflare متصل کنید و در تنظیمات Worker بخش **Settings → Domains & Routes** یک زیردامنه‌ی اختصاصی (مثلاً `warp-api.yourdomain.com`) اضافه کنید.
- **روش جایگزین:** در صورت در دسترس نبودن Worker، می‌توانید به‌صورت لوکال روی سیستم خودتان با Node.js دستور `node scripts/register.mjs` را اجرا کنید و خروجی JSON آن را داخل صفحه‌ی WinARP کپی کنید.

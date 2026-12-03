# WinARP

تولیدکنندهٔ استاتیک کانفیگ **Xray-core** برای زنجیره‌سازی **Cloudflare WARP MASQUE** (لایهٔ بیرونی ضد فیلتر) به **Windscribe WireGuard** (لایهٔ داخلی و IP خروجی نهایی).

## نحوهٔ کار

1. ترافیک ابتدا از طریق پروتکل **MASQUE** (به‌طور پیش‌فرض `h2` روی TLS/TCP که پایداری و سازگاری تاییدشده دارد، و به‌صورت اختیاری `h3` روی QUIC) به سرورهای Cloudflare می‌رود تا برای سیستم‌های فیلترینگ شبیه ترافیک عادی HTTPS به نظر برسد.
2. تونل **WireGuard** مربوط به حساب **Windscribe Pro** شما از طریق `dialerProxy` از داخل تونل MASQUE عبور می‌کند.
3. IP خروجی نهایی شما همان سرور Windscribe دلخواهتان خواهد بود و نه Cloudflare.

> **نکته امنیتی:** این ابزار کاملاً سمت کلاینت (مرورگر) اجرا می‌شود و هیچ رمز عبوری از Windscribe دریافت نمی‌کند. خروجی JSON حاوی کلیدهای خصوصی شماست؛ آن را منتشر نکنید.

## پیش‌نیازها

- حساب **Windscribe Pro** (یا Build-a-Plan) برای دانلود فایل(های) `.conf` از [Windscribe WireGuard Config Generator](https://windscribe.com/getconfig/wireguard)
- کلاینت با هستهٔ **Xray-core v26.x** یا جدیدتر (مانند v2rayNG، Happ یا v2rayN جدید) که پروتکل `masque` را پشتیبانی کند.

## راه‌اندازی ثبت‌نام خودکار WARP

به دلیل محدودیت CORS در مرورگر، برای ثبت‌نام خودکار کلید WARP بدون نیاز به ابزار جانبی، فایل [`worker/worker.js`](worker/worker.js) را روی یک Cloudflare Worker رایگان مستقر کنید (راهنمای کامل در [`worker/README.md`](worker/README.md)).

همچنین می‌توانید کلید WARP را با Node.js (نسخهٔ ۲۰ به بالا) به‌صورت لوکال تولید کنید:

```bash
node scripts/register.mjs > warp.secret.json
```

سپس فایل JSON را در صفحه آپلود یا پیست کنید.

## اجرای لوکال رابط وب

چون صفحه از ES Modules استفاده می‌کند، برای اجرا باید آن را روی یک وب‌سرور ساده باز کنید (یا روی GitHub Pages قرار دهید):

```bash
python3 -m http.server 8080
```

سپس آدرس `http://localhost:8080` را در مرورگر باز کنید.

## ساخت و تست از خط فرمان (CLI)

تولید کانفیگ موبایل (لیست JSON) یا دسکتاپ:

```bash
node scripts/build.mjs --warp warp.secret.json --conf Germany.conf --out winarp.json
```

تست اتصال واقعی زنجیره روی لینوکس با هستهٔ Xray:

```bash
./scripts/test-chain.sh warp.secret.json Germany.conf /path/to/xray h2
```

## اجرای تست‌های واحد

```bash
node --test tests/
```

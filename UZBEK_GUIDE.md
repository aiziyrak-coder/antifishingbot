# 🇺🇿 O'ZBEK TILIDA QISQA QO'LLANMA

## Bot nima qiladi?

Bu bot **phishing** (firibgarlik) saytlarini aniqlaydi va sizni ogohlantirad.

**Phishing nima?** Bu - yomon odamlar rasmiy saytlarga o'xshash soxta saytlar yaratib, odamlarning parol, karta raqami va boshqa ma'lumotlarini o'g'irlash.

## ⚡ Tez boshlash

### 1. Python o'rnating
[python.org](https://www.python.org/downloads/) dan yuklab oling

### 2. Terminalda bajaring:
```bash
cd E:\Antifishingbot
pip install -r requirements.txt
```

### 3. Bot yarating
1. Telegram'da [@BotFather](https://t.me/BotFather) ni oching
2. `/newbot` deb yozing
3. Bot nomi va username kiriting
4. TOKEN ni oling (masalan: `1234567890:ABCdefGHI...`)

### 4. .env faylini yarating
```bash
copy .env.example .env
```

`.env` faylini oching va tokenni qo'ying:
```
BOT_TOKEN=sizning_token_bu_yerda
```

### 5. Botni ishga tushiring
```bash
python main.py
```

yoki Windows'da:
```bash
run_bot.bat
```

## ✅ Bot tayyor!

Endi Telegram'da botingizni oching va link yuboring!

## 📖 Misollar

### Misol 1: Xavfsiz sayt
**Siz:** `click.uz`

**Bot javobi:**
```
✅ XAVFSIZ SAYT

🌐 Domen: click.uz

Bu rasmiy va tasdiqlangan O'zbekiston sayti.
Bemalol foydalanishingiz mumkin! 🎉
```

### Misol 2: Phishing sayt
**Siz:** `cllck.uz/bonus-1million`

**Bot javobi:**
```
🔴 PHISHING (FIRIBGARLIK) BO'LISHI MUMKIN!
🚫 Bu saytga KIRMANG! Ma'lumotlaringizni bermang!

📊 Xavf bali: 85/100

📋 Aniqlangan muammolar:
• 🚨 Click.uz brendiga o'xshatilgan soxta manzil!
• ⚠️ Shubhali so'zlar topildi: bonus
• 🆕 Sayt juda yangi! (Ochilganiga atigi 3 kun bo'lgan)

💡 Maslahatlar:
• Hech qanday shaxsiy ma'lumot bermang
• Parol yoki karta raqamini kiritmang
• Bu linkni do'stlaringizga yubormang
```

## 🎯 Bot qanday ishlaydi?

Bot 12 xil tekshiruv o'tkazadi:

1. ✅ **Oq ro'yxat** - Rasmiy saytlar bazasi (100+ sayt)
2. ⛔ **Qora ro'yxat** - Tasdiqlangan phishing saytlar
3. 📅 **Domen yoshi** - Sayt qachon ochilgan?
4. 🔍 **Kalit so'zlar** - "yutuq", "bonus", "bepul" kabi so'zlar
5. 🎭 **Brend taqlidi** - Click, Payme ga o'xshashmi?
6. 📝 **Typosquatting** - Matn xatolari (cllck, pаyme)
7. 🌐 **TLD tekshiruvi** - .tk, .ml kabi xavfli kengaytmalar
8. 🎨 **Homograph** - Cyrillic harflar ishlatilganmi?
9. 🔐 **HTTPS** - Xavfsiz ulanish bormi?
10. 🛡 **VirusTotal** - 70+ antivirus tekshiruvi
11. 🔒 **Google Safe Browsing** - Google bazasi
12. 📊 **Foydalanuvchi shikoyatlari** - Boshqalar nima deydi?

## 🎨 Xavf darajalari

Bot har bir link uchun **0 dan 100 gacha ball** beradi:

| Ball | Emoji | Daraja | Ma'nosi |
|------|-------|--------|---------|
| 0-19 | 🟢 | Xavfsiz | Muammo topilmadi |
| 20-39 | 🟢 | Past xavf | Kichik muammolar |
| 40-59 | 🟡 | O'rta | Ehtiyot bo'ling |
| 60-79 | 🔴 | Yuqori | Tavsiya etilmaydi |
| 80-100 | 🔴 | Kritik | Bu phishing! |

## 🛡 Xavfsizlik maslahatlari

### ✅ Qanday qilib xavfsiz qolish mumkin?

1. **Linkni tekshiring!** Botga yuborib tekshiring
2. **Rasmiy saytlarga e'tibor bering**: click.uz, payme.uz
3. **O'xshash linklar** - cllck.uz, pаyme.uz (soxta!)
4. **Parol bermang!** Hech kim sizdan parol so'ramaydi
5. **Shoshilmang!** "Tezkor", "Bugun oxirgi kun" - bu aldov
6. **HTTPS bor bo'lsin** - Manzil https:// bilan boshlanishi kerak
7. **Telegram'dan linklar** - Telegram orqali kelgan "yutuq" linklariga ishonmang

### ❌ Nimani qilmaslik kerak?

1. ❌ Noma'lum linklarni ochmang
2. ❌ "Siz yutib oldingiz" degan xabarlarga ishonmang
3. ❌ Telegram'da "Premium bepul" linklarini bosmang
4. ❌ Parol va karta raqamini hech kimga bermang
5. ❌ "Prezident fondi", "Davlat yordami" degan soxta linklarni ochmang

## 🚨 Haqiqiy phishing misollari

O'zbekistonda keng tarqalgan phishing usullari:

### 1. Click.uz taqlidi
```
❌ cllck.uz (L harfi o'rniga I)
❌ click-uz.com
❌ clickk.uz
❌ click-bonus.top
✅ click.uz (FAQAT BU HAQIQIY!)
```

### 2. Payme.uz taqlidi
```
❌ payme-trans.com
❌ pаyme.uz (a harfi cyrillic)
❌ payme-yutuq.site
✅ payme.uz (FAQAT BU HAQIQIY!)
```

### 3. Davlat portallari taqlidi
```
❌ mygov.uz
❌ my-gov.uz
❌ prezident-yordam.com
✅ my.gov.uz (FAQAT BU HAQIQIY!)
✅ president.uz (FAQAT BU HAQIQIY!)
```

### 4. Telegram Premium firibgarligi
```
❌ telegram-premium-bepul.tk
❌ t.me-premium.com
❌ telegram-gift.xyz
✅ Telegram Premium faqat ilovaning o'zida sotiladi!
```

## 🔧 Muammolarni hal qilish

### ❓ "Module not found" xatosi?
```bash
pip install -r requirements.txt
```

### ❓ "Invalid token" xatosi?
- `.env` faylidagi tokenni tekshiring
- BotFather dan yangi token oling

### ❓ Bot javob bermayapti?
1. Internetni tekshiring
2. Terminal da xatolik bormi ko'ring
3. Botni qayta ishga tushiring

### ❓ WHOIS xatolik beradi?
- Bu oddiy holat, ba'zi saytlar ma'lumotni berkitadi
- Bot boshqa usullar bilan tekshirishda davom etadi

## 📞 Yordam

Savol bo'lsa:
- README.md faylini o'qing
- SETUP_GUIDE.md ga qarang
- GitHub'da Issue oching

## 🎓 Qo'shimcha sozlamalar

### Admin bo'lish

1. `config.py` faylini oching
2. Quyidagi qatorni toping:
```python
ADMIN_IDS = []
```

3. O'z Telegram ID ingizni qo'shing:
```python
ADMIN_IDS = [123456789]  # O'z ID ingiz
```

**ID ni qanday bilish mumkin?**
- [@userinfobot](https://t.me/userinfobot) botiga `/start` yuboring

### Oq ro'yxatga sayt qo'shish

Agar biror xavfsiz sayt "shubhali" deb chiqsa, uni oq ro'yxatga qo'shishingiz mumkin:

1. `config.py` ni oching
2. `OFFICIAL_DOMAINS` ro'yxatiga qo'shing:

```python
OFFICIAL_DOMAINS = [
    "click.uz",
    "payme.uz",
    "yangi-sayt.uz",  # Shu yerga qo'shing
]
```

## 🎉 Tayyor!

Endi botingiz tayyor. Do'stlaringizga ulashing va O'zbekistonni xavfsizroq qiling! 🇺🇿

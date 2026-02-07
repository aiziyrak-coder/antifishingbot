# 🛡 Kiber-Himo - Anti-Phishing Telegram Bot

O'zbekiston uchun maxsus ishlab chiqilgan phishing va firibgarlik saytlarini aniqlash boti.

## 🌟 Xususiyatlar

### ✅ Asosiy funksiyalar
- **Oq ro'yxat tekshiruvi**: 100+ rasmiy O'zbekiston saytlarini avtomatik taniydi
- **Domen yoshi tahlili**: WHOIS orqali sayt qachon ochilganini tekshiradi
- **Brend taqlidi aniqlash**: Click, Payme, Uzum kabi brendlarga o'xshash soxta saytlarni topadi
- **Kalit so'zlar tahlili**: "yutuq", "bonus", "prezident" kabi shubhali so'zlarni aniqlaydi
- **URL tuzilmasi tekshiruvi**: Noto'g'ri formatdagi linklarni topadi
- **Typosquatting aniqlash**: Matn xatolari orqali o'xshatishni aniqlaydi
- **Homograph hujum**: Cyrillic va Latin harflar aralashuvini topadi

### 🚀 Qo'shimcha funksiyalar
- **VirusTotal integratsiyasi**: 70+ antivirus dasturlari orqali tekshirish
- **Google Safe Browsing**: Google xavfsizlik bazasi bilan tekshirish
- **Foydalanuvchi shikoyatlari**: Noto'g'ri natija haqida xabar berish
- **Ma'lumotlar bazasi**: Barcha tekshiruvlar tarixi saqlanadi
- **Avtomatik qora ro'yxat**: 3+ shikoyat bo'lsa avtomatik blok
- **Statistika**: Umumiy tahlil va hisobotlar

## 📦 O'rnatish

### 1. Repository ni klonlash
```bash
git clone https://github.com/sizning-username/antiphishing-bot.git
cd antiphishing-bot
```

### 2. Virtual muhit yaratish (tavsiya etiladi)
```bash
python -m venv venv

# Windows uchun
venv\Scripts\activate

# Linux/Mac uchun
source venv/bin/activate
```

### 3. Kerakli kutubxonalarni o'rnatish
```bash
pip install -r requirements.txt
```

### 4. .env faylini sozlash
```bash
# .env.example faylini .env ga nusxalash
copy .env.example .env

# .env faylini tahrirlash va o'z ma'lumotlaringizni kiriting
```

`.env` faylida quyidagilarni sozlang:
```env
BOT_TOKEN=1234567890:ABCdefGHIjklMNOpqrsTUVwxyz  # BotFather dan olingan
GOOGLE_SAFE_BROWSING_API_KEY=sizning_api_key      # Ixtiyoriy
VIRUSTOTAL_API_KEY=sizning_api_key                # Ixtiyoriy
```

## 🔑 API Kalitlarini Olish

### Telegram Bot Token
1. Telegram'da [@BotFather](https://t.me/BotFather) ni oching
2. `/newbot` buyrug'ini yuboring
3. Bot nomini va username'ini kiriting
4. Tokenni nusxalang va `.env` ga qo'ying

### Google Safe Browsing API (Ixtiyoriy)
1. [Google Cloud Console](https://console.cloud.google.com/) ga kiring
2. Yangi project yarating
3. "Safe Browsing API" ni yoqing
4. API key yarating va `.env` ga qo'ying

### VirusTotal API (Ixtiyoriy)
1. [VirusTotal](https://www.virustotal.com/gui/join-us) da ro'yxatdan o'ting
2. API key oling (bepul: 4 so'rov/daqiqa)
3. `.env` ga qo'ying

## 🚀 Ishga tushirish

```bash
python main.py
```

Konsolda quyidagi xabarni ko'rasiz:
```
🤖 Kiber-Himo bot ishga tushmoqda...
🌐 Bot nomi: @sizning_bot
✅ Bot tayyor! Xabarlarni kutmoqda...
```

## 📱 Foydalanish

### Oddiy foydalanuvchilar uchun

1. Botni Telegram'da oching
2. `/start` buyrug'ini bosing
3. Tekshirmoqchi bo'lgan linkingizni yuboring
4. Natijani oling!

**Misol:**

```
Siz: https://cllck.uz/bonus-yutuq
Bot: 🔴 PHISHING! Bu saytga kirmang!
     • Click brendiga o'xshatilgan
     • Shubhali so'z: bonus, yutuq
     • Sayt 5 kun oldin ochilgan
```

### Admin funksiyalari

1. `config.py` da `ADMIN_IDS` ga o'z Telegram ID ingizni qo'shing
2. `/admin` buyrug'ini yuboring
3. Shikoyatlar va qora ro'yxatni boshqaring

## 📊 Buyruqlar

- `/start` - Botni ishga tushirish va ko'rsatmalar
- `/help` - Yordam va qo'llanma
- `/stats` - Umumiy statistika
- `/admin` - Admin panel (faqat adminlar uchun)

## 🧪 Sinov uchun misollar

### ✅ Xavfsiz saytlar
```
https://click.uz
https://payme.uz
https://my.gov.uz
```

### 🟡 Shubhali saytlar
```
https://click-bonus.com
https://payme-yutuq.top
```

### 🔴 Xavfli saytlar
```
https://cllck.uz
https://prezident-yordam-2026.site
https://telegram-premium-bepul.tk
```

## 🏗 Arxitektura

```
Antifishingbot/
├── main.py              # Asosiy bot mantiq
├── url_analyzer.py      # URL tahlil qilish
├── security_checker.py  # Xavfsizlik tekshiruvlari
├── database.py          # Ma'lumotlar bazasi
├── config.py            # Sozlamalar
├── requirements.txt     # Python kutubxonalari
├── .env                 # Muhit o'zgaruvchilari
└── README.md            # Hujjatlar
```

## 🔒 Xavfsizlik Tekshiruvlari

Bot quyidagi tekshiruvlarni amalga oshiradi:

1. **Oq ro'yxat** - Rasmiy saytlar bazasi
2. **Qora ro'yxat** - Tasdiqlangan phishing saytlar
3. **WHOIS tahlili** - Domen yoshi va registratsiya ma'lumotlari
4. **Kalit so'zlar** - Shubhali iboralar ("yutuq", "bonus", va h.k.)
5. **Brend taqlidi** - Mashhur brendlarga o'xshashlik
6. **URL tuzilmasi** - Noto'g'ri formatlar va naqshlar
7. **TLD tekshiruvi** - Xavfli domen kengaytmalari (.tk, .ml, va h.k.)
8. **Typosquatting** - Matn xatolari orqali o'xshatish
9. **Homograph** - Cyrillic/Latin aralashuvi
10. **HTTPS** - SSL sertifikat mavjudligi
11. **VirusTotal** - 70+ antivirus tekshiruvi
12. **Google Safe Browsing** - Google xavfsizlik bazasi

## 📈 Risk Darajalari

- **0-19**: 🟢 Xavfsiz - Xavf alomatlari topilmadi
- **20-39**: 🟢 Past xavf - Kichik muammolar
- **40-59**: 🟡 O'rta xavf - Ehtiyot bo'ling
- **60-79**: 🔴 Yuqori xavf - Tavsiya etilmaydi
- **80-100**: 🔴 Kritik xavf - Bu phishing!

## 🗄 Ma'lumotlar bazasi

Bot SQLite ma'lumotlar bazasidan foydalanadi:

- `scanned_urls` - Tekshirilgan linklar tarixi
- `user_reports` - Foydalanuvchi shikoyatlari
- `blacklisted_domains` - Qora ro'yxat

## 🔧 Sozlash

`config.py` faylida quyidagilarni o'zgartirishingiz mumkin:

- `OFFICIAL_DOMAINS` - Oq ro'yxatga sayt qo'shish
- `SUSPICIOUS_KEYWORDS` - Xavfli so'zlar ro'yxati
- `RISK_THRESHOLDS` - Risk ballari chegarasi
- `DOMAIN_AGE` - Domen yoshi chegaralari
- `ADMIN_IDS` - Admin foydalanuvchilar

## 🎯 Kelajak rejalar

- [ ] Screenshot tahlili (AI bilan dizayn taqqoslash)
- [ ] Machine Learning model (o'rganish va aniqlik oshirish)
- [ ] Telegram Premium phishing aniqlash
- [ ] SMS/Email phishing tekshiruvi
- [ ] Mobil ilova versiyasi
- [ ] Ochiq API - boshqa dasturlarga integratsiya
- [ ] Real-time xabardorlik tizimi
- [ ] QR kod tekshirish

## 🤝 Hissa qo'shish

Agar sizda taklif yoki xatolik haqida xabar bo'lsa:

1. Issue oching
2. Pull Request yuboring
3. Telegram orqali bog'laning

## 📝 Litsenziya

MIT License - Bepul va ochiq kodli

## ⚠️ Ogohlantirish

Bu bot 100% aniqlikni kafolatlamaydi. U faqat yordamchi vosita hisoblanadi.
Har doim ehtiyot bo'ling va noma'lum saytlarga shaxsiy ma'lumotlaringizni bermang!

## 👨‍💻 Muallif

Anti-Phishing Bot - O'zbekiston kiberhavfsizligi uchun

## 📞 Bog'lanish

Savol va takliflar uchun:
- Telegram: @sizning_username
- Email: sizning@email.com

---

**Eslatma:** Bu bot O'zbekiston foydalanuvchilari uchun maxsus moslashtirilgan.
Boshqa mamlakatlar uchun `config.py` da oq ro'yxatni o'zgartiring.

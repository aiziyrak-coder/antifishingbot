# ⚡ TEZKOR BOSHLASH - 5 DAQIQADA!

## 🎯 1-QADAM: Python o'rnatish

### Windows uchun:

1. **Python yuklab olish:**
   - [python.org/downloads](https://www.python.org/downloads/) saytini oching
   - Yashil tugma "Download Python 3.12.x" ni bosing
   - Faylni yuklab oling (25-30 MB)

2. **O'rnatish:**
   - Yuklab olingan faylni ishga tushiring
   - ⚠️ **MUHIM:** "Add Python to PATH" katakchani ALBATTA belgilang! ✅
   - "Install Now" ni bosing
   - 2-3 daqiqa kuting

3. **Tekshirish:**
   - Windows'da `Win + R` bosing
   - `cmd` deb yozing va Enter
   - Quyidagini kiriting:
   ```
   python --version
   ```
   - Agar `Python 3.12.x` ko'rsatilsa - TAYYOR! ✅

## 🤖 2-QADAM: Bot yaratish (Telegram)

1. **Telegram'da BotFather'ni oching:**
   - [@BotFather](https://t.me/BotFather) ni qidiring va oching
   - Yoki: `t.me/BotFather` ga boring

2. **Bot yaratish:**
   ```
   Siz: /newbot
   
   BotFather: Alright, a new bot. How are we going to call it?
   Siz: Kiber Himo Bot
   
   BotFather: Good. Now let's choose a username for your bot.
   Siz: kiber_himo_bot
   ```

3. **TOKEN ni nusxalash:**
   - BotFather sizga shunday narsa yuboradi:
   ```
   Done! ... your token is:
   1234567890:ABCdefGHIjklMNOpqrsTUVwxyz
   ```
   - Bu tokenni nusxalab oling! 📋

## ⚙️ 3-QADAM: Botni sozlash

1. **Terminalni oching:**
   - `Win + R` -> `cmd` -> Enter
   
2. **Papkaga o'ting:**
   ```
   cd E:\Antifishingbot
   ```

3. **Kutubxonalarni o'rnating:**
   ```
   pip install -r requirements.txt
   ```
   ⏱ Bu 2-3 daqiqa davom etadi. Kuting...

4. **.env faylini yarating:**
   ```
   copy .env.example .env
   ```

5. **.env faylini tahrirlang:**
   - `E:\Antifishingbot\.env` faylini Notepad da oching
   - Quyidagi qatorni toping:
   ```
   BOT_TOKEN=sizning_bot_tokeningiz_bu_yerga
   ```
   - `sizning_bot_tokeningiz_bu_yerga` ni o'chirib, o'z tokeningizni qo'ying:
   ```
   BOT_TOKEN=1234567890:ABCdefGHIjklMNOpqrsTUVwxyz
   ```
   - Faylni saqlang (Ctrl+S)

## 🚀 4-QADAM: Ishga tushirish

### Variant 1: BAT fayl orqali (oson)
1. `E:\Antifishingbot` papkasini oching
2. `run_bot.bat` faylini ikki marta bosing
3. Oyna ochiladi va bot ishga tushadi! ✅

### Variant 2: Buyruq qatori orqali
```
python main.py
```

## ✅ 5-QADAM: Sinab ko'rish

1. **Telegram'da botingizni oching**
2. **`/start` ni bosing**
3. **Linklar yuboring:**

### Test 1: Xavfsiz
```
click.uz
```
Javob: ✅ XAVFSIZ SAYT

### Test 2: Phishing
```
cllck.uz
```
Javob: 🔴 PHISHING!

### Test 3: Shubhali
```
https://click-bonus.com
```
Javob: 🟡 SHUBHALI

## 🎉 TAYYOR!

Botingiz ishlayapti! Endi uni do'stlaringizga ulashing! 🎊

---

## ❓ Muammolar?

### "Python topilmadi" xatosi
**Yechim:** Python o'rnatishda "Add to PATH" ni belgiladingizmi? Yo'q bo'lsa, Python'ni qayta o'rnating.

### "pip: command not found"
**Yechim:** 
```
python -m pip install -r requirements.txt
```

### "Invalid token"
**Yechim:** `.env` faylidagi tokenni tekshiring. Bo'sh joy yoki qo'shimcha belgilar bo'lmasin.

### Bot javob bermayapti
**Yechim:**
1. Internet ulanishini tekshiring
2. Terminal da xatolik xabarlarini o'qing
3. Botni qayta ishga tushiring

---

## 📚 Batafsil ma'lumot

- `README.md` - To'liq hujjatlar (ingliz tilida)
- `UZBEK_GUIDE.md` - O'zbek tilida batafsil qo'llanma
- `SETUP_GUIDE.md` - Batafsil o'rnatish qo'llanmasi

## 💡 Maslahat

Bot 100% aniqlikni kafolatlamaydi. Har doim ehtiyot bo'ling!

**Agar shubha bo'lsa:**
1. Botga tekshirtiring
2. Rasmiy saytdan kiring (click.uz, payme.uz)
3. SMS/Email orqali tasdiqlang
4. Bank qo'ng'iroq markaziga murojaat qiling

---

**Omad tilaymiz! Xavfsiz bo'ling! 🛡**

# 🚀 Bosqichma-bosqich O'rnatish Qo'llanmasi

## 1-qadam: Python o'rnatish

Agar kompyuteringizda Python o'rnatilmagan bo'lsa:

### Windows uchun:
1. [python.org](https://www.python.org/downloads/) dan Python 3.9+ ni yuklab oling
2. O'rnatish vaqtida **"Add Python to PATH"** belgisini bosing!
3. O'rnatishni yakunlang

### Tekshirish:
Terminalni oching va kiriting:
```bash
python --version
```
Natija: `Python 3.9.0` yoki undan yuqori bo'lishi kerak

## 2-qadam: Loyihani tayyorlash

### A) Papkani oching
```bash
cd E:\Antifishingbot
```

### B) Virtual muhit yarating (ixtiyoriy, lekin tavsiya etiladi)
```bash
python -m venv venv
```

### C) Virtual muhitni faollashtiring
**Windows (PowerShell):**
```bash
venv\Scripts\activate
```

**Windows (CMD):**
```bash
venv\Scripts\activate.bat
```

Muvaffaqiyatli bo'lsa, terminal boshida `(venv)` ko'rinadi.

## 3-qadam: Kutubxonalarni o'rnatish

```bash
pip install -r requirements.txt
```

Bu jarayon 1-2 daqiqa davom etishi mumkin. Kutib turing...

## 4-qadam: .env faylini yaratish

### A) .env faylini nusxalash
```bash
copy .env.example .env
```

### B) .env faylini tahrirlash

.env faylini matn muharrirda oching va quyidagicha to'ldiring:

```env
# MAJBURIY - Bot token
BOT_TOKEN=1234567890:ABCdefGHIjklMNOpqrsTUVwxyz

# IXTIYORIY - Qo'shimcha xavfsizlik
GOOGLE_SAFE_BROWSING_API_KEY=
VIRUSTOTAL_API_KEY=

# Ma'lumotlar bazasi (o'zgartirmang)
DATABASE_URL=sqlite:///antiphishing.db
```

## 5-qadam: Telegram Bot yaratish

### A) BotFather dan bot yaratish

1. Telegram'da [@BotFather](https://t.me/BotFather) ni oching
2. Bu buyruqni yuboring:
   ```
   /newbot
   ```

3. Bot nomini kiriting (masalan):
   ```
   Kiber Himo Anti-Phishing Bot
   ```

4. Bot username'ini kiriting (masalan):
   ```
   kiber_himo_bot
   ```
   **Eslatma:** Username `_bot` bilan tugashi kerak

5. BotFather sizga TOKEN yuboradi. Masalan:
   ```
   1234567890:ABCdefGHIjklMNOpqrsTUVwxyz
   ```

6. Bu tokenni nusxalab, `.env` faylidagi `BOT_TOKEN=` dan keyin qo'ying

### B) Bot sozlamalarini o'zgartirish (ixtiyoriy)

BotFather ga qaytib, quyidagilarni sozlashingiz mumkin:

```
/setdescription - Bot tavsifi
/setabouttext - Bot haqida
/setuserpic - Bot rasmi
/setcommands - Bot buyruqlari
```

Buyruqlar ro'yxati uchun:
```
start - Botni ishga tushirish
help - Yordam olish
stats - Statistika
```

## 6-qadam: Botni ishga tushirish

```bash
python main.py
```

Agar hammasi to'g'ri bo'lsa, quyidagi xabarni ko'rasiz:

```
🤖 Kiber-Himo bot ishga tushmoqda...
🌐 Bot nomi: @kiber_himo_bot
✅ Bot tayyor! Xabarlarni kutmoqda...
```

## 7-qadam: Botni sinab ko'rish

1. Telegram'da o'z botingizni oching
2. `/start` ni bosing
3. Quyidagi linklarni sinab ko'ring:

### ✅ Test 1: Xavfsiz sayt
```
click.uz
```
Natija: Yashil belgida "XAVFSIZ SAYT"

### 🔴 Test 2: Soxta click.uz
```
cllck.uz
```
Natija: Qizil belgida "PHISHING!"

### 🟡 Test 3: Shubhali link
```
https://click-bonus-yutuq.com
```
Natija: Sariq belgida "SHUBHALI"

## 8-qadam: API kalitlarini qo'shish (ixtiyoriy)

### VirusTotal API

1. [virustotal.com](https://www.virustotal.com/gui/join-us) ga kiring
2. Ro'yxatdan o'ting (bepul)
3. Profil -> API Key ga o'ting
4. API kalitni nusxalang
5. `.env` fayliga qo'ying:
   ```env
   VIRUSTOTAL_API_KEY=a1b2c3d4e5f6...
   ```

### Google Safe Browsing API

1. [console.cloud.google.com](https://console.cloud.google.com/) ga kiring
2. Yangi project yarating
3. "APIs & Services" -> "Enable APIs and Services"
4. "Safe Browsing API" ni qidiring va yoqing
5. "Credentials" -> "Create Credentials" -> "API Key"
6. `.env` fayliga qo'ying:
   ```env
   GOOGLE_SAFE_BROWSING_API_KEY=AIzaSy...
   ```

## ❗ Muammolarni hal qilish

### Muammo: "ModuleNotFoundError: No module named 'telebot'"
**Yechim:**
```bash
pip install -r requirements.txt
```

### Muammo: "Invalid token"
**Yechim:**
- `.env` faylida `BOT_TOKEN` to'g'ri kiritilganini tekshiring
- Token da bo'sh joy yoki qo'shimcha belgi yo'qligini tekshiring
- BotFather dan yangi token oling

### Muammo: "python: command not found"
**Yechim:**
- Windows da `python` o'rniga `py` yoki `python3` ishlatib ko'ring
- Python PATH ga qo'shilganini tekshiring

### Muammo: WHOIS xatolik beradi
**Yechim:**
- Bu normal - ba'zi domenlar WHOIS ma'lumotlarini yashiradi
- Bot boshqa tekshiruvlar asosida ishlashda davom etadi

### Muammo: Bot javob bermayapti
**Yechim:**
1. Terminal da xatolik xabarlari bormi tekshiring
2. Internet ulanishini tekshiring
3. Bot tokenini qayta tekshiring
4. Botni qaytadan ishga tushiring (Ctrl+C, keyin `python main.py`)

## 🎓 Keyingi qadamlar

1. **Admin huquqlarini sozlash:**
   - `config.py` ni oching
   - `ADMIN_IDS = []` qatorini toping
   - O'z Telegram ID ingizni qo'shing: `ADMIN_IDS = [123456789]`
   - ID ni bilish uchun [@userinfobot](https://t.me/userinfobot) dan foydalaning

2. **Oq ro'yxatni kengaytirish:**
   - `config.py` da `OFFICIAL_DOMAINS` ro'yxatiga sayt qo'shing
   - Masalan: `"yangi-sayt.uz"`

3. **Server'da ishga tushirish:**
   - VPS/Server rent qiling
   - Python va kerakli kutubxonalarni o'rnating
   - Botni background da ishlatish uchun `nohup` yoki `screen` ishlating
   - Yoki `systemd` service yarating

## 🔧 Production uchun sozlash

### Systemd service yaratish (Linux server uchun)

`/etc/systemd/system/antiphishing-bot.service` fayl yarating:

```ini
[Unit]
Description=Kiber-Himo Anti-Phishing Telegram Bot
After=network.target

[Service]
Type=simple
User=sizning_username
WorkingDirectory=/path/to/Antifishingbot
ExecStart=/path/to/Antifishingbot/venv/bin/python main.py
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
```

Keyin:
```bash
sudo systemctl daemon-reload
sudo systemctl enable antiphishing-bot
sudo systemctl start antiphishing-bot
sudo systemctl status antiphishing-bot
```

## 📞 Yordam kerakmi?

Agar qiyinchilik yuzaga kelsa:
1. README.md faylini o'qing
2. Xatolik xabarini Google'da qidiring
3. Issue oching GitHub da
4. Telegram orqali bog'laning

**Omad tilaymiz! 🎉**

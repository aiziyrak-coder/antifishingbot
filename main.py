#!/usr/bin/env python
# -*- coding: utf-8 -*-

import telebot
from telebot import types
from url_analyzer import URLAnalyzer
from security_checker import SecurityChecker
from database import (
    save_scan_result, save_user_report, is_blacklisted, 
    get_domain_stats, add_to_blacklist, save_victim_report, get_recent_victim_reports,
    update_victim_report_status, attach_victim_evidence, get_victim_report_by_id,
    get_last_victim_report_for_user
)
from config import (
    BOT_TOKEN, OFFICIAL_DOMAINS, RISK_THRESHOLDS, 
    DOMAIN_AGE, ADMIN_IDS, ADMIN_GROUP_ID, AI_ENABLED
)
from ai_helper import generate_ai_reply
import logging
import os
import csv

# Logging sozlash
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# Bot obyektini yaratish
if not BOT_TOKEN or BOT_TOKEN == 'sizning_bot_tokeningiz_bu_yerga':
    logger.error("Bot token sozlanmagan! .env faylida BOT_TOKEN ni kiriting.")
    exit(1)

bot = telebot.TeleBot(BOT_TOKEN)

# Tahlilchilar
analyzer = URLAnalyzer()
security = SecurityChecker()

# Murojaat sessiyalari (oddiy in-memory)
report_sessions = {}
ai_sessions = {}

# ==================== YORDAMCHI FUNKSIYALAR ====================

def calculate_risk_score(url, domain_info, age_info):
    """URL uchun xavf balini hisoblash"""
    score = 0
    reasons = []
    
    domain = domain_info['domain']
    
    # 1. Qora ro'yxatda bormi?
    if is_blacklisted(domain):
        score += 100
        reasons.append("❌ Bu sayt qora ro'yxatda (tasdiqlangan phishing)!")
        return score, reasons
    
    # 2. Kalit so'zlar tekshiruvi
    keywords = analyzer.check_suspicious_keywords(url)
    if keywords:
        score += len(keywords) * 15
        reasons.append(f"⚠️ Shubhali so'zlar topildi: {', '.join(keywords)}")
    
    # 3. Brend taqlidi
    impersonations = analyzer.check_brand_impersonation(domain)
    for imp in impersonations:
        if imp['severity'] == 'critical':
            score += 50
        else:
            score += 35
        reasons.append(f"🚨 {imp['message']}")
    
    # 4. Domen yoshi
    if age_info['status'] == 'success' and age_info['days'] is not None:
        days = age_info['days']
        if days < DOMAIN_AGE['VERY_NEW']:
            score += 50
            reasons.append(f"🆕 Sayt juda yangi! (Ochilganiga atigi {days} kun bo'lgan)")
        elif days < DOMAIN_AGE['NEW']:
            score += 25
            reasons.append(f"🕐 Sayt yangi ({days} kun oldin ochilgan)")
        elif days < DOMAIN_AGE['ESTABLISHED']:
            score += 10
            reasons.append(f"📅 Sayt nisbatan yangi ({days} kun)")
    elif age_info['status'] == 'error' or age_info['status'] == 'no_data':
        score += 15
        reasons.append("❓ Domen ma'lumotlari yashiringan yoki topilmadi")
    
    # 5. Xavfli TLD
    if analyzer.check_suspicious_tld(domain_info['tld']):
        score += 30
        reasons.append(f"⚠️ Xavfli domen kengaytmasi: .{domain_info['tld']}")
    
    # 6. Typosquatting
    typos = analyzer.check_typosquatting(domain)
    for typo in typos:
        score += 40
        reasons.append(f"⚠️ {typo['message']}")
    
    # 7. URL tuzilmasi
    patterns = analyzer.check_url_patterns(url)
    if patterns:
        score += len(patterns) * 10
        for pattern in patterns:
            reasons.append(f"🔍 Shubhali pattern: {pattern}")
    
    # 8. Encoding hiyla-nayranglari
    tricks = security.check_url_encoding_tricks(url)
    if tricks:
        score += len(tricks) * 20
        for trick in tricks:
            reasons.append(f"🎭 {trick}")
    
    # 9. Homograph hujum
    if security.check_homograph_attack(domain):
        score += 45
        reasons.append("⚠️ Homograph hujum: Cyrillic harflar ishlatilgan!")
    
    # 10. HTTPS tekshiruvi
    if not analyzer.check_https(url):
        score += 15
        reasons.append("🔓 HTTPS yo'q (xavfsiz shifrlash ishlatilmagan)")

    # 11. Qisqartirilgan linklar
    if analyzer.check_url_shortener(domain):
        score += 20
        reasons.append("🔗 Qisqartirilgan link (asl manzil yashirilgan)")
    
    return min(score, 100), reasons

def get_risk_level(score):
    """Risk ballidan xavf darajasini aniqlash"""
    if score >= RISK_THRESHOLDS['CRITICAL']:
        return 'CRITICAL', '🔴'
    elif score >= RISK_THRESHOLDS['HIGH']:
        return 'HIGH', '🔴'
    elif score >= RISK_THRESHOLDS['MEDIUM']:
        return 'MEDIUM', '🟡'
    elif score >= RISK_THRESHOLDS['LOW']:
        return 'LOW', '🟢'
    else:
        return 'SAFE', '🟢'

def format_report(url, domain_info, risk_score, reasons, age_info, vt_result=None, gsb_result=None):
    """Tahlil natijasini chiroyli formatda tayyorlash"""
    domain = domain_info['domain']
    risk_level, emoji = get_risk_level(risk_score)
    
    report = f"🔍 **XAVFSIZLIK TAHLILI**\n\n"
    report += f"🌐 Domen: `{domain}`\n"
    report += f"📊 Xavf bali: **{risk_score}/100**\n\n"
    
    # Xavf darajasi
    if risk_level == 'CRITICAL' or risk_level == 'HIGH':
        report += f"{emoji} **NATIJA: PHISHING (FIRIBGARLIK) BO'LISHI MUMKIN!**\n"
        report += "🚫 **Bu saytga KIRMANG! Ma'lumotlaringizni bermang!**\n\n"
    elif risk_level == 'MEDIUM':
        report += f"{emoji} **NATIJA: SHUBHALI SAYT**\n"
        report += "⚠️ Ehtiyot bo'ling! Faqat ishonchingiz komil bo'lsa foydalaning.\n\n"
    elif risk_level == 'LOW':
        report += f"{emoji} **NATIJA: KICHIK XAVF**\n"
        report += "ℹ️ Ehtimol xavfsiz, lekin hushyor bo'ling.\n\n"
    else:
        report += f"{emoji} **NATIJA: XAVF ALOMATLARI TOPILMADI**\n"
        report += "✅ Asosiy tekshiruvdan o'tdi, lekin doim ehtiyot bo'ling.\n\n"
    
    # Aniqlangan muammolar
    if reasons:
        report += "📋 **Aniqlangan muammolar:**\n"
        for reason in reasons:
            report += f"• {reason}\n"
        report += "\n"
    
    # Domen ma'lumotlari
    if age_info['status'] == 'success' and age_info['created_date']:
        report += f"📅 **Sayt ochilgan sana:** {age_info['created_date']}\n"
        report += f"⏰ **Sayt yoshi:** {age_info['days']} kun\n"
        if age_info.get('registrar'):
            report += f"🏢 **Registrar:** {age_info['registrar']}\n"
        report += "\n"
    
    # VirusTotal natijasi
    if vt_result and vt_result['status'] == 'success':
        report += f"🛡 **VirusTotal tekshiruvi:**\n"
        report += f"   • Xavfli: {vt_result['malicious']}\n"
        report += f"   • Shubhali: {vt_result['suspicious']}\n"
        report += f"   • Xavfsiz: {vt_result['harmless']}\n\n"
        
        if vt_result['is_dangerous']:
            report += "⛔️ **VirusTotal: XAVFLI!**\n\n"
    
    # Google Safe Browsing natijasi
    if gsb_result and gsb_result['status'] == 'success':
        if gsb_result['is_dangerous']:
            report += f"⛔️ **Google: XAVFLI!**\n"
            report += f"   Tahdid turlari: {', '.join(gsb_result['threat_types'])}\n\n"
    
    # Xavfsizlik maslahatlari
    if risk_score >= RISK_THRESHOLDS['HIGH']:
        report += "💡 **Maslahatlar:**\n"
        report += "• Hech qanday shaxsiy ma'lumot bermang\n"
        report += "• Parol yoki karta raqamini kiritmang\n"
        report += "• Bu linkni do'stlaringizga yubormang\n"
        report += "• Shubhali bo'lsa, rasmiy saytdan kirish yaxshiroq\n"
    
    return report

def create_report_button(url, domain):
    """Shikoyat qilish tugmasini yaratish"""
    markup = types.InlineKeyboardMarkup()
    callback_data = f"report:{domain}"
    
    # Telegram callback_data maksimal 64 bayt bo'lishi kerak
    if len(callback_data) > 64:
        callback_data = callback_data[:64]
    
    btn_report = types.InlineKeyboardButton(
        text="🚨 Bu sayt phishing deb hisoblayman",
        callback_data=callback_data
    )
    markup.add(btn_report)
    return markup

def create_main_menu(is_admin=False):
    """Foydalanuvchilar uchun qulay menyu"""
    menu = types.ReplyKeyboardMarkup(resize_keyboard=True)
    menu.row("📝 Murojaat", "🛡 Maslahatlar")
    menu.row("📘 Kiber savodxonlik", "ℹ️ Yordam")
    if AI_ENABLED:
        menu.row("🤖 AI Maslahatchi")
    menu.row("📌 Murojaat holati")
    if is_admin:
        menu.row("🛠 Admin panel")
    return menu

def get_urls_from_message(message, raw_text):
    """Xabardagi URL'larni entities va matndan yig'ish"""
    urls = []
    # Entities ichidan URL olish
    entities = (message.entities or []) + (message.caption_entities or [])
    for ent in entities:
        if ent.type == 'url' and raw_text:
            urls.append(raw_text[ent.offset:ent.offset + ent.length])
        elif ent.type == 'text_link' and ent.url:
            urls.append(ent.url)
    # Matndan ajratish (yashirilgan linklar ham)
    urls.extend(analyzer.extract_urls_from_text(raw_text))
    # Dublikatlarni olib tashlash
    seen = set()
    unique = []
    for url in urls:
        if url not in seen:
            seen.add(url)
            unique.append(url)
    return unique

# ==================== BOT HANDLERLARI ====================

@bot.message_handler(commands=['start', 'help'])
def send_welcome(message):
    """Start va Help buyruqlari"""
    welcome_text = (
        "👋 **Assalomu alaykum!**\n\n"
        "Men **Kiber-Himo** botiman 🛡\n"
        "Siz yuborgan xabar yoki linkni tekshiraman.\n\n"
        "**✅ Qanday foydalanasiz (3 qadam):**\n"
        "1) Shubhali link yoki xabarni menga yuboring\n"
        "2) Men xavf darajasini chiqaraman\n"
        "3) Agar xavfli bo'lsa, kirmang va ma'lumot bermang\n\n"
        "**✍️ Misollar:**\n"
        "• `click.uz`\n"
        "• `hxxps://payme[.]uz-bonus[.]com`\n"
        "• `Hisobingiz bloklanadi, OTP kod yuboring`\n\n"
        "**🧰 Men nimalarni tekshiraman?**\n"
        "• Linklar xavfsizligi (phishing)\n"
        "• Matndagi aldov belgilarini\n"
        "• Brendga taqlid va shoshilinchlik\n"
        "• Domen yoshi va xavfli kengaytmalar\n\n"
        "**Buyruqlar:**\n"
        "/start - Boshlash\n"
        "/help - Yordam\n"
        "/tips - Xavfsizlik maslahatlari\n\n"
        "💡 **Eslatma:** 100% kafolat yo'q. Har doim ehtiyot bo'ling."
    )
    is_admin = message.from_user.id in ADMIN_IDS
    if is_admin:
        welcome_text += "\n\n🛠 Siz admin sifatida kirdingiz. Menyudan **Admin panel** ni ochishingiz mumkin."
    bot.reply_to(message, welcome_text, parse_mode='Markdown', reply_markup=create_main_menu(is_admin=is_admin))

@bot.message_handler(commands=['help'])
def show_help(message):
    help_text = (
        "ℹ️ **Foydalanish bo'yicha qo'llanma**\n\n"
        "**1) Link yuboring**\n"
        "Misol: `click.uz` yoki `https://example.com`\n\n"
        "**2) Matn yuboring (linksiz ham bo'ladi)**\n"
        "Misol: `Hisobingiz bloklanadi, OTP kod yuboring`\n\n"
        "**3) Natijani o'qing**\n"
        "🔴 Xavfli  — kirmang, ma'lumot bermang\n"
        "🟡 Shubhali — rasmiyligini tekshiring\n"
        "🟢 Xavfsiz — lekin baribir ehtiyot bo'ling\n\n"
        "**Qanday hollarda xavfli bo'ladi?**\n"
        "• Parol/OTP/PIN/CVV so'rasa\n"
        "• Shoshilinchlik bosimi bo'lsa\n"
        "• Rasmiy brendga o'xshatilsa\n"
        "• Yashirilgan link bo'lsa (hxxp, [.] dot)\n\n"
        "**Murojaat yuborish**\n"
        "• `📝 Murojaat` tugmasini bosing va savollarga javob bering\n"
        "• Dalil yuborish: `/evidence ID` va faylni birga yuboring\n\n"
        "**AI maslahatchi**\n"
        "• `🤖 AI Maslahatchi` ni bosing yoki `/ai savol` yozing\n\n"
        "**Murojaat holati**\n"
        "• `/status ID` yoki `📌 Murojaat holati`\n\n"
        "Agar xato topsangiz, shikoyat tugmasini bosing."
    )
    is_admin = message.from_user.id in ADMIN_IDS
    bot.reply_to(message, help_text, parse_mode='Markdown', reply_markup=create_main_menu(is_admin=is_admin))

@bot.message_handler(commands=['menu'])
def show_menu(message):
    is_admin = message.from_user.id in ADMIN_IDS
    bot.reply_to(message, "📌 Menyu ochildi.", reply_markup=create_main_menu(is_admin=is_admin))

@bot.message_handler(commands=['tips'])
def show_tips(message):
    tips = (
        "🛡 **Xavfsizlik maslahatlari**\n\n"
        "• Hech kimga OTP/PIN/CVV/parol bermang\n"
        "• Shoshilinch xabarlar ko'pincha aldov bo'ladi\n"
        "• Rasmiy saytga o'zingiz kirib tekshiring\n"
        "• Noma'lum ilovalarni yuklamang\n"
        "• Shubhali bo'lsa, bankka qo'ng'iroq qiling\n\n"
        "**Tez yordam:**\n"
        "• `ℹ️ Yordam` — qisqa qo'llanma"
    )
    is_admin = message.from_user.id in ADMIN_IDS
    bot.reply_to(message, tips, parse_mode='Markdown', reply_markup=create_main_menu(is_admin=is_admin))

@bot.message_handler(commands=['ai'])
def ai_command(message):
    text = message.text or ""
    parts = text.split(" ", 1)
    if len(parts) > 1 and parts[1].strip():
        reply = generate_ai_reply(parts[1].strip())
        is_admin = message.from_user.id in ADMIN_IDS
        bot.reply_to(message, f"🤖 **AI maslahati:**\n{reply}", parse_mode='Markdown', reply_markup=create_main_menu(is_admin=is_admin))
    else:
        ai_sessions[message.from_user.id] = True
        is_admin = message.from_user.id in ADMIN_IDS
        bot.reply_to(message, "🤖 Savolingizni yozing.", reply_markup=create_main_menu(is_admin=is_admin))

def show_cyber_guide(message):
    guide = (
        "📘 **Kiber savodxonlik — to'liq qo'llanma**\n\n"
        "**1) Phishingni 10 ta belgisi**\n"
        "• Shoshilinchlik: \"hozir\", \"bugun oxirgi\", \"hisob bloklanadi\"\n"
        "• Maxfiy kod so'rash: OTP/PIN/CVV/parol\n"
        "• Soxta brend: click/payme/uzum nomi, lekin domen boshqacha\n"
        "• Yashirilgan link: hxxp, [.] dot, qisqa linklar\n"
        "• Sovg'a/yutuq va'dasi: \"bonus\", \"sovg'a\", \"prezident yordami\"\n"
        "• Grammatik xatolar va g'alati so'zlar\n"
        "• Begona ilova yoki faylni yuklashga majburlash\n"
        "• Rasmiy sayt o'rniga login sahifa yuborish\n"
        "• Notanish raqam/akkauntdan kelgan xabar\n"
        "• Juda zo'r taklif: \"tekin\", \"bepul\", \"0 so'm\"\n\n"
        "**2) 3 qadamli tekshiruv odati**\n"
        "1) Linkni tekshirish: domen to'g'rimi? (click.uz ≠ cllck.uz)\n"
        "2) Xabarni tekshirish: OTP/PIN/CVV so'ralyaptimi?\n"
        "3) Rasmiy kanal: faqat rasmiy sayt/ilovadan kiring\n\n"
        "**3) Parol va 2FA qoidalari**\n"
        "• Har xizmatga alohida parol ishlating\n"
        "• Parol formati: 12+ belgi, harf+raqam+belgi\n"
        "• 2FA yoqing (Telegram, bank, email)\n"
        "• Parolni hech kimga bermang, hatto \"texnik yordam\" bo'lsa ham\n\n"
        "**4) Bank va karta xavfsizligi**\n"
        "• OTP/CVV/PIN — hech kim so'ramaydi\n"
        "• \"Kartani tekshirish uchun kod\" — bu firibgarlik\n"
        "• Karta limitlarini yoqing, kichik limitlar qo'ying\n"
        "• Shubhali tranzaksiya bo'lsa darhol bankka qo'ng'iroq qiling\n\n"
        "**5) Telegram/SMS aldovlari**\n"
        "• \"Siz yutdingiz\" — 99% aldov\n"
        "• \"Premium bepul\" — aldov\n"
        "• Notanish akkauntdan kelgan fayl/linkni ochmang\n"
        "• Do'st nomidan kelgan xabar ham soxta bo'lishi mumkin\n\n"
        "**6) Telefon va kompyuter xavfsizligi**\n"
        "• Noma'lum .apk/.exe o'rnatmang\n"
        "• Telefon yangilanishini yoqing\n"
        "• Play Market / App Store dan boshqa joydan yuklamang\n"
        "• Antivirus bo'lsin (kamida Defender)\n\n"
        "**7) Email xavfsizligi**\n"
        "• Gmail/pochta hisobiga 2FA yoqing\n"
        "• Emaildagi linklarga shoshilmang\n"
        "• \"Invoice/Hisob\" degan fayllarni tekshirmasdan ochmang\n\n"
        "**8) Agar aldangan bo'lsangiz**\n"
        "• Parolni darhol almashtiring\n"
        "• Bankga qo'ng'iroq qiling va kartani vaqtincha to'xtating\n"
        "• Telegram/Email 2FA ni yoqing\n"
        "• Shikoyat tugmasi orqali xabar bering\n\n"
        "**9) Tezkor qoida**\n"
        "Agar xabar sizni shoshirsa yoki maxfiy kod so'rasa — **bu aldov**.\n\n"
        "**10) Botdan foydalanish**\n"
        "• Link yuboring — xavfini ko'rsatadi\n"
        "• Oddiy matn yuboring — phishing alomatlarini topadi\n\n"
        "Agar xohlasangiz, alohida mavzu bo'yicha chuqurroq yo'riqnoma ham beraman."
    )
    is_admin = message.from_user.id in ADMIN_IDS
    bot.reply_to(message, guide, parse_mode='Markdown', reply_markup=create_main_menu(is_admin=is_admin))

    report_sessions[message.from_user.id] = {
        "step": 1,
        "data": {
            "user_id": message.from_user.id,
            "user_username": message.from_user.username
        }
    }
    is_admin = message.from_user.id in ADMIN_IDS
    bot.reply_to(
        message,
        "📝 **Murojaat yuborish**\n\n"
        "Iltimos, to'liq va aniq javob bering.\n"
        "Bekor qilish uchun `/cancel` yozing.\n\n"
        "1/8: To'liq ismingizni kiriting (F.I.Sh).",
        parse_mode='Markdown',
        reply_markup=create_main_menu(is_admin=is_admin)
    )

@bot.message_handler(commands=['report'])
def report_command(message):
    start_victim_report(message)

@bot.message_handler(commands=['cancel'])
def cancel_report(message):
    if message.from_user.id in report_sessions:
        report_sessions.pop(message.from_user.id, None)
        is_admin = message.from_user.id in ADMIN_IDS
        bot.reply_to(message, "✅ Murojaat bekor qilindi.", reply_markup=create_main_menu(is_admin=is_admin))
    else:
        bot.reply_to(message, "ℹ️ Faol murojaat yo'q.")

@bot.message_handler(commands=['evidence'])
def evidence_command(message):
    bot.reply_to(
        message,
        "Dalil yuborish uchun: `/evidence ID` va shu xabarga rasm yoki faylni qo'shib yuboring.\n"
        "Misol: `/evidence 12`",
        parse_mode='Markdown'
    )

@bot.message_handler(commands=['status'])
def status_command(message):
    text = message.text or ""
    report_id = _extract_report_id(text)
    is_admin = message.from_user.id in ADMIN_IDS
    if not report_id:
        last_report = get_last_victim_report_for_user(message.from_user.id)
        if not last_report:
            bot.reply_to(message, "ℹ️ Sizda murojaat topilmadi.", reply_markup=create_main_menu(is_admin=is_admin))
            return
        report_id = last_report.id
    report = get_victim_report_by_id(report_id)
    if not report or (report.user_id != message.from_user.id and not is_admin):
        bot.reply_to(message, "❌ Murojaat topilmadi yoki ruxsat yo'q.")
        return
    bot.reply_to(
        message,
        f"📌 Murojaat ID: `{report.id}`\n"
        f"Holat: **{report.status or 'new'}**\n"
        f"Vaqt: {report.created_at}",
        parse_mode='Markdown',
        reply_markup=create_main_menu(is_admin=is_admin)
    )

def _extract_report_id(text):
    import re
    if not text:
        return None
    match = re.search(r'(\d{1,10})', text)
    if not match:
        return None
    return int(match.group(1))

@bot.message_handler(content_types=['photo', 'document'])
def handle_evidence(message):
    caption = message.caption or ""
    if "/evidence" not in caption.lower() and "id" not in caption.lower():
        return

    report_id = _extract_report_id(caption)
    if not report_id:
        bot.reply_to(message, "❌ Report ID topilmadi. Masalan: `/evidence 12`", parse_mode='Markdown')
        return

    if message.content_type == "photo":
        file_id = message.photo[-1].file_id
        file_type = "photo"
    else:
        file_id = message.document.file_id
        file_type = "document"

    report = attach_victim_evidence(report_id, file_id, file_type)
    if not report:
        bot.reply_to(message, "❌ Murojaat topilmadi yoki saqlashda xatolik.")
        return

    bot.reply_to(message, f"✅ Dalil qabul qilindi. Report ID: `{report_id}`", parse_mode='Markdown')

    try:
        if file_type == "photo":
            bot.send_photo(ADMIN_GROUP_ID, file_id, caption=f"📎 Dalil | Report ID: {report_id}")
        else:
            bot.send_document(ADMIN_GROUP_ID, file_id, caption=f"📎 Dalil | Report ID: {report_id}")
    except Exception:
        pass

@bot.message_handler(func=lambda message: message.from_user.id in report_sessions)
def handle_victim_report(message):
    session = report_sessions.get(message.from_user.id)
    if not session:
        return

    step = session["step"]
    data = session["data"]
    text = (message.text or "").strip()

    if step == 1:
        if len(text) < 3:
            bot.reply_to(message, "Iltimos, to'liq ismingizni kiriting.")
            return
        data["full_name"] = text
        session["step"] = 2
        bot.reply_to(message, "2/8: Telefon raqamingiz (misol: +998901234567).")
        return

    if step == 2:
        data["phone"] = text or None
        session["step"] = 3
        bot.reply_to(message, "3/8: Holat turi (link / apk / qo'ng'iroq / sms / ijtimoiy tarmoq).")
        return

    if step == 3:
        data["incident_type"] = text or "noma'lum"
        session["step"] = 4
        bot.reply_to(message, "4/8: Vaziyatni qisqacha yozing (nima bo'lganini tushuntiring).")
        return

    if step == 4:
        if len(text) < 10:
            bot.reply_to(message, "Iltimos, vaziyatni batafsilroq yozing.")
            return
        data["description"] = text
        session["step"] = 5
        bot.reply_to(message, "5/8: Qaysi linkga kirdingiz yoki qaysi APK/faylni ochdingiz?")
        return

    if step == 5:
        data["link_or_apk"] = text or None
        session["step"] = 6
        bot.reply_to(message, "6/8: Zarar miqdori (bo'lsa). Masalan: 500000 so'm. Bo'lmasa `yo'q` deb yozing.")
        return

    if step == 6:
        data["loss_amount"] = text
        session["step"] = 7
        bot.reply_to(message, "7/8: Hodisa qachon bo'lgan? (sana va vaqt)")
        return

    if step == 7:
        data["incident_time"] = text
        session["step"] = 8
        bot.reply_to(message, "8/8: Bank/telefon operatori (bo'lsa). Masalan: Payme/Click/Uzcard.")
        return

    if step == 8:
        data["bank_or_operator"] = text or None
        data["evidence_file_id"] = None
        data["evidence_file_type"] = None

        report_id = save_victim_report(data)
        report_sessions.pop(message.from_user.id, None)

        is_admin = message.from_user.id in ADMIN_IDS
        if report_id:
            bot.reply_to(
                message,
                f"✅ Murojaatingiz qabul qilindi. ID: `{report_id}`\n"
                "Agar qo'shimcha dalil (screenshot) yubormoqchi bo'lsangiz, shu ID ni yozib yuboring.",
                parse_mode='Markdown',
                reply_markup=create_main_menu(is_admin=is_admin)
            )
            bot.send_message(
                message.chat.id,
                "⚠️ **Tezkor yordam:**\n"
                "1) Parollarni darhol almashtiring\n"
                "2) Bank bilan bog'lanib kartani vaqtincha to'xtating\n"
                "3) SMS/Email 2FA ni yoqing\n"
                "4) Shubhali ilovani o'chiring va qurilmani tekshiring",
                parse_mode='Markdown'
            )
            try:
                markup = types.InlineKeyboardMarkup()
                btn_reviewed = types.InlineKeyboardButton("✅ Ko'rib chiqildi", callback_data=f"victim_status:{report_id}:reviewed")
                btn_resolved = types.InlineKeyboardButton("🏁 Yechildi", callback_data=f"victim_status:{report_id}:resolved")
                markup.add(btn_reviewed, btn_resolved)

                ai_summary = ""
                if AI_ENABLED:
                    ai_summary = generate_ai_reply(
                        f"Turi: {data.get('incident_type')}. "
                        f"Link/APK: {data.get('link_or_apk')}. "
                        f"Zarar: {data.get('loss_amount')}. "
                        f"Tavsif: {data.get('description')}"
                    )
                if ai_summary:
                    ai_summary = f"\n\n🤖 AI tahlil:\n{ai_summary}"

                bot.send_message(
                    ADMIN_GROUP_ID,
                    "📨 **Yangi murojaat**\n\n"
                    f"ID: `{report_id}`\n"
                    f"F.I.Sh: `{data.get('full_name')}`\n"
                    f"Telefon: `{data.get('phone')}`\n"
                    f"Turi: `{data.get('incident_type')}`\n"
                    f"Link/APK: `{data.get('link_or_apk')}`\n"
                    f"Zarar: `{data.get('loss_amount')}`\n"
                    f"Vaqt: `{data.get('incident_time')}`\n"
                    f"Bank/Operator: `{data.get('bank_or_operator')}`\n\n"
                    f"Tavsif: {data.get('description')}"
                    f"{ai_summary}",
                    parse_mode='Markdown',
                    reply_markup=markup
                )
            except Exception:
                pass
        else:
            bot.reply_to(message, "❌ Murojaatni saqlashda xatolik yuz berdi.")
        return

# ==================== MUROJAAT (FISHING QURBONI) ====================

def start_victim_report(message):
    """Murojaatni boshlash"""
@bot.message_handler(func=lambda message: message.text in ["🛡 Maslahatlar", "📘 Kiber savodxonlik", "ℹ️ Yordam", "📝 Murojaat", "🛠 Admin panel", "🤖 AI Maslahatchi", "📌 Murojaat holati"])
def handle_menu_buttons(message):
    if message.text == "🛡 Maslahatlar":
        show_tips(message)
    elif message.text == "📘 Kiber savodxonlik":
        show_cyber_guide(message)
    elif message.text == "📝 Murojaat":
        start_victim_report(message)
    elif message.text == "🤖 AI Maslahatchi":
        ai_sessions[message.from_user.id] = True
        is_admin = message.from_user.id in ADMIN_IDS
        bot.reply_to(
            message,
            "🤖 Savolingizni yozing. AI sizga individual maslahat beradi.",
            reply_markup=create_main_menu(is_admin=is_admin)
        )
    elif message.text == "📌 Murojaat holati":
        status_command(message)
    elif message.text == "🛠 Admin panel":
        admin_panel(message)
    else:
        send_welcome(message)

def build_admin_stats():
    """Admin uchun umumiy statistika"""
    from database import SessionLocal, ScannedURL, UserReport, BlacklistedDomain
    from sqlalchemy import func

    db = SessionLocal()
    try:
        total_scans = db.query(ScannedURL).count()
        total_phishing = db.query(ScannedURL).filter(ScannedURL.is_phishing == True).count()
        total_reports = db.query(UserReport).count()
        total_blacklisted = db.query(BlacklistedDomain).count()
        unique_users = db.query(func.count(func.distinct(ScannedURL.user_id))).scalar() or 0

        phishing_rate = 0
        if total_scans > 0:
            phishing_rate = round((total_phishing / total_scans) * 100, 1)

        return (
            "📈 **Admin Statistika (umumiy)**\n\n"
            f"👥 Foydalanuvchilar soni: {unique_users}\n"
            f"🔍 Tekshirilgan linklar: {total_scans}\n"
            f"🚫 Phishing aniqlangan: {total_phishing} ({phishing_rate}%)\n"
            f"📝 Shikoyatlar: {total_reports}\n"
            f"⛔️ Qora ro'yxat: {total_blacklisted}\n"
        )
    finally:
        db.close()

def build_user_stats():
    """Admin uchun foydalanuvchi statistikasi"""
    from database import SessionLocal, ScannedURL
    from sqlalchemy import func

    db = SessionLocal()
    try:
        top_users = db.query(
            ScannedURL.user_id,
            func.count(ScannedURL.id).label('count')
        ).group_by(ScannedURL.user_id).order_by(func.count(ScannedURL.id).desc()).limit(10).all()

        text = "👥 **Foydalanuvchi faolligi (Top 10)**\n\n"
        if not top_users:
            text += "Hozircha ma'lumot yo'q."
        else:
            for user_id, count in top_users:
                text += f"• ID `{user_id}` — {count} ta tekshiruv\n"
        return text
    finally:
        db.close()

def build_top_domains():
    """Eng ko'p tekshirilgan domenlar"""
    from database import SessionLocal, ScannedURL
    from sqlalchemy import func

    db = SessionLocal()
    try:
        top_domains = db.query(
            ScannedURL.domain,
            func.count(ScannedURL.id).label('count')
        ).group_by(ScannedURL.domain).order_by(func.count(ScannedURL.id).desc()).limit(10).all()

        text = "🌐 **Top domenlar (Top 10)**\n\n"
        if not top_domains:
            text += "Hozircha ma'lumot yo'q."
        else:
            for domain, count in top_domains:
                text += f"• `{domain}` — {count} ta tekshiruv\n"
        return text
    finally:
        db.close()

def build_recent_victim_reports():
    """So'nggi murojaatlar (admin)"""
    reports = get_recent_victim_reports(10)
    text = "📨 **So'nggi murojaatlar (Top 10)**\n\n"
    if not reports:
        text += "Hozircha murojaatlar yo'q."
        return text
    for r in reports:
        text += (
            f"• ID `{r.id}` | `{r.full_name}` | `{r.incident_type}`\n"
            f"  Link/APK: {r.link_or_apk or 'yo‘q'}\n"
            f"  Zarar: {r.loss_amount or 'noma’lum'} | Vaqt: {r.incident_time or 'noma’lum'}\n\n"
        )
    return text

def export_victim_reports_csv(path):
    """Murojaatlarni CSVga export"""
    reports = get_recent_victim_reports(1000)
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow([
            "id", "user_id", "username", "full_name", "phone", "incident_type",
            "description", "link_or_apk", "loss_amount", "incident_time",
            "bank_or_operator", "status", "created_at"
        ])
        for r in reports:
            writer.writerow([
                r.id, r.user_id, r.user_username, r.full_name, r.phone,
                r.incident_type, r.description, r.link_or_apk, r.loss_amount,
                r.incident_time, r.bank_or_operator, r.status, r.created_at
            ])

@bot.message_handler(commands=['admin'])
def admin_panel(message):
    """Admin panel (faqat adminlar uchun)"""
    if message.from_user.id not in ADMIN_IDS:
        bot.reply_to(message, "❌ Sizda admin huquqlari yo'q.")
        return
    
    markup = types.InlineKeyboardMarkup()
    btn_stats = types.InlineKeyboardButton("📈 Umumiy statistika", callback_data="admin:stats")
    btn_users = types.InlineKeyboardButton("👥 Foydalanuvchilar", callback_data="admin:users")
    btn_top_domains = types.InlineKeyboardButton("🌐 Top domenlar", callback_data="admin:domains")
    btn_reports = types.InlineKeyboardButton("📝 Shikoyatlar", callback_data="admin:reports")
    btn_blacklist = types.InlineKeyboardButton("⛔️ Qora ro'yxat", callback_data="admin:blacklist")
    btn_victims = types.InlineKeyboardButton("📨 Murojaatlar", callback_data="admin:victims")
    btn_export = types.InlineKeyboardButton("📤 Export CSV", callback_data="admin:export")
    markup.add(btn_stats, btn_users)
    markup.add(btn_top_domains, btn_reports)
    markup.add(btn_blacklist, btn_victims)
    markup.add(btn_export)
    
    bot.reply_to(message, "🔐 **Admin Panel**\n\nTanlang:", reply_markup=markup, parse_mode='Markdown')

@bot.message_handler(func=lambda message: True)
def analyze_message(message):
    """Asosiy tahlil funksiyasi - matn yoki linklarni tekshirish"""
    if message.from_user.id in report_sessions:
        return
    if message.from_user.id in ai_sessions:
        ai_sessions.pop(message.from_user.id, None)
        is_admin = message.from_user.id in ADMIN_IDS
        reply = generate_ai_reply(message.text or "")
        bot.reply_to(message, f"🤖 **AI maslahati:**\n{reply}", parse_mode='Markdown', reply_markup=create_main_menu(is_admin=is_admin))
        return
    raw_text = (message.text or message.caption or "").strip()

    if not raw_text:
        is_admin = message.from_user.id in ADMIN_IDS
        bot.reply_to(message, "⚠️ Iltimos, matn yoki link yuboring.", reply_markup=create_main_menu(is_admin=is_admin))
        return

    # "Yozmoqda..." effekti
    bot.send_chat_action(message.chat.id, 'typing')

    # Xabardan URLlarni ajratish (entities + matn)
    urls = get_urls_from_message(message, raw_text)

    # Matn asosida phishing alomatlari
    text_score, text_reasons = analyzer.check_text_phishing_signals(raw_text)

    # URL topilmasa - matnning o'zini tahlil qilamiz
    if not urls:
        risk_level, emoji = get_risk_level(text_score)
        report = "🔍 **XABAR TAHLILI**\n\n"
        report += f"📊 Xavf bali: **{text_score}/100**\n\n"

        if risk_level in ['CRITICAL', 'HIGH']:
            report += f"{emoji} **NATIJA: XAVFLI XABAR (PHISHING) BO'LISHI MUMKIN!**\n"
            report += "🚫 Hech qanday maxfiy ma'lumot yubormang.\n\n"
        elif risk_level == 'MEDIUM':
            report += f"{emoji} **NATIJA: SHUBHALI XABAR**\n"
            report += "⚠️ Ehtiyot bo'ling, rasmiyligini tekshiring.\n\n"
        elif risk_level == 'LOW':
            report += f"{emoji} **NATIJA: KICHIK XAVF**\n"
            report += "ℹ️ Ehtimol xavfsiz, lekin hushyor bo'ling.\n\n"
        else:
            report += f"{emoji} **NATIJA: XAVF ALOMATLARI TOPILMADI**\n"
            report += "✅ Matnda aniq xavf belgisi topilmadi.\n\n"

        if text_reasons:
            report += "📋 **Aniqlangan alomatlar:**\n"
            for reason in text_reasons:
                report += f"• {reason}\n"

        is_admin = message.from_user.id in ADMIN_IDS
        bot.reply_to(message, report, parse_mode='Markdown', reply_markup=create_main_menu(is_admin=is_admin))
        return

    # Ko'p link bo'lsa, birinchi 3 tasini tekshiramiz
    if len(urls) > 3:
        bot.send_message(message.chat.id, f"🔗 {len(urls)} ta link topildi. Birinchi 3 tasini tekshiryapman.")

    for url in urls[:3]:
        # URL formatini tekshirish
        if not analyzer.is_valid_url(url):
            bot.send_message(
                message.chat.id,
                f"⚠️ Link formati noto'g'ri ko'rinadi: `{url}`",
                parse_mode='Markdown'
            )
            continue

        # URL dan domen ajratish
        domain_info = analyzer.extract_domain(url)
        if not domain_info:
            bot.send_message(message.chat.id, f"❌ Xatolik: `{url}` ni tahlil qilib bo'lmadi.", parse_mode='Markdown')
            continue

        domain = domain_info['domain']

        # Oq ro'yxat tekshiruvi
        if domain in OFFICIAL_DOMAINS:
            response = (
                f"✅ **XAVFSIZ SAYT**\n\n"
                f"🌐 Domen: `{domain}`\n\n"
                f"Bu rasmiy va tasdiqlangan O'zbekiston sayti.\n"
                f"Bemalol foydalanishingiz mumkin! 🎉"
            )
            bot.send_message(message.chat.id, response, parse_mode='Markdown')

            save_scan_result(
                url=url, domain=domain, risk_score=0, is_phishing=False,
                domain_age_days=None, domain_created_date='Rasmiy sayt',
                user_id=message.from_user.id,
                user_username=message.from_user.username
            )
            continue

        # Chuqur tahlil boshlash
        bot.send_message(message.chat.id, f"🔍 `{url}` tahlil qilinyapti...", parse_mode='Markdown')

        # WHOIS tekshiruvi
        age_info = security.check_domain_age(domain)

        # VirusTotal tekshiruvi (agar sozlangan bo'lsa)
        vt_result = security.check_virustotal(url)

        # Google Safe Browsing (agar sozlangan bo'lsa)
        gsb_result = security.check_google_safe_browsing(url)

        # Risk ballini hisoblash (URL asosida)
        risk_score, reasons = calculate_risk_score(url, domain_info, age_info)

        # Matn alomatlarini ham qo'shish
        if text_score > 0:
            risk_score = min(risk_score + text_score, 100)
            reasons.extend(text_reasons)

        # VirusTotal va Google natijalarini qo'shish
        if vt_result and vt_result.get('status') == 'success' and vt_result.get('is_dangerous'):
            risk_score = min(risk_score + 40, 100)
            reasons.append(f"⛔️ VirusTotal: {vt_result['malicious']} ta xavfli aniqlangan!")

        if gsb_result and gsb_result.get('status') == 'success' and gsb_result.get('is_dangerous'):
            risk_score = min(risk_score + 45, 100)
            reasons.append("⛔️ Google tomonidan xavfli deb belgilangan!")

        # Phishing ekanligini aniqlash
        is_phishing = risk_score >= RISK_THRESHOLDS['HIGH']

        # Hisobotni yaratish
        report = format_report(url, domain_info, risk_score, reasons, age_info, vt_result, gsb_result)

        # Tugmalar
        markup = None
        if risk_score < RISK_THRESHOLDS['CRITICAL']:
            markup = create_report_button(url, domain)

        # Javob yuborish
        is_admin = message.from_user.id in ADMIN_IDS
        if markup:
            bot.send_message(message.chat.id, report, parse_mode='Markdown', reply_markup=markup)
            bot.send_message(message.chat.id, "📌 Menyu", reply_markup=create_main_menu(is_admin=is_admin))
        else:
            bot.send_message(message.chat.id, report, parse_mode='Markdown', reply_markup=create_main_menu(is_admin=is_admin))

        # Bazaga saqlash
        save_scan_result(
            url=url,
            domain=domain,
            risk_score=risk_score,
            is_phishing=is_phishing,
            domain_age_days=age_info.get('days'),
            domain_created_date=age_info.get('created_date'),
            user_id=message.from_user.id,
            user_username=message.from_user.username
        )

        logger.info(f"URL tahlil qilindi: {domain} | Risk: {risk_score} | User: {message.from_user.id}")

# ==================== CALLBACK HANDLERLARI ====================

@bot.callback_query_handler(func=lambda call: call.data.startswith('report:'))
def handle_report(call):
    """Foydalanuvchi shikoyati"""
    domain = call.data.split(':', 1)[1]
    
    # Shikoyatni saqlash
    save_user_report(
        url=f"http://{domain}",
        domain=domain,
        user_id=call.from_user.id,
        user_username=call.from_user.username,
        reason="Foydalanuvchi phishing deb hisoblamoqda"
    )
    
    # Statistika
    stats = get_domain_stats(domain)
    
    bot.answer_callback_query(
        call.id,
        f"✅ Shikoyatingiz qabul qilindi. Rahmat!\nBu sayt haqida {stats['report_count']} ta shikoyat.",
        show_alert=True
    )
    
    # Xabarni yangilash
    bot.edit_message_reply_markup(
        chat_id=call.message.chat.id,
        message_id=call.message.message_id,
        reply_markup=None
    )
    
    logger.info(f"Shikoyat qabul qilindi: {domain} | User: {call.from_user.id}")

@bot.callback_query_handler(func=lambda call: call.data.startswith('admin:'))
def handle_admin_actions(call):
    """Admin harakatlari"""
    if call.from_user.id not in ADMIN_IDS:
        bot.answer_callback_query(call.id, "❌ Ruxsat yo'q", show_alert=True)
        return
    
    action = call.data.split(':', 1)[1]
    
    if action == 'stats':
        bot.send_message(call.message.chat.id, build_admin_stats(), parse_mode='Markdown')
    elif action == 'users':
        bot.send_message(call.message.chat.id, build_user_stats(), parse_mode='Markdown')
    elif action == 'domains':
        bot.send_message(call.message.chat.id, build_top_domains(), parse_mode='Markdown')
    elif action == 'victims':
        bot.send_message(call.message.chat.id, build_recent_victim_reports(), parse_mode='Markdown')
    elif action == 'export':
        os.makedirs("exports", exist_ok=True)
        export_path = os.path.join("exports", "victim_reports.csv")
        export_victim_reports_csv(export_path)
        try:
            with open(export_path, "rb") as f:
                bot.send_document(call.message.chat.id, f, caption="📤 Murojaatlar CSV export")
        except Exception:
            pass
    elif action == 'reports':
        show_recent_reports(call.message.chat.id)
    elif action == 'blacklist':
        show_blacklist(call.message.chat.id)
    
    bot.answer_callback_query(call.id)

@bot.callback_query_handler(func=lambda call: call.data.startswith('victim_status:'))
def handle_victim_status(call):
    if call.from_user.id not in ADMIN_IDS:
        bot.answer_callback_query(call.id, "❌ Ruxsat yo'q", show_alert=True)
        return

    _, report_id, status = call.data.split(":", 2)
    report = update_victim_report_status(int(report_id), status)
    if not report:
        bot.answer_callback_query(call.id, "Murojaat topilmadi", show_alert=True)
        return

    bot.answer_callback_query(call.id, f"Status: {status}", show_alert=True)
    try:
        if report.user_id:
            bot.send_message(
                report.user_id,
                f"✅ Murojaatingiz holati yangilandi: **{status}**",
                parse_mode='Markdown'
            )
    except Exception:
        pass
    try:
        bot.send_message(ADMIN_GROUP_ID, f"✅ Murojaat ID `{report.id}` holati: **{status}**", parse_mode='Markdown')
    except Exception:
        pass

def show_recent_reports(chat_id):
    """So'nggi shikoyatlarni ko'rsatish"""
    from database import SessionLocal, UserReport
    from sqlalchemy import func
    
    db = SessionLocal()
    try:
        # Eng ko'p shikoyat qilingan saytlar
        top_reports = db.query(
            UserReport.domain,
            func.count(UserReport.id).label('count')
        ).group_by(UserReport.domain).order_by(func.count(UserReport.id).desc()).limit(10).all()
        
        if top_reports:
            text = "📊 **Eng ko'p shikoyat qilingan saytlar:**\n\n"
            for domain, count in top_reports:
                text += f"• `{domain}` - {count} ta shikoyat\n"
        else:
            text = "Hozircha shikoyatlar yo'q."
        
        bot.send_message(chat_id, text, parse_mode='Markdown')
    finally:
        db.close()

def show_blacklist(chat_id):
    """Qora ro'yxatni ko'rsatish"""
    from database import SessionLocal, BlacklistedDomain
    
    db = SessionLocal()
    try:
        blacklisted = db.query(BlacklistedDomain).order_by(
            BlacklistedDomain.added_date.desc()
        ).limit(20).all()
        
        if blacklisted:
            text = "⛔️ **Qora ro'yxat (oxirgi 20 ta):**\n\n"
            for item in blacklisted:
                text += f"• `{item.domain}`\n"
                text += f"  Sabab: {item.reason}\n"
                text += f"  Shikoyatlar: {item.report_count}\n\n"
        else:
            text = "Qora ro'yxat bo'sh."
        
        bot.send_message(chat_id, text, parse_mode='Markdown')
    finally:
        db.close()

# ==================== BOT ISHGA TUSHIRISH ====================

def main():
    """Botni ishga tushirish"""
    logger.info("🤖 Kiber-Himo bot ishga tushmoqda...")
    logger.info(f"🌐 Bot nomi: @{bot.get_me().username}")
    logger.info("✅ Bot tayyor! Xabarlarni kutmoqda...")
    
    try:
        bot.infinity_polling(timeout=60, long_polling_timeout=60)
    except Exception as e:
        logger.error(f"Xatolik yuz berdi: {e}")
        raise

if __name__ == '__main__':
    main()

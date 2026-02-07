import os
from dotenv import load_dotenv

# .env faylidan muhit o'zgaruvchilarini yuklash
load_dotenv()

# Telegram Bot sozlamalari
BOT_TOKEN = os.getenv('BOT_TOKEN')

# API kalitlari
GOOGLE_SAFE_BROWSING_API_KEY = os.getenv('GOOGLE_SAFE_BROWSING_API_KEY')
VIRUSTOTAL_API_KEY = os.getenv('VIRUSTOTAL_API_KEY')
GEMINI_API_KEY = os.getenv('GEMINI_API_KEY')

# AI sozlamalari
AI_ENABLED = True

# Ma'lumotlar bazasi
DATABASE_URL = os.getenv('DATABASE_URL', 'sqlite:///antiphishing.db')

# Oq ro'yxat - Rasmiy O'zbekiston saytlari
OFFICIAL_DOMAINS = [
    # To'lov tizimlari
    "click.uz", "payme.uz", "uzum.uz", "apelsin.uz", "oson.uz",
    "paynet.uz", "wallet.uz", "kapitalbank.uz",
    
    # Banklar
    "nbu.uz", "asakabank.uz", "ipotekabank.uz", "ipakyulibank.uz",
    "ofb.uz", "sqb.uz", "agrobank.uz", "hamkorbank.uz", "trustbank.uz",
    "tbcbank.uz", "universalbank.uz", "infinbank.uz", "ravnaqbank.uz",
    "turonbank.uz", "tengebank.uz", "ipakbank.uz", "orientfinance.uz",
    "mikrokreditbank.uz", "sanoatkapitalbank.uz", "davrbank.uz",
    "aloqabank.uz", "anorbank.uz", "qishloqqurilishbank.uz",
    
    # Davlat portallari
    "my.gov.uz", "gov.uz", "e-gov.uz", "id.gov.uz", "lex.uz",
    "president.uz", "openbudget.uz", "data.gov.uz", "mininnovation.uz",
    "mehnat.uz", "iibb.uz", "soliq.uz", "customs.uz",
    
    # Yangiliklar va media
    "daryo.uz", "kun.uz", "gazeta.uz", "yuz.uz", "uzdaily.uz",
    "xs.uz", "spot.uz", "uzbekistan24.uz", "dunyo.info",
    
    # Xizmatlar
    "uzairways.com", "railway.uz", "uzpost.uz", "uztelecom.uz",
    "beeline.uz", "mobiuz.uz", "ucell.uz", "uztea.uz", "uzmobile.uz",
    
    # Ta'lim
    "edu.uz", "dtm.uz", "hemis.uz", "ziyonet.uz", "maktab.uz",
    
    # Elektron savdo
    "olx.uz", "express24.uz", "iman.uz", "asaxiy.uz", "texnomart.uz",
    "mediapark.uz", "market.uzum.uz"
]

# Xavfli kalit so'zlar - Phishing belgilari
SUSPICIOUS_KEYWORDS = [
    # O'zbek tilida
    "yutuq", "bonus", "sovga", "puli", "fond", "invest", "tekin", 
    "bepul", "davlat", "kompensatsiya", "finans", "yordam", "mukofot",
    "million", "milliard", "reklama", "aksiya", "chegirma", "taklif",
    "telegram-premium", "premium-taklif", "premium-bepul",
    
    # Rus tilida
    "приз", "бонус", "подарок", "фонд", "президент", "помощь",
    "бесплатно", "компенсация", "выигрыш", "миллион", "акция",
    
    # Ingliz tilida
    "prize", "reward", "gift", "fund", "president", "help", 
    "free", "compensation", "win", "giveaway", "promo",
    
    # Brendlarni taqlid qilish
    "cllck", "payme-", "click-", "uzum-", "telegram-gift",
    "login-click", "verify-payme", "support-click", "help-payme",
    
    # Phishing uchun umumiy
    "confirm", "verify", "urgent", "security", "suspended", "action-required",
    "tasdiqlash", "tezkor", "xavfsizlik", "to'xtatilgan"
]

# Havfsiz TLD'lar (Top Level Domains)
SAFE_TLDS = ["uz", "com", "org", "net", "edu", "gov"]

# Xavfli TLD'lar - Ko'pincha phishing uchun ishlatiladi
SUSPICIOUS_TLDS = [
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "work", "click",
    "link", "download", "stream", "loan", "racing", "win", "bid"
]

# Risk ballari
RISK_THRESHOLDS = {
    'SAFE': 0,
    'LOW': 20,
    'MEDIUM': 40,
    'HIGH': 60,
    'CRITICAL': 80
}

# Domen yoshi chegaralari (kunlarda)
DOMAIN_AGE = {
    'VERY_NEW': 30,      # 1 oydan kam - juda xavfli
    'NEW': 180,          # 6 oydan kam - shubhali
    'ESTABLISHED': 365   # 1 yildan ko'p - ishonchli
}

# Admin foydalanuvchilar (ID'larni qo'shing)
ADMIN_IDS = [5573250102]  # Asosiy admin

# Admin guruh (murojaatlar shu yerga tushadi)
ADMIN_GROUP_ID = -1003213410307

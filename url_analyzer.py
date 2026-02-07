import re
import tldextract
import validators
from urllib.parse import urlparse
from config import SUSPICIOUS_KEYWORDS, SUSPICIOUS_TLDS, OFFICIAL_DOMAINS

class URLAnalyzer:
    """URL tahlil qilish va xavflarni aniqlash"""
    
    def __init__(self):
        self.suspicious_patterns = [
            r'\d{4,}',  # Ko'p raqamlar
            r'[a-z]{30,}',  # Juda uzun so'zlar
            r'--',  # Ikki tire ketma-ket
            r'\.\.',  # Ikki nuqta ketma-ket
        ]
        self._url_regex = re.compile(
            r'\b((?:https?://|www\.)[^\s<>()]+|'
            r'[a-z0-9][a-z0-9\-]{0,62}\.[a-z]{2,}(?:/[^\s<>()]*)?)\b',
            re.IGNORECASE
        )
        self._credential_terms = [
            "parol", "password", "otp", "kod", "sms kod", "sms-kod",
            "pin", "cvv", "cvc", "karta raqam", "plastik raqam",
            "login", "username", "пароль", "код", "смс", "пин"
        ]
        self._urgency_terms = [
            "tezkor", "shoshilinch", "hozir", "bugun", "oxirgi",
            "bloklanadi", "to'xtatiladi", "suspended", "urgent",
            "immediately", "срочно", "немедленно"
        ]
        self._impersonation_terms = [
            "click", "payme", "uzum", "my.gov", "gov.uz", "bank",
            "soliq", "iibb", "telegram", "president", "prezident",
            "uzcard", "humo", "visa", "mastercard", "kapitalbank",
            "hamkorbank", "agrobank", "ipakyuli", "nbu", "sqb", "ofb"
        ]
        self._shorteners = {
            "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
            "is.gd", "cutt.ly", "rebrand.ly", "t.ly", "rb.gy",
            "clck.ru", "shorturl.at"
        }
        self._personal_data_terms = [
            "pasport", "passport", "seriya", "id karta", "idcard",
            "pinfl", "jshshir", "inn", "karta raqam", "card number",
            "cvv", "cvc", "otp", "sms kod", "sms-kod"
        ]
        self._download_terms = [
            ".apk", ".exe", ".msi", ".bat", ".scr", ".jar",
            "yuklab oling", "download", "install"
        ]
    
    def extract_domain(self, url):
        """URL dan asosiy domenni ajratib olish"""
        try:
            # URL formatlashni tekshirish
            if not url.startswith(('http://', 'https://')):
                url = 'http://' + url
            
            extracted = tldextract.extract(url)
            domain = f"{extracted.domain}.{extracted.suffix}"
            subdomain = extracted.subdomain
            
            return {
                'domain': domain,
                'subdomain': subdomain,
                'full_domain': f"{subdomain}.{domain}" if subdomain else domain,
                'tld': extracted.suffix
            }
        except Exception as e:
            return None
    
    def is_valid_url(self, url):
        """URL to'g'ri formatda ekanligini tekshirish"""
        if not url.startswith(('http://', 'https://')):
            url = 'http://' + url
        return validators.url(url)
    
    def check_suspicious_keywords(self, url):
        """Xavfli kalit so'zlarni tekshirish"""
        url_lower = url.lower()
        found_keywords = []
        
        for keyword in SUSPICIOUS_KEYWORDS:
            if keyword in url_lower:
                found_keywords.append(keyword)
        
        return found_keywords
    
    def check_brand_impersonation(self, domain):
        """Mashhur brendlarga o'xshashlikni tekshirish"""
        impersonations = []
        
        # Click.uz taqlidi
        if 'click' in domain and domain != 'click.uz':
            impersonations.append({
                'brand': 'Click',
                'severity': 'high',
                'message': "Click.uz brendiga o'xshatilgan soxta manzil!"
            })
        
        # Payme.uz taqlidi
        if 'payme' in domain and domain != 'payme.uz':
            impersonations.append({
                'brand': 'Payme',
                'severity': 'high',
                'message': "Payme.uz brendiga o'xshatilgan soxta manzil!"
            })
        
        # Uzum taqlidi
        if 'uzum' in domain and domain != 'uzum.uz':
            impersonations.append({
                'brand': 'Uzum',
                'severity': 'high',
                'message': "Uzum.uz brendiga o'xshatilgan soxta manzil!"
            })
        
        # My.gov.uz taqlidi
        if 'gov' in domain and domain not in ['my.gov.uz', 'gov.uz', 'e-gov.uz']:
            if 'my' in domain or 'egov' in domain or 'e-gov' in domain:
                impersonations.append({
                    'brand': 'My.gov.uz',
                    'severity': 'critical',
                    'message': "Davlat portaliga o'xshatilgan soxta manzil!"
                })
        
        # Prezident saytiga taqlid
        if 'prezident' in domain or 'president' in domain:
            if domain != 'president.uz':
                impersonations.append({
                    'brand': 'President.uz',
                    'severity': 'critical',
                    'message': "Prezident rasmiy saytiga o'xshatilgan soxta manzil!"
                })
        
        return impersonations
    
    def check_suspicious_tld(self, tld):
        """Xavfli domen kengaytmasini tekshirish"""
        return tld in SUSPICIOUS_TLDS
    
    def check_url_patterns(self, url):
        """URL tarkibidagi shubhali naqshlarni tekshirish"""
        suspicious_patterns = []
        
        for pattern in self.suspicious_patterns:
            if re.search(pattern, url):
                suspicious_patterns.append(pattern)
        
        # IP manzil o'rnida domen
        ip_pattern = r'http[s]?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}'
        if re.match(ip_pattern, url):
            suspicious_patterns.append('IP manzil ishlatilgan (domenga o\'xshamaydi)')
        
        # @ belgisi (phishing uchun mashhur usul)
        if '@' in url:
            suspicious_patterns.append('URL da @ belgisi bor (phishing belgisi)')
        
        return suspicious_patterns
    
    def check_typosquatting(self, domain):
        """Matn xatosi orqali o'xshatish (typosquatting)"""
        typos = []
        
        # Click -> Cllck, Clik, Clickk
        for official in OFFICIAL_DOMAINS:
            # Levenshtein masofasi (soddalashtirilgan)
            if self._similar_strings(domain, official):
                if domain != official:
                    typos.append({
                        'original': official,
                        'fake': domain,
                        'message': f"'{official}' ga juda o'xshash, lekin farqli!"
                    })
        
        return typos
    
    def _similar_strings(self, s1, s2):
        """Ikki string o'xshashligini tekshirish"""
        if abs(len(s1) - len(s2)) > 3:
            return False
        
        # Agar 80% harflar mos kelsa
        matches = sum(1 for a, b in zip(s1, s2) if a == b)
        max_len = max(len(s1), len(s2))
        
        if max_len == 0:
            return False
        
        similarity = matches / max_len
        return similarity > 0.8
    
    def check_https(self, url):
        """HTTPS ishlatilganini tekshirish"""
        return url.startswith('https://')

    def check_url_shortener(self, domain):
        """URL qisqartiruvchi xizmatlar"""
        return domain in self._shorteners
    
    def analyze_url_structure(self, url):
        """URL tuzilmasini batafsil tahlil qilish"""
        parsed = urlparse(url)
        
        analysis = {
            'scheme': parsed.scheme,
            'netloc': parsed.netloc,
            'path': parsed.path,
            'params': parsed.params,
            'query': parsed.query,
            'fragment': parsed.fragment,
            'has_https': parsed.scheme == 'https',
            'has_subdomain': len(parsed.netloc.split('.')) > 2,
            'path_depth': len([p for p in parsed.path.split('/') if p]),
            'has_query': bool(parsed.query),
        }
        
        return analysis

    def _normalize_text_for_urls(self, text):
        """URL ni ajratish uchun matnni normallashtirish"""
        normalized = text.lower()
        normalized = normalized.replace("hxxps://", "https://")
        normalized = normalized.replace("hxxp://", "http://")
        normalized = normalized.replace("hxxps", "https")
        normalized = normalized.replace("hxxp", "http")
        normalized = normalized.replace("[.]", ".").replace("(.)", ".").replace("{.}", ".")
        normalized = normalized.replace("[dot]", ".").replace("(dot)", ".").replace("{dot}", ".")
        normalized = re.sub(r'\s+dot\s+', '.', normalized, flags=re.IGNORECASE)
        normalized = normalized.replace("://", "://")
        return normalized

    def extract_urls_from_text(self, text):
        """Matndan URLlarni ajratib olish (oddiy va yashirilgan)"""
        normalized = self._normalize_text_for_urls(text)
        matches = self._url_regex.findall(normalized)
        urls = []
        for match in matches:
            url = match.strip(".,;:!?)\"]'<>")
            if url:
                urls.append(url)
        # Dublikatlarni olib tashlash
        seen = set()
        unique = []
        for url in urls:
            if url not in seen:
                seen.add(url)
                unique.append(url)
        return unique

    def check_text_phishing_signals(self, text):
        """Matndan phishing alomatlarini aniqlash (link bo'lmasa ham)"""
        text_lower = text.lower()
        score = 0
        reasons = []

        # Kalit so'zlar (umumiy shubha)
        keyword_hits = [k for k in SUSPICIOUS_KEYWORDS if k in text_lower]
        if keyword_hits:
            score += min(40, 10 * len(keyword_hits))
            reasons.append(f"⚠️ Shubhali so'zlar: {', '.join(keyword_hits)}")

        # Maxfiy ma'lumot so'rash
        if any(term in text_lower for term in self._credential_terms):
            score += 35
            reasons.append("🔐 Parol/OTP/PIN/CVV kabi maxfiy ma'lumot so'ralmoqda")

        # Shaxsiy ma'lumotlarni so'rash
        if any(term in text_lower for term in self._personal_data_terms):
            score += 25
            reasons.append("🪪 Shaxsiy ma'lumotlar (pasport/PINFL/ID) so'ralmoqda")

        # Shoshilinchlik bosimi
        if any(term in text_lower for term in self._urgency_terms):
            score += 15
            reasons.append("⏱ Shoshilinchlik bosimi bor (tezkor/bugun/urgent)")

        # Brend yoki davlatga taqlid ehtimoli
        if any(term in text_lower for term in self._impersonation_terms):
            score += 10
            reasons.append("🏷 Mashhur brend yoki davlat nomi ishlatilgan")

        # Linkni bosishga undash (link bo'lmasa ham)
        if re.search(r'\b(bosing|bosib|havola|link|kirib|click|tap)\b', text_lower):
            score += 10
            reasons.append("🔗 Havolani bosishga undash bor")

        # Telefon raqam yoki karta raqami yuborishni so'rash
        if self._contains_phone_number(text_lower):
            score += 10
            reasons.append("📞 Telefon raqami keltirilgan yoki so'ralgan")

        if self._contains_card_number(text_lower):
            score += 30
            reasons.append("💳 Karta raqami ko'rinadi (kiritish so'ralgan bo'lishi mumkin)")

        # Shubhali fayl yuklab olishga undash
        if any(term in text_lower for term in self._download_terms):
            score += 20
            reasons.append("⬇️ Ilova/fayl yuklab olishga undash bor")

        return min(score, 100), reasons

    def _contains_phone_number(self, text):
        """Telefon raqamini taxminan aniqlash"""
        phone_pattern = re.compile(r'(\+?\d[\d\s\-()]{7,}\d)')
        return bool(phone_pattern.search(text))

    def _contains_card_number(self, text):
        """Karta raqami (Luhn) tekshiruvi"""
        digits = re.findall(r'(?:\d[ -]*?){13,19}', text)
        for raw in digits:
            number = re.sub(r'[^0-9]', '', raw)
            if 13 <= len(number) <= 19 and self._luhn_check(number):
                return True
        return False

    def _luhn_check(self, number):
        """Luhn algoritmi"""
        total = 0
        reverse_digits = number[::-1]
        for idx, ch in enumerate(reverse_digits):
            digit = int(ch)
            if idx % 2 == 1:
                digit *= 2
                if digit > 9:
                    digit -= 9
            total += digit
        return total % 10 == 0

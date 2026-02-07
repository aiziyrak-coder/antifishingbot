import whois
import datetime
import requests
from config import (
    GOOGLE_SAFE_BROWSING_API_KEY, 
    VIRUSTOTAL_API_KEY,
    DOMAIN_AGE
)

class SecurityChecker:
    """Xavfsizlik tekshiruvlari - WHOIS, VirusTotal, Google Safe Browsing"""
    
    def __init__(self):
        self.vt_api_key = VIRUSTOTAL_API_KEY
        self.gsb_api_key = GOOGLE_SAFE_BROWSING_API_KEY
    
    def check_domain_age(self, domain):
        """WHOIS orqali domen yoshini tekshirish"""
        try:
            w = whois.whois(domain)
            creation_date = w.creation_date
            
            # Ba'zan ro'yxat qaytadi
            if isinstance(creation_date, list):
                creation_date = creation_date[0]
            
            if creation_date:
                now = datetime.datetime.now()
                
                # Agar creation_date timezone-aware bo'lsa, uni naive qilamiz
                if creation_date.tzinfo is not None:
                    creation_date = creation_date.replace(tzinfo=None)
                
                age = now - creation_date
                days = age.days
                
                return {
                    'days': days,
                    'created_date': creation_date.strftime('%Y-%m-%d'),
                    'age_category': self._categorize_age(days),
                    'registrar': w.registrar if hasattr(w, 'registrar') else 'Noma\'lum',
                    'status': 'success'
                }
            else:
                return {
                    'days': None,
                    'created_date': 'Noma\'lum',
                    'age_category': 'unknown',
                    'status': 'no_data'
                }
        except Exception as e:
            return {
                'days': None,
                'created_date': 'Xato',
                'age_category': 'unknown',
                'error': str(e),
                'status': 'error'
            }
    
    def _categorize_age(self, days):
        """Domen yoshini kategoriyalash"""
        if days < DOMAIN_AGE['VERY_NEW']:
            return 'very_new'
        elif days < DOMAIN_AGE['NEW']:
            return 'new'
        elif days < DOMAIN_AGE['ESTABLISHED']:
            return 'moderate'
        else:
            return 'established'
    
    def check_virustotal(self, url):
        """VirusTotal API orqali tekshirish"""
        if not self.vt_api_key or self.vt_api_key == 'sizning_virustotal_api_key':
            return {'status': 'disabled', 'message': 'VirusTotal API sozlanmagan'}
        
        try:
            headers = {
                'x-apikey': self.vt_api_key
            }
            
            # URL tahlil qilish uchun so'rov
            vt_url = 'https://www.virustotal.com/api/v3/urls'
            
            # URL ni base64 formatda yuborish
            import base64
            url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
            
            response = requests.get(
                f'{vt_url}/{url_id}',
                headers=headers,
                timeout=10
            )
            
            if response.status_code == 200:
                data = response.json()
                stats = data.get('data', {}).get('attributes', {}).get('last_analysis_stats', {})
                
                malicious = stats.get('malicious', 0)
                suspicious = stats.get('suspicious', 0)
                harmless = stats.get('harmless', 0)
                
                return {
                    'status': 'success',
                    'malicious': malicious,
                    'suspicious': suspicious,
                    'harmless': harmless,
                    'total_scans': malicious + suspicious + harmless,
                    'is_dangerous': malicious > 0 or suspicious > 2
                }
            elif response.status_code == 404:
                return {'status': 'not_found', 'message': 'URL VirusTotal bazasida topilmadi'}
            else:
                return {'status': 'error', 'message': f'Xato: {response.status_code}'}
                
        except Exception as e:
            return {'status': 'error', 'message': str(e)}
    
    def check_google_safe_browsing(self, url):
        """Google Safe Browsing API orqali tekshirish"""
        if not self.gsb_api_key or self.gsb_api_key == 'sizning_google_api_key':
            return {'status': 'disabled', 'message': 'Google Safe Browsing API sozlanmagan'}
        
        try:
            api_url = f'https://safebrowsing.googleapis.com/v4/threatMatches:find?key={self.gsb_api_key}'
            
            payload = {
                'client': {
                    'clientId': 'antiphishing-uz-bot',
                    'clientVersion': '1.0.0'
                },
                'threatInfo': {
                    'threatTypes': ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'],
                    'platformTypes': ['ANY_PLATFORM'],
                    'threatEntryTypes': ['URL'],
                    'threatEntries': [{'url': url}]
                }
            }
            
            response = requests.post(api_url, json=payload, timeout=10)
            
            if response.status_code == 200:
                data = response.json()
                matches = data.get('matches', [])
                
                if matches:
                    threat_types = [match.get('threatType') for match in matches]
                    return {
                        'status': 'success',
                        'is_dangerous': True,
                        'threat_types': threat_types,
                        'message': 'Google tomonidan xavfli deb belgilangan!'
                    }
                else:
                    return {
                        'status': 'success',
                        'is_dangerous': False,
                        'message': 'Google bazasida xavf topilmadi'
                    }
            else:
                return {'status': 'error', 'message': f'Xato: {response.status_code}'}
                
        except Exception as e:
            return {'status': 'error', 'message': str(e)}
    
    def check_url_encoding_tricks(self, url):
        """URL kodlash hiyla-nayranglari"""
        tricks = []
        
        # Punycode (internationalized domains)
        if 'xn--' in url:
            tricks.append('Punycode ishlatilgan (IDN homograph hujum xavfi)')
        
        # Unicode belgilar
        if any(ord(char) > 127 for char in url):
            tricks.append('URL da unicode belgilar ishlatilgan')
        
        # URL encoding
        if '%' in url:
            percent_count = url.count('%')
            if percent_count > 3:
                tricks.append(f'Haddan tashqari URL encoding ({percent_count} ta % belgisi)')
        
        return tricks
    
    def check_suspicious_structure(self, url_info):
        """URL tuzilmasi shubhali yoki yo'qligini tekshirish"""
        issues = []
        
        # Juda uzun subdomen
        if url_info.get('subdomain'):
            subdomains = url_info['subdomain'].split('.')
            if len(subdomains) > 3:
                issues.append('Juda ko\'p subdomen (masalan: a.b.c.d.example.com)')
        
        # Xavfli TLD
        if url_info.get('tld') in SUSPICIOUS_TLDS:
            issues.append(f"Xavfli domen kengaytmasi: .{url_info['tld']}")
        
        # Domen nomi juda uzun
        if len(url_info.get('domain', '')) > 30:
            issues.append('Domen nomi juda uzun (odatda phishing belgisi)')
        
        return issues
    
    def check_homograph_attack(self, domain):
        """Homograph hujumni tekshirish (o'xshash harflar)"""
        # Cyrillic va Latin aralashuvi
        homograph_pairs = [
            ('а', 'a'), ('е', 'e'), ('о', 'o'), ('р', 'p'), ('с', 'c'),
            ('у', 'y'), ('х', 'x'), ('і', 'i'), ('ѕ', 's')
        ]
        
        for cyrillic, latin in homograph_pairs:
            if cyrillic in domain:
                return True
        
        return False
    
    def get_ssl_info(self, url):
        """SSL sertifikat haqida ma'lumot olish"""
        try:
            if not url.startswith('https://'):
                return {'status': 'no_https', 'message': 'HTTPS ishlatilmagan'}
            
            # Oddiy so'rov yuborib, SSL ni tekshirish
            response = requests.get(url, timeout=5, verify=True)
            return {'status': 'valid', 'message': 'SSL sertifikat to\'g\'ri'}
            
        except requests.exceptions.SSLError:
            return {'status': 'invalid', 'message': 'SSL sertifikat xato yoki soxta!'}
        except Exception as e:
            return {'status': 'error', 'message': str(e)}

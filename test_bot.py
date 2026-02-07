#!/usr/bin/env python
# -*- coding: utf-8 -*-

"""
Test dasturi - Bot funksiyalarini tekshirish
"""

from url_analyzer import URLAnalyzer
from security_checker import SecurityChecker

def test_analyzer():
    """URL Analyzer ni test qilish"""
    print("=" * 60)
    print("🧪 URL ANALYZER TESTLARI")
    print("=" * 60)
    
    analyzer = URLAnalyzer()
    
    test_urls = [
        "https://click.uz",
        "https://cllck.uz/bonus",
        "https://payme-yutuq.top",
        "https://prezident-yordam-2026.site",
        "https://my.gov.uz",
        "telegram-premium-bepul.tk"
    ]
    
    for url in test_urls:
        print(f"\n🔍 Test: {url}")
        
        # Domen ajratish
        domain_info = analyzer.extract_domain(url)
        if domain_info:
            print(f"   Domen: {domain_info['domain']}")
            print(f"   TLD: {domain_info['tld']}")
        
        # Kalit so'zlar
        keywords = analyzer.check_suspicious_keywords(url)
        if keywords:
            print(f"   ⚠️ Kalit so'zlar: {keywords}")
        
        # Brend taqlidi
        impersonations = analyzer.check_brand_impersonation(domain_info['domain'])
        if impersonations:
            for imp in impersonations:
                print(f"   🚨 {imp['message']}")
        
        # Typosquatting
        typos = analyzer.check_typosquatting(domain_info['domain'])
        if typos:
            for typo in typos:
                print(f"   ⚠️ {typo['message']}")

def test_security_checker():
    """Security Checker ni test qilish"""
    print("\n" + "=" * 60)
    print("🔐 SECURITY CHECKER TESTLARI")
    print("=" * 60)
    
    security = SecurityChecker()
    
    test_domains = [
        "click.uz",
        "google.com",
        "github.com"
    ]
    
    for domain in test_domains:
        print(f"\n🌐 Domen: {domain}")
        
        # WHOIS tekshiruvi
        age_info = security.check_domain_age(domain)
        print(f"   📅 Yoshi: {age_info.get('days', 'N/A')} kun")
        print(f"   📆 Ochilgan: {age_info.get('created_date', 'N/A')}")
        print(f"   🏢 Registrar: {age_info.get('registrar', 'N/A')}")
        print(f"   Status: {age_info.get('status')}")

def test_full_analysis():
    """To'liq tahlil testi"""
    print("\n" + "=" * 60)
    print("🎯 TO'LIQ TAHLIL TESTI")
    print("=" * 60)
    
    analyzer = URLAnalyzer()
    security = SecurityChecker()
    
    # Test URL'lari
    test_cases = [
        {
            'url': 'https://click.uz',
            'expected': 'SAFE',
            'description': 'Rasmiy Click.uz sayti'
        },
        {
            'url': 'https://cllck.uz',
            'expected': 'DANGEROUS',
            'description': 'Click.uz taqlidi (L harfi o\'rniga i)'
        },
        {
            'url': 'https://click-bonus-yutuq.com',
            'expected': 'DANGEROUS',
            'description': 'Shubhali kalit so\'zlar'
        }
    ]
    
    for test in test_cases:
        url = test['url']
        print(f"\n📝 Test: {test['description']}")
        print(f"   URL: {url}")
        print(f"   Kutilayotgan natija: {test['expected']}")
        
        # Tahlil
        domain_info = analyzer.extract_domain(url)
        if not domain_info:
            print("   ❌ Xato: Domen ajratib bo'lmadi")
            continue
        
        domain = domain_info['domain']
        
        # Risk ball hisoblash (soddalashtirilgan)
        score = 0
        
        # Kalit so'zlar
        keywords = analyzer.check_suspicious_keywords(url)
        score += len(keywords) * 15
        
        # Brend taqlidi
        impersonations = analyzer.check_brand_impersonation(domain)
        score += len(impersonations) * 35
        
        # Typosquatting
        typos = analyzer.check_typosquatting(domain)
        score += len(typos) * 40
        
        print(f"   📊 Risk bali: {score}")
        
        if score >= 60:
            result = "DANGEROUS"
        elif score >= 20:
            result = "SUSPICIOUS"
        else:
            result = "SAFE"
        
        print(f"   🎯 Natija: {result}")
        
        if result == test['expected']:
            print("   ✅ TEST O'TDI!")
        else:
            print(f"   ❌ TEST MUVAFFAQIYATSIZ (Kutilgan: {test['expected']}, Olingan: {result})")

def print_welcome():
    """Salomlash xabari"""
    print("""
╔════════════════════════════════════════════════════════════╗
║                                                            ║
║          🛡  KIBER-HIMO ANTI-PHISHING BOT 🛡              ║
║                                                            ║
║              Test va Tekshirish Dasturi                    ║
║                                                            ║
╚════════════════════════════════════════════════════════════╝
    """)

if __name__ == '__main__':
    print_welcome()
    
    try:
        # Testlarni ishga tushirish
        test_analyzer()
        test_security_checker()
        test_full_analysis()
        
        print("\n" + "=" * 60)
        print("✅ BARCHA TESTLAR YAKUNLANDI!")
        print("=" * 60)
        print("\n💡 Bot tayyor! Ishga tushirish uchun: python main.py")
        
    except Exception as e:
        print(f"\n❌ XATOLIK: {e}")
        print("\n💡 Agar kutubxonalar o'rnatilmagan bo'lsa:")
        print("   pip install -r requirements.txt")

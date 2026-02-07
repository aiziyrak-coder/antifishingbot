from sqlalchemy import create_engine, Column, Integer, String, DateTime, Boolean, Float, text
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker
from datetime import datetime
from config import DATABASE_URL

Base = declarative_base()

class ScannedURL(Base):
    """Tekshirilgan linklar tarixi"""
    __tablename__ = 'scanned_urls'
    
    id = Column(Integer, primary_key=True)
    url = Column(String, nullable=False)
    domain = Column(String, nullable=False, index=True)
    risk_score = Column(Float, default=0.0)
    is_phishing = Column(Boolean, default=False)
    scan_date = Column(DateTime, default=datetime.utcnow)
    domain_age_days = Column(Integer, nullable=True)
    domain_created_date = Column(String, nullable=True)
    user_id = Column(Integer, nullable=True)
    user_username = Column(String, nullable=True)

class UserReport(Base):
    """Foydalanuvchilardan kelgan shikoyatlar"""
    __tablename__ = 'user_reports'
    
    id = Column(Integer, primary_key=True)
    url = Column(String, nullable=False)
    domain = Column(String, nullable=False)
    user_id = Column(Integer, nullable=False)
    user_username = Column(String, nullable=True)
    report_reason = Column(String, nullable=True)
    report_date = Column(DateTime, default=datetime.utcnow)
    is_verified = Column(Boolean, default=False)

class BlacklistedDomain(Base):
    """Qora ro'yxat - Tasdiqlangan phishing saytlar"""
    __tablename__ = 'blacklisted_domains'
    
    id = Column(Integer, primary_key=True)
    domain = Column(String, nullable=False, unique=True, index=True)
    reason = Column(String, nullable=True)
    added_date = Column(DateTime, default=datetime.utcnow)
    added_by = Column(Integer, nullable=True)  # Admin ID
    report_count = Column(Integer, default=0)

class VictimReport(Base):
    """Fishing qurboni bo'lganlar uchun murojaatlar"""
    __tablename__ = 'victim_reports'

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, nullable=False)
    user_username = Column(String, nullable=True)
    full_name = Column(String, nullable=False)
    phone = Column(String, nullable=True)
    incident_type = Column(String, nullable=False)
    description = Column(String, nullable=False)
    link_or_apk = Column(String, nullable=True)
    loss_amount = Column(String, nullable=True)
    incident_time = Column(String, nullable=True)
    bank_or_operator = Column(String, nullable=True)
    evidence_file_id = Column(String, nullable=True)
    evidence_file_type = Column(String, nullable=True)
    status = Column(String, default="new")
    status_updated_at = Column(DateTime, nullable=True)
    admin_note = Column(String, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

# Ma'lumotlar bazasini yaratish
engine = create_engine(DATABASE_URL, echo=False)
Base.metadata.create_all(engine)

def ensure_victim_reports_schema():
    """SQLite uchun ustunlar yo'qligini tekshirib qo'shish"""
    if not DATABASE_URL.startswith("sqlite"):
        return
    with engine.connect() as conn:
        result = conn.execute(text("PRAGMA table_info(victim_reports)"))
        existing = {row[1] for row in result.fetchall()}
        to_add = []
        if "status" not in existing:
            to_add.append("ALTER TABLE victim_reports ADD COLUMN status VARCHAR")
        if "status_updated_at" not in existing:
            to_add.append("ALTER TABLE victim_reports ADD COLUMN status_updated_at DATETIME")
        if "admin_note" not in existing:
            to_add.append("ALTER TABLE victim_reports ADD COLUMN admin_note VARCHAR")
        for stmt in to_add:
            conn.execute(text(stmt))

ensure_victim_reports_schema()

# Session yaratish
SessionLocal = sessionmaker(bind=engine)

def get_db():
    """Yangi database session yaratish"""
    db = SessionLocal()
    try:
        return db
    finally:
        pass

def save_scan_result(url, domain, risk_score, is_phishing, domain_age_days, 
                     domain_created_date, user_id=None, user_username=None):
    """Skanerlash natijasini saqlash"""
    db = SessionLocal()
    try:
        scan = ScannedURL(
            url=url,
            domain=domain,
            risk_score=risk_score,
            is_phishing=is_phishing,
            domain_age_days=domain_age_days,
            domain_created_date=domain_created_date,
            user_id=user_id,
            user_username=user_username
        )
        db.add(scan)
        db.commit()
    except Exception as e:
        db.rollback()
        print(f"Xatolik: {e}")
    finally:
        db.close()

def save_user_report(url, domain, user_id, user_username=None, reason=None):
    """Foydalanuvchi shikoyatini saqlash"""
    db = SessionLocal()
    try:
        report = UserReport(
            url=url,
            domain=domain,
            user_id=user_id,
            user_username=user_username,
            report_reason=reason
        )
        db.add(report)
        db.commit()
        
        # Shikoyatlar sonini sanash
        report_count = db.query(UserReport).filter(UserReport.domain == domain).count()
        
        # Agar 3+ shikoyat bo'lsa, avtomatik qora ro'yxatga qo'shish
        if report_count >= 3:
            add_to_blacklist(domain, f"Foydalanuvchilardan {report_count} ta shikoyat")
            
    except Exception as e:
        db.rollback()
        print(f"Xatolik: {e}")
    finally:
        db.close()

def add_to_blacklist(domain, reason, added_by=None):
    """Domenni qora ro'yxatga qo'shish"""
    db = SessionLocal()
    try:
        # Avval mavjudligini tekshirish
        existing = db.query(BlacklistedDomain).filter(
            BlacklistedDomain.domain == domain
        ).first()
        
        if not existing:
            blacklisted = BlacklistedDomain(
                domain=domain,
                reason=reason,
                added_by=added_by
            )
            db.add(blacklisted)
            db.commit()
            return True
        else:
            # Shikoyat sonini oshirish
            existing.report_count += 1
            db.commit()
            return False
    except Exception as e:
        db.rollback()
        print(f"Xatolik: {e}")
        return False
    finally:
        db.close()

def is_blacklisted(domain):
    """Domen qora ro'yxatda bormi?"""
    db = SessionLocal()
    try:
        result = db.query(BlacklistedDomain).filter(
            BlacklistedDomain.domain == domain
        ).first()
        return result is not None
    finally:
        db.close()

def get_domain_stats(domain):
    """Domen haqida statistika"""
    db = SessionLocal()
    try:
        scan_count = db.query(ScannedURL).filter(ScannedURL.domain == domain).count()
        report_count = db.query(UserReport).filter(UserReport.domain == domain).count()
        
        return {
            'scan_count': scan_count,
            'report_count': report_count
        }
    finally:
        db.close()

def save_victim_report(data):
    """Fishing qurboni murojaatini saqlash"""
    db = SessionLocal()
    try:
        report = VictimReport(**data)
        db.add(report)
        db.commit()
        return report.id
    except Exception as e:
        db.rollback()
        print(f"Xatolik: {e}")
        return None
    finally:
        db.close()

def get_recent_victim_reports(limit=10):
    """So'nggi murojaatlar ro'yxati"""
    db = SessionLocal()
    try:
        return db.query(VictimReport).order_by(VictimReport.created_at.desc()).limit(limit).all()
    finally:
        db.close()

def get_victim_report_by_id(report_id):
    """Murojaatni ID bo'yicha olish"""
    db = SessionLocal()
    try:
        return db.query(VictimReport).filter(VictimReport.id == report_id).first()
    finally:
        db.close()

def get_last_victim_report_for_user(user_id):
    """Foydalanuvchining oxirgi murojaati"""
    db = SessionLocal()
    try:
        return db.query(VictimReport).filter(VictimReport.user_id == user_id).order_by(VictimReport.created_at.desc()).first()
    finally:
        db.close()

def update_victim_report_status(report_id, status, admin_note=None):
    """Murojaat statusini yangilash"""
    db = SessionLocal()
    try:
        report = db.query(VictimReport).filter(VictimReport.id == report_id).first()
        if not report:
            return None
        report.status = status
        report.status_updated_at = datetime.utcnow()
        if admin_note:
            report.admin_note = admin_note
        db.commit()
        return report
    except Exception as e:
        db.rollback()
        print(f"Xatolik: {e}")
        return None
    finally:
        db.close()

def attach_victim_evidence(report_id, file_id, file_type):
    """Murojaatga dalil biriktirish"""
    db = SessionLocal()
    try:
        report = db.query(VictimReport).filter(VictimReport.id == report_id).first()
        if not report:
            return None
        report.evidence_file_id = file_id
        report.evidence_file_type = file_type
        db.commit()
        return report
    except Exception as e:
        db.rollback()
        print(f"Xatolik: {e}")
        return None
    finally:
        db.close()

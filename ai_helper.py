import requests
from config import GEMINI_API_KEY, AI_ENABLED

GEMINI_URL = "https://generativelanguage.googleapis.com/v1beta/models/gemini-1.5-flash:generateContent"

def generate_ai_reply(user_text, max_chars=900):
    """Gemini AI javobi (qisqa va amaliy)."""
    if not AI_ENABLED or not GEMINI_API_KEY:
        return "AI hozircha sozlanmagan. Admin'dan so'rang."

    prompt = (
        "Sen kiberxavfsizlik bo'yicha yordamchi ekansan. "
        "Foydalanuvchining xabarini o'qib, 3-5 punktli, aniq va amaliy maslahat ber. "
        "Agar phishing alomatlari bo'lsa, qat'iy ogohlantir. "
        "Javob o'zbek tilida bo'lsin, ortiqcha so'zsiz."
    )

    payload = {
        "contents": [
            {
                "parts": [
                    {"text": prompt},
                    {"text": f"Foydalanuvchi xabari: {user_text}"}
                ]
            }
        ]
    }

    try:
        response = requests.post(f"{GEMINI_URL}?key={GEMINI_API_KEY}", json=payload, timeout=12)
        if response.status_code != 200:
            return "AI javob berolmadi. Iltimos, keyinroq urinib ko'ring."
        data = response.json()
        text = data["candidates"][0]["content"]["parts"][0]["text"]
        text = text.strip()
        if len(text) > max_chars:
            text = text[:max_chars].rsplit(" ", 1)[0] + "..."
        return text
    except Exception:
        return "AI javob berolmadi. Internet yoki API sozlamasini tekshiring."

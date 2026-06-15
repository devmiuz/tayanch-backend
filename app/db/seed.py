"""Static seed data — the server-side source of truth, ported faithfully from
the Android MockData.kt so the live backend serves byte-compatible payloads.

User-facing copy is Uzbek (the app's primary language); technical acronyms
(XSS, SQLi, JWT, Argon2id) are kept verbatim. The ANSWER_KEY lives here and is
NEVER serialised into a client response — that is Zero-Trust grading (Pillar 3).
"""
from __future__ import annotations

# ------------------------------- Onboarding ----------------------------------
MAJORS = [
    {"id": "m1", "name": "Kiberxavfsizlikni boshqarish"},
    {"id": "m2", "name": "Dasturiy injiniring"},
    {"id": "m3", "name": "Kompyuter ilmlari"},
    {"id": "m4", "name": "Axborot tizimlari"},
    {"id": "m5", "name": "Ma'lumotlar ilmi"},
]

# Interests mapped per major. < 5 entries triggers AI generation (services/matching).
INTERESTS_BY_MAJOR = {
    "Kiberxavfsizlikni boshqarish": [
        {"id": "i1", "name": "Penetration Testing"},
        {"id": "i2", "name": "Ilova xavfsizligi"},
        {"id": "i3", "name": "Kriptografiya"},
        {"id": "i4", "name": "Bulut xavfsizligi"},
        {"id": "i5", "name": "Insidentlarga javob"},
        {"id": "i6", "name": "Tahdid modellashtirish"},
        {"id": "i7", "name": "Reverse Engineering"},
        {"id": "i8", "name": "DevSecOps"},
        {"id": "i9", "name": "Risklarni baholash"},
    ],
}
INTERESTS_PAGE_SIZE = 5

# ------------------------------- Roadmap -------------------------------------
ROADMAP = {
    "levels": [
        {
            "level_id": "lvl-junior", "title": "Junior AppSec", "rank_label": "Junior",
            "required_xp": 0, "is_unlocked": True,
            "topics": [
                {
                    "topic_id": "topic-auth", "title": "1. Autentifikatsiya kamchiliklari", "order": 1,
                    "contents": [
                        {"content_id": "md-auth", "type": "MARKDOWN", "title": "Buzilgan autentifikatsiya", "reward_xp": 20, "is_completed": True, "is_locked": False, "estimated_minutes": 4},
                        {"content_id": "web-auth", "type": "WEBLINK", "title": "OWASP autentifikatsiya qo'llanmasi", "reward_xp": 15, "is_completed": True, "is_locked": False, "estimated_minutes": 5},
                        {"content_id": "vid-auth", "type": "VIDEO", "title": "JWT tushuntirildi", "reward_xp": 15, "is_completed": True, "is_locked": False, "estimated_minutes": 3},
                        {"content_id": "fc-auth", "type": "FLASHCARD", "title": "Autentifikatsiya kartalari", "reward_xp": 25, "is_completed": True, "is_locked": False},
                        {"content_id": "quiz-auth", "type": "QUIZ", "title": "Autentifikatsiya testi", "reward_xp": 50, "is_completed": False, "is_locked": False},
                    ],
                },
                {
                    "topic_id": "topic-injection", "title": "2. Inyeksiya (SQLi / XSS)", "order": 2,
                    "contents": [
                        {"content_id": "md-xss", "type": "MARKDOWN", "title": "XSS'ni tushunish", "reward_xp": 20, "is_completed": False, "is_locked": False, "estimated_minutes": 5},
                        {"content_id": "web-xss", "type": "WEBLINK", "title": "PortSwigger: XSS", "reward_xp": 15, "is_completed": False, "is_locked": True, "estimated_minutes": 6},
                        {"content_id": "vid-xss", "type": "VIDEO", "title": "SQL Injection namoyishi", "reward_xp": 15, "is_completed": False, "is_locked": True, "estimated_minutes": 4},
                        {"content_id": "fc-xss", "type": "FLASHCARD", "title": "Inyeksiya kartalari", "reward_xp": 25, "is_completed": False, "is_locked": True},
                        {"content_id": "quiz-xss", "type": "QUIZ", "title": "Inyeksiya sinov testi", "reward_xp": 60, "is_completed": False, "is_locked": True},
                    ],
                },
            ],
            "assignment": {"level_id": "lvl-junior", "title": "Junior bitiruv: login API'ni mustahkamlash", "state": "AVAILABLE"},
        },
        {
            "level_id": "lvl-middle", "title": "Middle AppSec", "rank_label": "Middle",
            "required_xp": 1500, "is_unlocked": False,
            "topics": [
                {
                    "topic_id": "topic-crypto", "title": "1. Amaliy kriptografiya", "order": 1,
                    "contents": [
                        {"content_id": "md-crypto", "type": "MARKDOWN", "title": "Argon2id va tuzlar", "reward_xp": 25, "is_completed": False, "is_locked": True, "estimated_minutes": 6},
                        {"content_id": "web-crypto", "type": "WEBLINK", "title": "NIST parol bo'yicha tavsiyalar", "reward_xp": 20, "is_completed": False, "is_locked": True, "estimated_minutes": 7},
                        {"content_id": "vid-crypto", "type": "VIDEO", "title": "TLS 1.3 qo'l berishi", "reward_xp": 20, "is_completed": False, "is_locked": True, "estimated_minutes": 5},
                        {"content_id": "fc-crypto", "type": "FLASHCARD", "title": "Kriptografiya kartalari", "reward_xp": 30, "is_completed": False, "is_locked": True},
                        {"content_id": "quiz-crypto", "type": "QUIZ", "title": "Kriptografiya testi", "reward_xp": 70, "is_completed": False, "is_locked": True},
                    ],
                },
            ],
            "assignment": {"level_id": "lvl-middle", "title": "Middle bitiruv: Zero-Trust shlyuzi", "state": "LOCKED"},
        },
    ],
}

# ------------------------------- Content -------------------------------------
_MD_AUTH = (
    "# Buzilgan autentifikatsiya\n\n"
    "Autentifikatsiya foydalanuvchi **kimligini** tasdiqlaydi. U buzilganda tajovuzkor hisoblarni egallab olishi mumkin.\n\n"
    "## Keng tarqalgan sabablar\n"
    "- Rate limit yo'q endpointlarga credential stuffing hujumi\n"
    "- Kirgandan keyin yangilanmaydigan session ID lar\n"
    "- Parollarni tez xeshlar (MD5/SHA-1) bilan saqlash\n\n"
    "## Xavfsizroq xesh\n"
    "```kotlin\nval hash = Argon2id.hash(password, salt)\n// xotira-talab: GPU uni arzonga buza olmaydi\n```\n\n"
    "> Qoida: hech qachon o'z kriptografiyangizni yozmang va imtiyoz o'zgarganda session id ni yangilang."
)

_MD_XSS = (
    "# Cross-Site Scripting (XSS)\n\n"
    "XSS tajovuzkorga **o'z** JavaScript'ini **sizning** foydalanuvchingiz brauzerida ishga tushirish imkonini beradi.\n\n"
    "## Uch turi\n"
    "1. **Stored** — payload bazada saqlanadi, har bir ko'ruvchiga uzatiladi\n"
    "2. **Reflected** — payload so'rovdan qaytariladi\n"
    "3. **DOM** — sink brauzer DOM'ining o'zida\n\n"
    "## Nega Tayanch Markdown'ni nativ render qiladi\n"
    "Biz hech qachon HTML DOM'ni ishlatmaymiz, shuning uchun saqlangan `<script>` faol bo'lmagan matnga aylanadi:\n"
    "```html\n<script>fetch('/steal?c='+document.cookie)</script>\n```\n"
    "Compose Text orqali render qilinsa, yuqoridagi qator shunchaki belgilar — u ishga tusha olmaydi."
)

CONTENT = {
    "md-auth": {"content_id": "md-auth", "type": "MARKDOWN", "title": "Buzilgan autentifikatsiya", "reward_xp": 20, "estimated_minutes": 4, "markdown": _MD_AUTH},
    "web-auth": {"content_id": "web-auth", "type": "WEBLINK", "title": "OWASP autentifikatsiya qo'llanmasi", "reward_xp": 15, "estimated_minutes": 5, "url": "https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html"},
    "vid-auth": {"content_id": "vid-auth", "type": "VIDEO", "title": "JWT tushuntirildi", "reward_xp": 15, "estimated_minutes": 3, "url": "https://www.youtube.com/watch?v=7Q17ubqLfaM"},
    "fc-auth": {
        "content_id": "fc-auth", "type": "FLASHCARD", "title": "Autentifikatsiya kartalari", "reward_xp": 25,
        "flashcards": [
            {"id": "c1", "front": "JWT imzosi nimani kafolatlaydi?", "back": "Yaxlitlik va haqiqiylik — payload o'zgartirilmagan va kalit egasi tomonidan berilgan."},
            {"id": "c2", "front": "Nega kirgandan keyin session id yangilanadi?", "back": "Session fixation hujumining oldini olish uchun — tajovuzkor qurbonning session id sini oldindan o'rnatib qo'yadi."},
            {"id": "c3", "front": "Zaiflikni toping:", "back": "MD5 — tez xesh, GPU'da buziladi. Argon2id ishlating.", "code": "val h = md5(password)", "language": "kotlin"},
            {"id": "c4", "front": "Access token va refresh token farqi?", "back": "Access = qisqa muddatli, har so'rovda. Refresh = uzoq muddatli, yangi access tokenga almashadi va ishlatilganda yangilanadi."},
        ],
    },
    "quiz-auth": {
        "content_id": "quiz-auth", "type": "QUIZ", "title": "Autentifikatsiya testi", "reward_xp": 50,
        "questions": [
            {"id": "q-auth-1", "type": "SINGLE", "text": "2026-yilda OWASP qaysi parol xeshlash algoritmini tavsiya qiladi?", "duration_sec": 25,
             "options": [{"id": "A", "text": "MD5"}, {"id": "B", "text": "SHA-256"}, {"id": "C", "text": "Argon2id"}, {"id": "D", "text": "Base64"}]},
            {"id": "q-auth-2", "type": "MULTI", "text": "Xavfsiz refresh-token tizimining BARCHA xususiyatlarini tanlang.", "duration_sec": 35,
             "options": [{"id": "A", "text": "Har ishlatilganda yangilanadi"}, {"id": "B", "text": "Oddiy SharedPreferences'da saqlanadi"}, {"id": "C", "text": "Uzoq muddatli, ammo bekor qilinadi"}, {"id": "D", "text": "Bitta qurilma/sessiyaga bog'langan"}]},
            {"id": "q-auth-3", "type": "TRUE_FALSE", "text": "Qurilma soatini o'zgartirish server nazoratidagi test taymerini uzaytira oladi.", "duration_sec": 20,
             "options": [{"id": "T", "text": "To'g'ri"}, {"id": "F", "text": "Noto'g'ri"}]},
            {"id": "q-auth-4", "type": "INPUT", "text": "Access token muddati tugaganda server qaytaradigan HTTP holat kodini yozing.", "duration_sec": 25},
        ],
    },
    "md-xss": {"content_id": "md-xss", "type": "MARKDOWN", "title": "XSS'ni tushunish", "reward_xp": 20, "estimated_minutes": 5, "markdown": _MD_XSS},
    "quiz-xss": {
        "content_id": "quiz-xss", "type": "QUIZ", "title": "Inyeksiya sinov testi", "reward_xp": 60,
        "questions": [
            {"id": "q-xss-1", "type": "SINGLE", "text": "Qaysi qator so'rovni xavfsiz parametrlaydi?",
             "code": "// a) \"SELECT * FROM u WHERE id = $id\"\n// b) prepare(\"SELECT * FROM u WHERE id = ?\").bind(id)", "language": "kotlin", "duration_sec": 30,
             "options": [{"id": "A", "text": "a qatori"}, {"id": "B", "text": "b qatori"}, {"id": "C", "text": "Ikkalasi ham xavfsiz"}, {"id": "D", "text": "Hech biri xavfsiz emas"}]},
            {"id": "q-xss-2", "type": "INPUT", "text": "< va > belgilarini render qilishdan oldin &lt; &gt; ga aylantiradigan himoya usulini nomlang (bir so'z).", "duration_sec": 30},
            {"id": "q-xss-3", "type": "TRUE_FALSE", "text": "Foydalanuvchi Markdown'ini nativ Compose Text orqali render qilish kiritilgan <script> tegini ishga tushira oladi.", "duration_sec": 20,
             "options": [{"id": "T", "text": "To'g'ri"}, {"id": "F", "text": "Noto'g'ri"}]},
        ],
    },
    "quiz-global": {
        "content_id": "quiz-global", "type": "QUIZ", "title": "Umumiy takrorlash testi", "reward_xp": 40,
        "questions": [
            {"id": "q-auth-1", "type": "SINGLE", "text": "2026-yilda OWASP qaysi parol xeshlash algoritmini tavsiya qiladi?", "duration_sec": 20,
             "options": [{"id": "A", "text": "MD5"}, {"id": "B", "text": "SHA-256"}, {"id": "C", "text": "Argon2id"}, {"id": "D", "text": "Base64"}]},
            {"id": "q-xss-3", "type": "TRUE_FALSE", "text": "Foydalanuvchi Markdown'ini nativ Compose Text orqali render qilish kiritilgan <script> tegini ishga tushira oladi.", "duration_sec": 20,
             "options": [{"id": "T", "text": "To'g'ri"}, {"id": "F", "text": "Noto'g'ri"}]},
            {"id": "q-auth-4", "type": "INPUT", "text": "Access token muddati tugaganda server qaytaradigan HTTP holat kodini yozing.", "duration_sec": 25},
        ],
    },
    "battle-deck": {
        "content_id": "battle-deck", "type": "QUIZ", "title": "Arena jangi", "reward_xp": 0,
        "questions": [
            {"id": "q-bat-1", "type": "SINGLE", "duration_sec": 15, "text": "Oynadagi FLAG_SECURE nimaning oldini oladi?",
             "options": [{"id": "A", "text": "Skrinshot va ekran yozuvi"}, {"id": "B", "text": "SQL inyeksiya"}, {"id": "C", "text": "Sekin internet"}, {"id": "D", "text": "Xotira oqishi"}]},
            {"id": "q-bat-2", "type": "SINGLE", "duration_sec": 15, "text": "Postman'ga o'xshash API suiiste'molini eng yaxshi qaysi bloklaydi?",
             "options": [{"id": "A", "text": "User-Agent"}, {"id": "B", "text": "HMAC so'rov imzosi"}, {"id": "C", "text": "Referer"}, {"id": "D", "text": "Accept-Language"}]},
            {"id": "q-bat-3", "type": "SINGLE", "duration_sec": 15, "text": "IDOR'ga qarshi eng yaxshi himoya?",
             "options": [{"id": "A", "text": "Taxmin qilinadigan butun ID lar"}, {"id": "B", "text": "Shaxsni URL'dan emas, JWT'dan olish"}, {"id": "C", "text": "Endpointni yashirish"}, {"id": "D", "text": "Faqat mijoz tomonida tekshirish"}]},
            {"id": "q-bat-4", "type": "SINGLE", "duration_sec": 15, "text": "WebSocket replay hujumlarini nima to'xtatadi?",
             "options": [{"id": "A", "text": "Kattaroq freymlar"}, {"id": "B", "text": "Nonce + timestamp tekshiruvi"}, {"id": "C", "text": "Polling"}, {"id": "D", "text": "TLS'ni o'chirish"}]},
            {"id": "q-bat-5", "type": "SINGLE", "duration_sec": 15, "text": "Argon2id afzal, chunki u...",
             "options": [{"id": "A", "text": "GPU'da tez"}, {"id": "B", "text": "Xotira-talab"}, {"id": "C", "text": "Teskari aylantiriladi"}, {"id": "D", "text": "Qisqaroq natija"}]},
        ],
    },
}

# ----------------- Server-side answer key (Pillar 3, never serialised) --------
# value: (correct_option_ids, correct_inputs, explanation, xp)
ANSWER_KEY = {
    "q-auth-1": ({"C"}, set(), "Argon2id xotira-talab va hozirgi OWASP/NIST tavsiyasi.", 12),
    "q-auth-2": ({"A", "C", "D"}, set(), "Refresh token yangilanishi, bekor qilinishi va qurilmaga bog'lanishi kerak — hech qachon oddiy prefs'da emas.", 15),
    "q-auth-3": ({"F"}, set(), "Server elapsedRealtime/UTC tekshiruvidan foydalanadi; qurilma soati taymerni uzaytira olmaydi.", 10),
    "q-auth-4": (set(), {"401", "401 unauthorized", "unauthorized"}, "401 Unauthorized — access token muddati tugagani yoki yaroqsizligini bildiradi.", 13),
    "q-xss-1": ({"B"}, set(), "Prepared statement parametrlarni bog'laydi, shuning uchun kiritma — ma'lumot, hech qachon bajariladigan SQL emas.", 15),
    "q-xss-2": (set(), {"ekranlash", "kodlash", "html kodlash", "chiqish kodlash", "sanitizatsiya", "encoding", "output encoding", "html encoding", "escaping", "html escaping"}, "Chiqishni kodlash/ekranlash < > belgilarini entity'larga aylantirib, ularni zararsiz qiladi.", 15),
    "q-xss-3": ({"F"}, set(), "Nativ Compose Text'da DOM yo'q, shuning uchun kiritilgan skript faol bo'lmagan matn.", 12),
    "q-bat-1": ({"A"}, set(), "FLAG_SECURE skrinshot va ekran yozuvini bloklaydi.", 0),
    "q-bat-2": ({"B"}, set(), "HMAC imzosini ilova ichidagi sirsiz qalbakilashtirib bo'lmaydi.", 0),
    "q-bat-3": ({"B"}, set(), "Shaxsni JWT'dan oling; URL'dagi ID'ga hech qachon ishonmang.", 0),
    "q-bat-4": ({"B"}, set(), "Nonce + yangi timestamp takrorlangan freymlarni aniqlanadigan qiladi.", 0),
    "q-bat-5": ({"B"}, set(), "Xotira-talablik arzon GPU brute-force hujumini yengadi.", 0),
}

# ------------------------------- Vacancies -----------------------------------
VACANCY_CATEGORIES = ["Barchasi", "Mobil ishlab chiqish", "Kiberxavfsizlik", "Backend", "Frontend", "Dizayn", "DevOps"]


def _vac(id, title, company, salary, location, type_, category, level, tags, desc, reqs):
    return {"id": id, "title": title, "company": company, "salary": salary, "location": location,
            "type": type_, "category": category, "level": level, "tags": tags, "posted_at": "2 kun oldin",
            "is_applied": False, "description": desc, "requirements": reqs}


VACANCIES = {
    "v1": _vac("v1", "Junior Android dasturchi", "EPAM Systems", "8 000 000 UZS", "Toshkent", "Toʻliq stavka", "Mobil ishlab chiqish", "Junior",
               ["Kotlin", "Jetpack Compose"], "Kotlin va Jetpack Compose asosida mobil ilovalar ishlab chiqish. Jamoaviy ishlash va Git bilan tanishlik talab etiladi.",
               ["Kotlin asoslari", "Jetpack Compose", "REST API", "Git"]),
    "v2": _vac("v2", "SOC tahlilchisi", "UZINFOCOM", "12 000 000 UZS", "Toshkent", "Toʻliq stavka", "Kiberxavfsizlik", "Middle",
               ["SIEM", "OWASP"], "Xavfsizlik hodisalarini monitoring qilish va insidentlarga javob berish. SIEM tizimlari bilan ishlash tajribasi.",
               ["SIEM (Splunk/ELK)", "OWASP Top 10", "Tarmoq protokollari", "Ingliz tili B2"]),
    "v3": _vac("v3", "Backend dasturchi (FastAPI)", "PayMe", "15 000 000 UZS", "Masofaviy", "Masofaviy", "Backend", "Middle",
               ["Python", "FastAPI", "PostgreSQL"], "Yuqori yuklamali toʻlov tizimlari uchun API ishlab chiqish. Asinxron Python va PostgreSQL optimallashtirish.",
               ["Python 3.11+", "FastAPI", "PostgreSQL", "Docker"]),
    "v4": _vac("v4", "Frontend dasturchi (React)", "Click", "10 000 000 UZS", "Toshkent", "Gibrid", "Frontend", "Junior",
               ["React", "TypeScript"], "Foydalanuvchi interfeyslarini React va TypeScript yordamida ishlab chiqish.",
               ["React", "TypeScript", "Tailwind CSS", "REST API"]),
    "v5": _vac("v5", "UI/UX dizayner", "Uzum", "9 000 000 UZS", "Toshkent", "Gibrid", "Dizayn", "Junior",
               ["Figma", "Material 3"], "Mahsulot uchun zamonaviy, foydalanuvchiga qulay interfeyslar dizayni.",
               ["Figma", "Material Design 3", "Prototiplash", "Portfolio"]),
    "v6": _vac("v6", "DevOps muhandisi", "Beeline", "18 000 000 UZS", "Masofaviy", "Masofaviy", "DevOps", "Senior",
               ["Docker", "Kubernetes", "CI/CD"], "Bulutli infratuzilmani avtomatlashtirish, CI/CD quvurlarini qurish va kuzatuv.",
               ["Docker", "Kubernetes", "GitHub Actions", "AWS/GCP"]),
}

# ------------------------------- Leaderboard ghosts --------------------------
# Static "other players" merged with live users at request time so ranks are
# computed server-side (Pillar 9). (name, level, xp)
GHOSTS_MAJOR = [("Alisher K.", "Senior", 4520), ("Timur B.", "Middle", 1890),
                ("Dilnoza R.", "Junior", 980), ("Sardor M.", "Junior", 760), ("Kamola S.", "Junior", 540)]
GHOSTS_GLOBAL = [("Bekzod (Backend)", "Senior", 8120), ("Alisher K.", "Senior", 4520),
                 ("Nigora (UI/UX)", "Middle", 2300), ("Timur B.", "Middle", 1890), ("Dilnoza R.", "Junior", 980)]

# Profile copy seeded for the demo candidate (xp/rank are computed live).
DEMO_BADGES = [
    {"id": "b1", "title": "Birinchi qadam", "emoji": "🩸", "earned": True},
    {"id": "b2", "title": "OWASP kashshofi", "emoji": "🛡️", "earned": True},
    {"id": "b3", "title": "Diqqat ustasi", "emoji": "🎯", "earned": True},
    {"id": "b4", "title": "Arena g'olibi", "emoji": "⚔️", "earned": False},
    {"id": "b5", "title": "Senior tafakkur", "emoji": "🧠", "earned": False},
    {"id": "b6", "title": "Mukammal test", "emoji": "💯", "earned": False},
]

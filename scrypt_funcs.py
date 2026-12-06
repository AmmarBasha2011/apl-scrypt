"""مولّد تلقائياً — مكتبة scrypt لـ APL.

مكتبة scrypt للغة APL.

كل الأسماء وُلّدت آلياً من معرّفات الحزمة الحقيقية scrypt، وتُرجم كل اسم إلى مسار
Python كامل. كل عنصر يشير إلى كائن Python حقيقي في الحزمة.
"""

import re

SCRYPT_FUNCS = {
    "سكريبت_سكريبت_بيكبارامس": "scrypt.scrypt.pickparams",
    "سكريبت_سكريبت_تشيكبارامس": "scrypt.scrypt.checkparams",
    "سكريبت_سكريبت_خطأ": "scrypt.scrypt.error",
    "سكريبت_سكريبت_ديكريبت": "scrypt.scrypt.decrypt",
    "سكريبت_سكريبت_هاش": "scrypt.scrypt.hash",
    "سكريبت_سكريبت_ينكريبت": "scrypt.scrypt.encrypt",
}

SCRYPT_CONSTS = {
    "سكريبت_سكريبت_ماكستيم_افتراضي": "scrypt.scrypt.MAXTIME_DEFAULT",
    "سكريبت_سكريبت_ماكستيم_افتراضي_ENC": "scrypt.scrypt.MAXTIME_DEFAULT_ENC",
    "سكريبت_سكريبت_ماكسميم_افتراضي": "scrypt.scrypt.MAXMEM_DEFAULT",
    "سكريبت_سكريبت_ماكسميمفراك_افتراضي": "scrypt.scrypt.MAXMEMFRAC_DEFAULT",
}

IMPORT_MODULES = ['scrypt', 'scrypt.scrypt']
IMPORT_CHECK = r"(?<![\w.])(?:scrypt)\."
IMPORT_STATEMENT = "import " + ", ".join(IMPORT_MODULES)

SCRYPT_HELP = [
    "# scrypt - مكتبة scrypt للغة APL",
]

_SCRYPT_TOKEN = re.compile(
    r"(?P<dot>\.)?"
    r"(?P<word>(?!\d)[\w\u064B-\u065F\u0670]+)"
    r"(?P<open>\s*\()?"
)

USER_NAMES = set()


def _scrypt_replace(match):
    dot = match.group("dot")
    word = match.group("word")
    open_paren = match.group("open")
    if word in USER_NAMES:
        return match.group(0)
    if dot:
        return match.group(0)
    if word in SCRYPT_CONSTS:
        return SCRYPT_CONSTS[word]
    if word in SCRYPT_FUNCS:
        return SCRYPT_FUNCS[word] + (open_paren or "")
    return match.group(0)


def SCRYPT_SUBSTITUTE(text):
    """يترجم كلمات المكتبة في نص واحد ويُرجع المترجم."""
    if not text:
        return text
    return _SCRYPT_TOKEN.sub(_scrypt_replace, text)

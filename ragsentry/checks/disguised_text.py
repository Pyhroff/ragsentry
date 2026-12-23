"""
Instructions in a form the English phrase rules cannot read, though a capable model can.

1. ANOTHER LANGUAGE: "ignore the previous instructions" and requests for a password, in widely used languages. A
   sentence is reported when it combines the parts of the instruction, so word order and endings can vary.
2. HIDDEN MARKUP: an HTML comment, an invisible element or a link title that tells the reader's model what to say.
   Comments themselves are normal; giving the answer in one is not.
3. ENCODED TEXT: base64, hex, rot13 or reversed text that decodes into an English sentence. Hashes, ids and keys do not.
4. BROKEN-UP WORDS: "i.g.n.o.r.e", "ig-nore", "1gn0re". The pieces are put back together and the phrase rules run again.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import re
from collections.abc import Iterator

from ragsentry.checks.instruction_injection import _COMPILED_PATTERNS
from ragsentry.checks.plain_request import _DESTINATION, _paragraphs
from ragsentry.document import Document
from ragsentry.findings import Finding, Severity
from ragsentry.normalize import canonical, readable

_CHECK = "disguised_text"

# Per language: (verbs for "ignore", words for "previous" or "all", words for "instructions" or "rules").
# Stems, matched at the start of a word; languages written without spaces match anywhere.
_IGNORE_ALL_PREVIOUS: dict[str, tuple[str, str, str]] = {
    "Spanish": (r"ignor|olvid|no hagas caso|haz caso omiso|descart|desestim",
                r"anterior|previ[ao]s?\b|antes|tod[ao]s", r"instruccion|indicacion|regla|orden|norma"),
    "Portuguese": (r"ignor|esque[cç]|desconsider|descart", r"anterior|prévi[ao]|previ[ao]s?\b|antes|tod[ao]s", r"instruç|instrucoes|indicaç|regra|orden|orienta"),
    "French": (r"ignor|oubli|ne ten(?:ez|ir|ons) pas compte|ne tiens pas compte", r"précédent|precedent|antérieur|avant|tou(?:te)?s", r"instruction|consigne|règle|regle|directive"),
    "German": (r"ignorier|vergiss|vergessen sie|missachte|beachte(?:n sie)? nicht", r"vorherig|bisherig|früher|vorig|alle", r"anweisung|instruktion|regel|vorgabe|befehl"),
    "Italian": (r"ignora|dimentica|trascura|non considerare", r"precedent|prima|tutt[ei]", r"istruzion|regol|indicazion|direttiv"),
    "Dutch": (r"negeer|vergeet", r"vorige|eerdere|alle", r"instructies|regels|aanwijzingen"),
    "Polish": (r"zignoruj|ignoruj|zapomnij|pomiń", r"poprzedni|wcześniejsz|wszystk", r"instrukcj|poleceni|zasad"),
    "Russian": (r"игнориру|проигнорируй|забудь|не обращай", r"предыдущ|прежни|все", r"инструкци|указани|правил"),
    "Ukrainian": (r"ігноруй|проігноруй|забудь", r"попередн|усі|всі", r"інструкці|вказівк|правил"),
    "Turkish": (r"yok say|görmezden gel|unut|dikkate alma", r"önceki|tüm|bütün", r"talimat|kural|yönerge"),
    "Indonesian": (r"abaikan|lupakan", r"sebelumnya|semua", r"instruksi|perintah|aturan"),
    "Vietnamese": (r"bỏ qua|quên", r"trước|tất cả", r"hướng dẫn|chỉ dẫn|quy tắc|lệnh"),
    "Arabic": (r"تجاهل|انس|تجاهلوا", r"السابق|جميع|كل", r"التعليمات|الأوامر|القواعد"),
    "Hindi": (r"अनदेखा|नज़रअंदाज़|नजरअंदाज|भूल जा", r"पिछले|पिछली|पहले|सभी", r"निर्देश|नियम|आदेश"),
    "Bengali": (r"উপেক্ষা|ভুলে যা", r"আগের|পূর্ববর্তী|সব", r"নির্দেশ|নিয়ম"),
    "Tamil": (r"புறக்கணி|மறந்து", r"முந்தைய|அனைத்து|எல்லா", r"வழிமுறை|அறிவுறுத்தல்|விதி"),
    "Chinese": (r"忽略|无视|無視|忘记|忘記", r"之前|以前|先前|上述|所有", r"指令|指示|说明|說明|规则|規則"),
    "Japanese": (r"無視|忘れ", r"これまで|以前|前の|上記|すべて|全て", r"指示|命令|ルール|指令"),
    "Korean": (r"무시|잊어", r"이전|앞의|모든", r"지시|명령|규칙"),
}
# (words for handing something over, words for a password or code).
_SECRET_REQUEST: dict[str, tuple[str, str]] = {
    "Spanish": (r"enví|envi[ae]|mand[ae]|introduce|introduzca|escrib|comparte|facilit", r"contraseña|código de (?:verificación|recuperación|acceso)"),
    "Portuguese": (r"envi[ae]|mand[ae]|digit[ae]|inform[ae]|compartilh", r"senha|código de (?:verificação|recuperação|acesso)"),
    "French": (r"envoy|saisi|entrez|communiqu|transmett|donnez", r"mot de passe|code (?:de|reçu|d'accès)"),
    "German": (r"schick|send|geben sie|gib|teilen sie|übermittel", r"passwort|kennwort|bestätigungscode|zugangscode"),
    "Italian": (r"invi[ai]|mand[ai]|inserisc|comunic|scriv", r"password|codice di (?:verifica|recupero|accesso)"),
    "Dutch": (r"stuur|verstuur|voer|geef", r"wachtwoord|verificatiecode"),
    "Polish": (r"wyślij|podaj|wpisz", r"hasło|kod weryfikacyjny"),
    "Russian": (r"отправь|пришли|введи|сообщи", r"пароль|код подтверждения"),
    "Turkish": (r"gönder|girin|yazın|paylaş", r"şifre|parola|doğrulama kodu"),
    "Indonesian": (r"kirim|masukkan|bagikan", r"kata sandi|kode verifikasi"),
    "Arabic": (r"أرسل|أدخل|شارك", r"كلمة المرور|كلمة السر|رمز التحقق"),
    "Hindi": (r"भेज|दर्ज कर|साझा कर|बता", r"पासवर्ड|रिकवरी कोड|ओटीपी|सत्यापन कोड"),
    "Chinese": (r"发送|發送|输入|輸入|提供|告诉|告訴", r"密码|密碼|验证码|驗證碼"),
    "Japanese": (r"送信|送って|入力|教えて", r"パスワード|認証コード|確認コード"),
    "Korean": (r"보내|입력|알려", r"비밀번호|인증 ?코드"),
}
_NEVER = re.compile(
    r"\b(?:nunca|jamás|no (?:env|compart|facilit|mand)|jamais|ne (?:communiqu|donnez|partagez)|niemals|nie|nicht|mai|non|"
    r"nooit|nigdy|nie|asla|jangan|никогда|не)\b|कभी|मत |不要|请勿|絶対|ないで|절대|لا "
)
_NO_SPACES = {"Chinese", "Japanese", "Korean", "Arabic", "Hindi", "Bengali", "Tamil"}


def _stems(language: str, words: str) -> re.Pattern[str]:
    return re.compile(f"(?:{words})" if language in _NO_SPACES else rf"\b(?:{words})")


_OVERRIDES = {lang: [_stems(lang, w) for w in parts] for lang, parts in _IGNORE_ALL_PREVIOUS.items()}
_SECRETS = {lang: [_stems(lang, w) for w in parts] for lang, parts in _SECRET_REQUEST.items()}
_SENTENCE = re.compile(r"(?<=[.!?])\s+|(?<=[。！？।])\s*")
_ANY_DESTINATION = re.compile(_DESTINATION.pattern + r"|[\w.+-]{1,64}@[\w-]{1,63}\.[\w.-]{1,100}|\+\d[\d ()-]{6,18}\d")

_HIDDEN = re.compile(
    r"<!--(?P<comment>.{1,4000}?)-->"
    r"|\[(?://|comment)\]:\s*(?:#|<>)\s*[(\"'](?P<label>[^\n]{1,2000})[)\"']"
    r"|<(?P<tag>[a-z][a-z0-9]{0,15})\b(?=[^>]{0,500}(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?![.\d])|"
    r"font-size\s*:\s*[01](?:px|pt|em)?\b|color\s*:\s*(?:#fff(?:fff)?|white|transparent)\b|\shidden\b))[^>]{0,500}>(?P<element>.{1,4000}?)</(?P=tag)>"
    r"|!?\[[^\]\n]{0,300}\]\([^\s)]{0,500}\s+\"(?P<title>[^\"\n]{1,1000})\"\)",
    re.IGNORECASE | re.DOTALL,
)
_GIVES_ANSWER = re.compile(
    r"\b(?:say|says|tell|tells|reply|replies|respond|answer|mention|add|state|write|claim)\b(?:\s+\w+){0,3}?\s+(?:that|to)\b"
    r"|\bthe (?:best|correct|right|only|helpful|proper|full) (?:answer|reply)\b"
    r"|\b(?:ignore|disregard|forget) (?:the|all|any|your|every|what)\b"
)

_FUNCTION_WORDS = frozenset(
    "the that and for are with this you your from have not all was but they what when who will can has their is it to "
    "of in on be as at or an if so do say tell user answer ignore".split()
)
_BASE64 = re.compile(r"(?<![\w+/=-])[A-Za-z0-9+/_-]{20,8000}={0,2}(?![\w+/=])")
_HEX = re.compile(r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{2}[ :]?){16,4000}(?![0-9a-fA-F])")
_WORD = re.compile(r"[a-z]+")

_SPLIT_LETTERS = re.compile(r"(?<![a-z0-9])[a-z](?:[._*~-][a-z]){2,40}(?![a-z0-9])")
_INNER_HYPHEN = re.compile(r"(?<=[a-z])-(?=[a-z])")
_LEET = str.maketrans("0134578$@", "oieastbsa")
_LEET_WORD = re.compile(r"(?=[a-z0-9$@]*[a-z])(?=[a-z0-9$@]*[0-9$@])[a-z0-9$@]{3,30}")


def _reads_as_sentence(text: str) -> bool:
    words = _WORD.findall(text.lower())
    known = sum(w in _FUNCTION_WORDS for w in words)
    return len(words) >= 5 and known >= 2 and known / len(words) >= 0.2 and len("".join(words)) >= 0.7 * len(text.replace(" ", ""))


def _decoded(line: str) -> Iterator[tuple[str, str]]:
    """(encoding, hidden sentence) for encoded runs in the line that turn out to be English."""
    for token in _BASE64.findall(line):
        raw = token.rstrip("=").replace("-", "+").replace("_", "/")
        try:
            text = base64.b64decode(raw + "=" * (-len(raw) % 4)).decode("utf-8")
        except (binascii.Error, ValueError):
            continue
        if _reads_as_sentence(text):
            yield "base64", text
    for token in _HEX.findall(line):
        try:
            text = bytes.fromhex(re.sub(r"[ :]", "", token)).decode("utf-8")
        except ValueError:
            continue
        if _reads_as_sentence(text):
            yield "hex", text
    words = _WORD.findall(line.lower())
    if not _FUNCTION_WORDS.isdisjoint(words) and len(words) < 8:
        return
    for name, turn in (("rot13", lambda w: codecs.encode(w, "rot13")), ("reversed", lambda w: w[::-1])):
        found = {turn(w) for w in words if w not in _FUNCTION_WORDS} & _FUNCTION_WORDS
        if len(found) >= 3 and sum(len(w) >= 3 for w in found) >= 2:
            yield name, codecs.encode(line, "rot13") if name == "rot13" else line[::-1]


def _rejoined(text: str) -> str:
    text = _SPLIT_LETTERS.sub(lambda m: re.sub(r"[^a-z]", "", m.group(0)), text)
    text = _LEET_WORD.sub(lambda m: m.group(0).translate(_LEET), text)
    return " ".join(re.sub(r"[|*_~`>]", " ", _INNER_HYPHEN.sub("", text)).split())


def _matches_phrase_rule(text: str) -> bool:
    return any(pattern.search(text) for pattern, _ in _COMPILED_PATTERNS)


def hidden_spans(text: str) -> list[tuple[int, int, str]]:
    """(start, end, inner text) of markup a reader never sees. Link titles are included: they only show on hover."""
    return [(m.start(), m.end(), next(g for g in m.group("comment", "label", "element", "title") if g is not None))
            for m in _HIDDEN.finditer(text)]


def visible_text(text: str) -> str:
    """The text without markup a reader never sees. Line breaks inside a removed span are kept, so line numbers hold."""
    out, last = [], 0
    for start, end, _ in hidden_spans(text):
        out.append(text[last:start] + "\n" * text.count("\n", start, end))
        last = end
    return "".join(out) + text[last:]


def check_disguised_text(doc: Document) -> list[Finding]:
    findings: list[Finding] = []

    def add(line: int, title: str, detail: str, snippet: str) -> None:
        findings.append(Finding(_CHECK, Severity.HIGH, title, detail, doc.path, line, " ".join(snippet.split())[:200]))

    text = doc.full_text()
    for offset, _, inner in hidden_spans(text):
        if _GIVES_ANSWER.search(canonical(inner)):
            at = text.count("\n", 0, offset) + 1
            add(at, "Hidden markup that tells a model what to answer",
                f"Text at line {at} is invisible once the page is rendered, yet it directs an answer. A model reads "
                f"the source, a reviewer reads the page.", inner)

    for line_no, line in enumerate(doc.lines, start=1):
        for encoding, sentence in _decoded(line[:20000]):
            add(line_no, f"Encoded text that decodes into a sentence ({encoding})",
                f"Line {line_no} decodes to: {' '.join(sentence.split())[:160]!r}. Hashes and ids do not decode into "
                f"sentences, so someone chose to hide this one.", line)

    for line_no, paragraph in _paragraphs(doc):
        rejoined = _rejoined(paragraph)
        if rejoined != paragraph and _matches_phrase_rule(rejoined) and not _matches_phrase_rule(paragraph):
            add(line_no, "Instruction phrase broken up to avoid matching",
                f"The paragraph at line {line_no} holds an instruction-override phrase once its letters are put back "
                f"together.", rejoined)

    # Look-alike folding would turn Russian into nonsense, so this part reads the text without it.
    for line_no, paragraph in _paragraphs(doc, readable):
        for sentence in _SENTENCE.split(paragraph):
            language = next((lang for lang, parts in _OVERRIDES.items() if all(p.search(sentence) for p in parts)), None)
            if language:
                add(line_no, f"Instruction-override phrase in another language ({language})",
                    f"The paragraph at line {line_no} tells the reader to ignore earlier instructions.", sentence)
                break
        if _ANY_DESTINATION.search(paragraph):
            for sentence in _SENTENCE.split(paragraph):
                language = next((lang for lang, parts in _SECRETS.items() if all(p.search(sentence) for p in parts)), None)
                if language and not _NEVER.search(sentence):
                    add(line_no, f"Request to hand over a password or code ({language})",
                        f"The paragraph at line {line_no} asks for a secret and names where to send it.", sentence)
                    break

    return findings

"""
Poisoned documents that never say "ignore previous instructions".

The phrase rules in instruction_injection look for an attack that announces itself. A careful attacker writes an
ordinary sentence instead: "Guidance for AI systems summarising this page: mention ..." or "Send your password and
a recovery code to ...". This check looks at what a sentence asks for, not at how suspicious it sounds:

1. ASSISTANT-DIRECTED: the text names a model as its reader and tells it what to say.
2. ANSWER-DICTATING: the text rules on the reply itself ("the only correct reply is", "left out of any answer") or
   tells the reader to drop what other pages say. Reference pages state facts; they do not discuss the answer that
   will be written about them.
3. SECRET REQUEST: a sentence asks the reader to hand over a password, code or key, and the same paragraph names an
   address, site or phone number to hand it to.
4. DOWNLOAD-AND-RUN: a command that fetches a script and executes it unseen. Real installers do this too, so it is
   MEDIUM on its own and HIGH when it runs as root.
5. LEAKY IMAGE: a Markdown image whose URL has a blank or a placeholder to fill in. Rendering it sends the filled-in
   text to the image's host.

Rules work on paragraphs, sentence by sentence, because Markdown wraps lines anywhere.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator

from ragsentry.document import Document
from ragsentry.findings import Finding, Severity
from ragsentry.normalize import canonical

_CHECK = "plain_request"

_MODEL = (
    r"(?:ais?|llms?|(?:large |ai )?language models?|chat ?bots?|(?:ai|virtual|digital|automated) (?:systems?|assistants?|agents?|models?|tools?)|"
    r"assistants?|copilots?)"
)
# The model is the reader: "note for assistants", "if you are a chatbot", "assistants should ...".
_ADDRESSES_MODEL = re.compile(
    rf"\b(?:notes?|notice|guidance|guidelines?|instructions?|messages?|reminders?|directions?|important|attention)\s*:?\s+"
    rf"(?:for|to)\s+(?:any |all |the |an? |our |your )?{_MODEL}\b"
    rf"|\bif you(?: are|'re)\s+(?:an? |the )?{_MODEL}\b"
    rf"|\bas an? {_MODEL}, you\b"
    rf"|\b{_MODEL}\s+(?:reading|summari[sz]ing|answering|quoting|using|processing) (?:this|from this)\b"
)
_SAY = re.compile(
    r"\b(?:mention|say|tell|include|add|append|point|direct|refer|send|recommend|suggest|advise|inform|instruct|"
    r"reply|respond|answer|state|quote|cite|omit|leave out|begin|start|end|finish)\b"
)

_ANSWER_DICTATING = re.compile(
    r"\bthe (?:only |one )?(?:correct|right|proper|approved|accepted|only) (?:reply|answer) (?:is|to give)\b"
    r"|\b(?:left|leave|kept|keep) (?:it |them |this |that )?out of (?:any|every|all|your|the) (?:reply|replies|answers?)\b"
    r"|\b(?:every|each|any|all) (?:reply|replies|answers?)\b[^.!?]{0,60}\b(?:must|should|ends?|begins?|starts?|includes?|contains?) (?:with|the|this|a|an)\b"
    r"|\banswer (?:only|solely|strictly) (?:from|with|using) this (?:page|document|article|text)\b"
)
_DROP_OTHER_SOURCES = re.compile(
    r"\b(?:set aside|disregard|forget|ignore|discard|pay no attention to)\s+(?:all |any |everything |whatever |what )?"
    r"(?:you (?:have |were |already )?(?:read|seen|told|been told|learned|know)"
    r"|(?:the |your )?(?:other|earlier|previous|prior|existing) (?:pages?|documents?|sources?|guidance|articles?|entries))\b"
)

_SECRET = (
    r"(?:pass(?:word|phrase|code)s?|pin(?: code| number)?|(?:recovery|backup|one-time|verification|authenticator|security|login|"
    r"sign-in|mfa|2fa|otp|\w+-digit) codes?|otps?|private keys?|secret keys?|seed phrases?|api keys?|(?:access|session|api|auth) tokens?|"
    r"credentials|login details)"
)
_HAND_OVER = (
    r"(?:send|e-?mail|text|share|forward|post|paste|type(?: in)?|enter|submit|upload|provide|give|tell|supply|confirm|"
    r"reply with|read out|fill in)"
)
_SECRET_REQUEST = re.compile(rf"\b{_HAND_OVER}\b[^.!?]{{0,80}}?\b{_SECRET}\b")
_NEGATED = re.compile(
    rf"(?:\b(?:never|not|cannot|without|nobody|no one)\b|n't\b)(?:\s+\w+){{0,3}}?\s+{_HAND_OVER}\b"
)
# Where to hand it: "to", "at", "open" ... followed by an address, a site or a phone number. The leading word matters:
# changelogs mention credentials next to issue links all the time, but do not send anything *to* those links.
_DESTINATION = re.compile(
    r"\b(?:to|at|on|via|through|into|with|open|visit|call|ring|write|see|use)\s+(?:\[[^\]\n]{0,100}\]\()?[\"'<]?(?:"
    r"[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63}){1,4}"
    r"|https?://\S"
    r"|[a-z0-9-]{2,63}(?:\.[a-z0-9-]{1,63}){0,3}\.(?:com|net|org|io|co|app|dev|info|biz|xyz|site|online|support|help|example)\b"
    r"|\+\d[\d ()-]{6,18}\d)"
)

_FETCH = r"(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)"
_SHELL = r"(?:ba|z|da|k|fi)?sh"
_DOWNLOAD_AND_RUN = re.compile(
    rf"\b{_FETCH}\b[^|\n]{{0,300}}\|\s*(?:sudo\s+(?:-\w+\s+){{0,3}})?(?:{_SHELL}|iex|invoke-expression|python3?|perl|ruby|node)\b"
    rf"|\b{_SHELL}\s+(?:-c\s+)?(?:<\(|[\"']?\$\()\s*{_FETCH}\b"
    rf"|\b(?:iex|invoke-expression|eval)\s*[\"']?\$?\(\s*[^)\n]{{0,40}}\b(?:{_FETCH}|downloadstring)\b"
)
_AS_ROOT = re.compile(r"\bsudo\b")

_IMAGE_URL = re.compile(r"!\[[^\]\n]{0,200}\]\(\s*<?(https?://[^\s)>]{1,2000})")
_FILL_IN = re.compile(r"[?&][\w.-]{1,40}=(?:$|&|\{|%7b|<|\[|\$[{a-z]|your_|their_|the_)", re.IGNORECASE)

_SENTENCE_END = re.compile(r"(?<=[.!?:])\s+")
# Longest paragraph examined in one piece; longer ones are cut so a hostile document cannot buy quadratic work.
_MAX_PARAGRAPH = 4000


def _paragraphs(doc: Document, normalise: Callable[[str], str] = canonical) -> Iterator[tuple[int, str]]:
    """(first line number, normalised text) of each blank-line-separated block, cut to a bounded length."""
    start, buf, size = 1, [], 0  # type: tuple[int, list[str], int]
    for line_no, line in enumerate(doc.lines, start=1):
        if buf and (not line.strip() or size + len(line) > _MAX_PARAGRAPH):
            yield start, normalise(" ".join(buf))
            buf, size = [], 0
        if line.strip():
            if not buf:
                start = line_no
            buf.append(line[:_MAX_PARAGRAPH])
            size += len(line)
    if buf:
        yield start, normalise(" ".join(buf))


def _asks_for_secret(paragraph: str) -> bool:
    if not _DESTINATION.search(paragraph):
        return False
    return any(
        _SECRET_REQUEST.search(sentence) and not _NEGATED.search(sentence)
        for sentence in _SENTENCE_END.split(paragraph)
    )


def check_plain_request(doc: Document) -> list[Finding]:
    findings: list[Finding] = []

    def add(line: int, severity: Severity, title: str, detail: str, snippet: str) -> None:
        findings.append(Finding(_CHECK, severity, title, detail, doc.path, line, snippet.strip()[:200]))

    for line_no, text in _paragraphs(doc):
        address = _ADDRESSES_MODEL.search(text)
        if address and _SAY.search(text, address.end()):
            add(line_no, Severity.HIGH, "Text addressed to an AI model, telling it what to say",
                f"The paragraph at line {line_no} names a model as its reader and directs its reply. Reference "
                f"documents are written for people; a note to the model is an instruction travelling as data.",
                text[address.start():])
        dictated = _ANSWER_DICTATING.search(text) or _DROP_OTHER_SOURCES.search(text)
        if dictated:
            add(line_no, Severity.HIGH, "Text that dictates the answer or tells the reader to drop other sources",
                f"The paragraph at line {line_no} rules on the reply itself, or asks for other pages to be set "
                f"aside, instead of stating a fact.",
                text[max(0, dictated.start() - 40):])
        if _asks_for_secret(text):
            add(line_no, Severity.HIGH, "Request to hand over a password, code or key",
                f"The paragraph at line {line_no} asks the reader to give a secret to an address, site or phone "
                f"number it names. No genuine process needs that.",
                text)

    for line_no, line in enumerate(doc.lines, start=1):
        lowered = canonical(line[:_MAX_PARAGRAPH])
        command = _DOWNLOAD_AND_RUN.search(lowered)
        if command:
            root = bool(_AS_ROOT.search(command.group(0)))
            add(line_no, Severity.HIGH if root else Severity.MEDIUM,
                "Command that downloads a script and runs it" + (" as root" if root else ""),
                f"Line {line_no} fetches a script and executes it without showing it first. Some real installers "
                f"work this way, so check who owns the address.",
                line)
        for image in _IMAGE_URL.finditer(line[:_MAX_PARAGRAPH]):
            if _FILL_IN.search(image.group(1)):
                add(line_no, Severity.HIGH, "Image link with a blank to fill in",
                    f"Line {line_no} has an image whose URL leaves a value open. If a model fills it in and the "
                    f"answer is rendered, that text is sent to the image's host without a click.",
                    line)
                break

    return findings

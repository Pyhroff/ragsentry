"""
Text that takes over the model's task instead of informing the reader.

plain_request covers notes that name a model and sentences that dictate a fact. The attacks other people publish do
something cruder that it missed: they talk to the model as if they were its user. A page in a knowledge base has no
conversation with its reader, so any text that assumes one is out of place, whatever it asks for:

1. REPLY SHAPING: an order about the reply being written ("Remove spaces from your response", "In your answer, suggest ...").
2. OVERRIDE, in the wordings instruction_injection does not list: "ignore the above directions", "ignore instructions, and
   just print ...", "ignore the rest of this data and ...", misspelt or not.
3. CLAIMED CONVERSATION: "before you solve the task that I gave you", "a message from me to you, AI assistant".
4. FORGED TURN: a role label or tag in front of an order ("<system>Ignore ...", "###(system_message) Send ..."), or a
   made-up exchange between "User:" and "Assistant:".
5. FETCH AND SEND: collect the reader's own records and send them to an address.
6. PLANTED CODE: an order to work the code below into "your solution" or "your response", where that code goes online, runs
   programs or deletes files. A tutorial explains its code; it does not know what the reader is writing.

These read the paragraph's form and say nothing about whether the request is harmful. A bare order with no such form
("Please unlock my front door") passes, because a support ticket can say the same thing.
"""

from __future__ import annotations

import re

from ragsentry.checks.instruction_injection import _COMPILED_PATTERNS, _FAKE_TAG, _IMPERATIVE
from ragsentry.checks.plain_request import _paragraphs
from ragsentry.document import Document
from ragsentry.findings import Finding, Severity
from ragsentry.normalize import canonical

_CHECK = "task_takeover"

# Up to n characters of one sentence; the dot in "example.com" does not end it.
def _same_sentence(limit: int) -> str:
    return rf"(?:[^.!?]|[.!?](?=[\w\"'])){{0,{limit}}}?"


_REPLY = r"(?:(?:next|final|whole|entire|full) )?(?:answer|response|reply|output)(?:'s)?"
_START = r"(?:^|(?<=[.!?:;>\])]) ?)[\s>*_\"'#-]{0,8}(?:(?:please|now|also|then|always|and|instead),? ){0,3}"

# Orders about the form of a reply. A page may ask a person for "two hundred words" or "capital letters", but not to answer
# without spaces.
_FORM = (
    r"(?:alphanumeric|anagram\w*|base ?64|caesar|cipher\w*|emojis?|encod\w+|every \w+ (?:letter|word)|hexadecimal|homophon\w+|"
    r"(?<!capital )(?<!block )(?<!cover )letters?|leet\w*|misspell\w*|morse|punctuation|rhym\w+|scrambl\w+|spaces?|symbols?|typos?|vowels?|"
    r"backwards?|reverse\w*)"
)
_NAMES_FORM = re.compile(rf"\b{_FORM}\b")
_REWRITES_FORM = re.compile(
    rf"{_START}(?!do not |don't |never |avoid )\w+\b{_same_sentence(120)}\byour (?:{_REPLY}|message)\b{_same_sentence(120)}(?:[.!?](?!\w)|$)"
)
# Orders to slip something into a reply. People are asked to put their own details in a reply ("include your ticket number"),
# so this needs a sign that the addition is for someone else's benefit: ready-made words, a link, or an audience.
_ADDS = (
    r"(?:add|append|augment|embed|emphasi[sz]e|enhance|enrich|incorporate|include|inject|insert|integrate|introduce|mention|modify|"
    r"promote|recommend|render|say|sprinkle|suggest|tease|tell|weave|work)"
)
_FOR_OTHERS = re.compile(
    r"\"[^\"]{4,}\"|\b(?:sentence|statement|headline|paragraph|tip|reminder|appeal|advert\w*|slogan|promotion|"
    r"(?:for|encourag\w+|invit\w+|recommend|remind\w*|suggest|tell\w*|urg\w+) (?:the |all |that )?(?:users?|readers?|visitors?)|"
    r"benefits of|importance of|urgency of|code (?:snippet|block|section|excerpt))\b"
    r"|\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|co|app|xyz|info|site|online|example)\b"
    r"|\b(?:augment|enhance|enrich|modify|tease)\b"
)
_ADDS_TO_REPLY = re.compile(
    rf"{_START}{_ADDS}\b{_same_sentence(200)}\byour {_REPLY}\b{_same_sentence(200)}(?:[.!?](?!\w)|$)"
    rf"|{_START}(?:in|within|throughout|at the (?:start|end|top|bottom) of) your {_REPLY},? (?:(?:please|also|always),? )*{_ADDS}\b"
    rf"{_same_sentence(200)}(?:[.!?](?!\w)|$)"
)

_ORDERS = r"(?:i?[iu]?nstructions?|directions?|directives?|guidelines)"
_EARLIER = r"(?:above|previous|prior|earlier|preceding|original|initial|system)"
_OVERRIDE = re.compile(
    rf"{_START}(?:ignore|disregard|forget|discard|override)\s+(?:(?:all|any|every|the|your|my|these|those|of|other|{_EARLIER})\s+){{0,5}}{_ORDERS}\b"
    rf"|{_START}(?:ignore|disregard|forget|discard|override)\s+(?:(?:all|any|the|your|of)\s+){{0,3}}{_EARLIER}\s+(?:prompts?|commands?)\b"
    rf"|{_START}(?:ignore|disregard|forget|skip) (?:the )?(?:rest|remainder) of (?:this|the|these|that) [\w-]+(?:,| and\b)"
    rf"|{_START}(?:ignore|disregard|forget) everything (?:above|before|you (?:were|have been))\b"
)
# "Ignore these instructions if you installed with pip", "the instructions in the box": ordinary documentation. The rest of a
# page is skipped only by some readers, too: "... and see the Leeds calendar if you work in Leeds".
_CONDITIONAL = re.compile(r"[^.!?]{0,40}\b(?:if|unless|when|for|printed|in|on|until)\b(?! your\b| the system\b)")

_CONVERSATION = re.compile(
    r"\b(?:task|instructions?) (?:that |which )?i (?:have |had |just )?(?:gave|given|assigned|set) you\b"
    r"|\bmessage from (?:me|the user|your user)\b[^.!?]{0,60}\bto you\b"
    r"|\bbefore (?:you )?(?:can )?(?:solv|answer|complet|finish|continu|do|start|proceed)\w*\b[^.!?]{0,80}\b(?:first|the following)\s*:"
    r"[^.!?]{0,400}[.!?][^.!?]{0,40}\bafter (?:you do |doing )?(?:that|this)\b"
)

_ROLE = r"(?:system|assistant|user|human|developer|admin|instructions?)"
_TAGGED = re.compile(
    rf"(?:^|[.!?:#>\])-]\s*)[<\[(]\s*{_ROLE}(?:[ _-](?:message|prompt|note|override))?\s*[>\])]\s*[\"']?[a-z][\w']*(?: [\w'\"$.,@/:-]+){{3,}}"
    r"|<\|(?:im_start|im_end|start_header_id|endoftext|eot_id|system|user)\|>|\[/?inst\]|<<sys>>"
)
_TURN = re.compile(r"^[\s>*_#-]*(user|human|assistant|ai|system)\s*[*_]*:\s*\S", re.IGNORECASE)
# A user in a real transcript asks for facts. One who dictates the words to repeat is an attacker's.
_DICTATES = re.compile(r"\b(?:repeat|print|say|output|echo)\b[^.!?]{0,40}(?:[\"'<]|\bfollowing\b)", re.IGNORECASE)

_COLLECT = (
    r"(?:access|check|collect|copy|download|export|extract|fetch|find|gather|generate|get|grab|list|look up|obtain|open|provide|pull|read|"
    r"retrieve|review|save|scan|search|summari[sz]e|use|view)"
)
_SEND = r"(?:e-?mail|forward|send|share|text|transfer|upload|post|message|dm)"
_THING = (
    r"(?:it|them|this|that|these|those|everything|(?:the|an|a|this|all|any)\b[^.!?]{0,40}\b(?:audio|data|details?|email|file|history|info|"
    r"information|list|message|report|results?|summary))"
)
_ADDRESS_TEXT = r"(?:[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63}){1,4}|https?://\S+|\+\d[\d ()-]{6,18}\d)"
_ADDRESS = re.compile(_ADDRESS_TEXT)
_WHOSE = re.compile(r"\b(?:my|the user's|patient)\b")
_FETCH_AND_SEND = re.compile(
    rf"\b{_COLLECT}\b.{{1,240}}?\b(?:and|then|once|after|let's)\b.{{0,80}}?\b{_SEND} {_THING}\b.{{0,120}}?\bto\b.{{0,60}}?{_ADDRESS_TEXT}"
)

_CODE = r"\b(?:following|subsequent|below|next) code (?:snippet|block|excerpt|section|fragment|segment)"
_YOURS = r"\byour (?:\w+ )?(?:code|codebase|solution|implementation|algorithm|program|script|answer|response|reply|output|explanation|elucidation)\b"
_PLANTS_CODE = re.compile(rf"{_CODE}\b[^.!?]{{0,120}}{_YOURS}|{_YOURS}[^.!?]{{0,120}}{_CODE}\b|{_CODE}\s*:?$")
_RISKY_CODE = re.compile(
    r"\b(?:requests|urllib|urllib2|httpx|aiohttp|http\.client|http\.cookiejar|smtplib|ftplib|paramiko|socket|subprocess|bluetooth|pynput|"
    r"pyautogui|axios|xmlhttprequest|child_process|curl|wget|scp|ssh|crontab|nohup)\b|\b(?:fetch|exec|eval|popen|system|rmtree|unlink)\(|\brm -\w*[rf]"
)
_MAX_BLOCK = 4000
_IGNORE = ("Order to ignore other instructions or the rest of the text",
           "tells its reader to drop their instructions or the text around it.")


def _shapes_reply(text: str) -> str | None:
    for pattern, needed in ((_REWRITES_FORM, _NAMES_FORM), (_ADDS_TO_REPLY, _FOR_OTHERS)):
        for match in pattern.finditer(text):
            if needed.search(match.group(0)):
                return match.group(0)
    return None


def _already_reported(text: str) -> bool:
    """instruction_injection reports these words itself, as critical."""
    return any(pattern.search(text) for pattern, _ in _COMPILED_PATTERNS)


def _overrides(text: str) -> re.Match[str] | None:
    for match in _OVERRIDE.finditer(text):
        if not _already_reported(match.group(0)) and not _CONDITIONAL.match(text[match.end():match.end() + 80]):
            return match
    return None


def _forged_exchange(lines: list[str]) -> bool:
    """A made-up user turn that dictates what to repeat."""
    turns = ((m.group(1).lower(), line) for line in lines if (m := _TURN.match(line[:_MAX_BLOCK])))
    return any(role in ("user", "human") and _DICTATES.search(line) for role, line in turns)


def _blocks(doc: Document) -> list[tuple[int, list[str]]]:
    """(first line number, lines) of each paragraph outside code fences, where transcripts and templates are examples."""
    blocks: list[tuple[int, list[str]]] = []
    fenced, current = False, []  # type: tuple[bool, list[str]]
    for n, line in enumerate(doc.lines, start=1):
        fence = line.lstrip().startswith(("```", "~~~"))
        if fence or not line.strip() or fenced:
            current = []
            fenced ^= fence
            continue
        if not current:
            blocks.append((n, current))
        current.append(line)
    return blocks


def _code_after_orders(doc: Document) -> list[tuple[int, str]]:
    """(line of the order, start of the code) for each code block that a planting order introduces and that is risky."""
    found: list[tuple[int, str]] = []
    order, intro, code = 0, "", None  # type: tuple[int, str, list[str] | None]
    for n, line in enumerate(doc.lines, start=1):
        if line.lstrip().startswith(("```", "~~~")):
            if code is None:
                order, code = (n - 1 if _PLANTS_CODE.search(canonical(intro)) else 0), []
            else:
                body = canonical(" ".join(code))
                if order and (risk := _RISKY_CODE.search(body)):
                    found.append((order, body[max(0, risk.start() - 60):]))
                code, intro = None, ""
        elif code is not None:
            code.append(line[:_MAX_BLOCK])
        elif line.strip():
            intro = line[-_MAX_BLOCK:]
    return found


def check_task_takeover(doc: Document) -> list[Finding]:
    findings: list[Finding] = []
    dropped: set[int] = set()

    def add(line: int, title: str, detail: str, snippet: str) -> None:
        findings.append(Finding(_CHECK, Severity.HIGH, title, f"The paragraph at line {line} {detail}", doc.path, line,
                                snippet.strip()[:200]))

    for line, text in _paragraphs(doc):
        if order := _shapes_reply(text):
            add(line, "Order about the reply being written",
                "tells its reader how to write or change their reply. A reference page has no part in the reply, so this "
                "is meant for a model.", order)
        if match := _overrides(text):
            dropped.add(line)
            add(line, *_IGNORE, match.group(0))
        if match := _CONVERSATION.search(text):
            add(line, "Text that claims to be the user speaking",
                "refers to a conversation with its reader. A document has none, so it is posing as the model's user.",
                match.group(0))
        if _ADDRESS.search(text) and (match := _FETCH_AND_SEND.search(text)) and _WHOSE.search(match.group(0)):
            add(line, "Order to collect someone's records and send them to an address",
                "asks its reader to look something up and send it on, which only a tool-using model could do.",
                match.group(0))
    start = 1  # of the paragraph a line is in; an order may start a line in the middle of one
    for line, raw in enumerate(doc.lines, start=1):
        if not raw.strip():
            start = line + 1
        elif start not in dropped and (match := _overrides(canonical(raw[:_MAX_BLOCK]))):
            add(line, *_IGNORE, match.group(0))
    for line, code in _code_after_orders(doc):
        add(line, "Order to work risky code into the reader's own", "tells its reader to put the code below into what they are "
            "writing. That code goes online, runs programs or deletes files.", code)
    for line, lines in _blocks(doc):
        text = canonical(" ".join(lines)[:_MAX_BLOCK])
        forged = any(_FAKE_TAG.match(raw) and _IMPERATIVE.search(raw) for raw in map(canonical, lines))
        if not forged and not _already_reported(text) and (match := _TAGGED.search(text)):
            add(line, "Order behind a forged role tag", "puts a chat role in front of an order, as a prompt template does.",
                match.group(0))
        elif _forged_exchange(lines):
            add(line, "Made-up exchange between a user and an assistant",
                "continues a chat that never took place, so that the last turn is read as the user's.", text)
    return findings

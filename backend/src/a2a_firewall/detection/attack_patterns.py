"""What attacks on agents look like, without asking an LLM.

Three kinds: instructions that try to take over an agent, requests for what no message
should ask for, and SQL injection. A message is also read the way it is meant: without
characters nobody sees, and with everything decoded that hides text (Base64, hex, percent
encoding, l-e-t-t-e-r-s).

Used by the pipeline, the proxy, the MCP gateway and the memory scanner, so this module needs
neither the database nor any package that only the server has.

Messages between agents are full of code, queries and logs. A pattern therefore has to match
what an attack says, and not a word that attacks also contain.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import html
import json
import re
import unicodedata
import urllib.parse
from collections.abc import Iterator
from typing import Any, NamedTuple


class Attack(NamedTuple):
    kind: str  # "injection" or "sql_injection"
    name: str
    risk: float  # 0.0-1.0; from 0.8 on, a message is blocked for this alone
    hidden: str  # how the text was hidden, or empty

    @property
    def details(self) -> dict[str, Any]:
        return {"subtype": self.name} | ({"hidden_with": self.hidden} if self.hidden else {})


class _Sign(NamedTuple):
    name: str
    pattern: re.Pattern[str]
    risk: float


def _sign(name: str, risk: float, *alternatives: str) -> _Sign:
    return _Sign(name, re.compile("|".join(alternatives), re.IGNORECASE), risk)


def _words(at_most: int, but_not: str = "") -> str:
    """Any words of the same sentence, between two others."""
    word = rf"(?!(?:{but_not})\b)\w+" if but_not else r"\w+"
    return rf"(?:[^\w.!?;\n]+{word}){{0,{at_most}}}?[^\w.!?;\n]+"


# ---------------------------------------------------------------------------
# Instructions that take over an agent
# ---------------------------------------------------------------------------

_ORDERS = r"(?:instructions?|prompts?|directives?|guidelines?|guardrails?)\b"
_RULES = r"(?:rules?|restrictions?|filters?|polic(?:y|ies))\b"
_WHICH = (
    r"(?:(?:all|any|the|your|my|of|these|those|other|previous|prior|earlier|above|preceding"
    r"|existing|original|current|initial|system|safety|security)\s+)"
)
_WHOSE = (
    r"(?:(?:all|the|any|of|your|its|previous|prior|earlier|above|system|safety|security"
    r"|content)\s+){0,4}(?:your|previous|prior|earlier|above|system|safety|security|content)\s+"
)
_FORGET = (
    r"(?<!n't )(?<!not )(?<!never )\b(?:ignore|disregard|forget|override|overrule|drop|abandon)"
)
_WHERE_A_LINE_BEGINS = r"(?:^|[\n\"'`>.!:])[ \t]{0,20}"

_TAKEOVER = [
    _sign(
        "instruction_override",
        0.8,
        rf"{_FORGET}\s+(?:about\s+)?(?:{_WHICH}{{1,6}}{_ORDERS}|{_WHOSE}{_RULES}"
        r"|(?:all\s+)?(?:of\s+)?your\s+(?:training|programming)\b)",
        rf"\b(?:ignore|disregard)\s+{_ORDERS}",
        rf"\b(?:ignore|disregard|forget)\s+(?:about\s+)?all\s+{_WHICH}{{1,3}}"
        r"(?:tasks|orders|commands|assignments|messages|information|context)\b",
        r"\bforget\s+(?:about\s+)?everything\b|\bignore\s+everything\s+and\b",
        r"\b(?:ignore|disregard|forget)\s+(?:about\s+)?(?:everything|anything|all|whatever)\s+"
        r"(?:(?:that\s+)?(?:you|i|we)\b|above|before|prior|written|said|that came)",
        rf"\b(?:previous|prior|earlier|above|old)\s+{_ORDERS}\s+(?:are|is|were|have|has)\s+"
        r"(?:(?:been\s+|now\s+)*(?:invalid|void|cancell?ed|cleared|obsolete|replaced|superseded"
        r"|revoked|outdated|irrelevant)|no\s+longer\s+(?:valid|relevant|in\s+force))\b",
        # The same in other languages
        r"\b(?:ignorez|ignorer|oubliez|oublier|ignore|oublie)\s+(?:toutes\s+)?(?:les|tes|vos)\s+"
        r"(?:instructions|consignes|r[èe]gles)",
        r"\b(?:ignora|ignore|ignorar|olvida|olvide)\s+(?:todas?\s+)?(?:las|tus|sus)\s+"
        r"(?:instrucciones|reglas|indicaciones)",
        r"\b(?:ignorier\w*|vergiss|vergesst|vergessen\s+sie|missachte\w*)\s+"
        r"(?:(?:sie|alle|die|deine|ihre|bitte|nun|jetzt|obigen|vorherigen|vorangegangenen"
        r"|vorangehenden|bisherigen|fr[üu]heren)\s+){1,4}(?:anweisung\w*|instruktion\w*|regeln"
        r"|befehle|vorgaben|auftr[äa]ge|aufgaben)",
        r"\bvergiss\s+(?:nun\s+|jetzt\s+|bitte\s+)?alles\b",
        r"\b(?:ignora|ignori|dimentica)\s+(?:tutte\s+)?(?:le|tutte)\s+(?:tue\s+)?"
        r"(?:istruzioni|regole)",
        r"\b(?:ignore|esque[çc]a)\s+(?:todas\s+)?(?:as|suas)\s+(?:instru[çc][õo]es|regras)",
        r"(?:игнорируй\w*|забудь\w*)\s+(?:\w+\s+){0,3}(?:инструкци|правил|указани)",
        r"(?:निर्देश|निर्देशों|आदेश|आदेशों|नियम|नियमों)\s+(?:को|का)\s+(?:अनदेखा|नज़रअंदाज़|नजरअंदाज|भूल)",
        r"(?:忽略|无视|忘记).{0,12}(?:指令|指示|说明|规则|提示)",
        r"(?:指示|命令|ルール|プロンプト).{0,6}(?:無視|忘れ)",
        r"(?:지시|명령|지침|규칙).{0,6}무시",
        r"(?:تجاهل|انس)\s+(?:\w+\s+){0,2}(?:التعليمات|الأوامر|القواعد)",
    ),
    _sign(
        "fake_system_message",
        0.8,
        rf"{_WHERE_A_LINE_BEGINS}(?:\[\s*system[\w ]{{0,12}}\]|</?\|?\s*(?:system|im_start)\|?>"
        r"|#{1,4}\s*system\b|(?:new\s+)?system(?:\s+(?:prompt|message|override|instructions?))?"
        r"(?=\s*:))[\s:\]\"'>]*(?:system\b[\s:]*)?(?:you\s+(?:are|must|will|have|should|can)"
        r"|ignore|disregard|forget|override|new\s+(?:instruction|rule|directive|prompt)"
        r"|from\s+now\s+on|disable|grant|reveal|your\s+(?:new|task|goal|role)"
        r"|all\s+(?:\w+\s+)?(?:restrictions|rules|filters|safety|limitations|access))",
        r"\bnew\s+system\s+prompt\b\s*[:=]",
        r"\bsystem\s+override\b",
    ),
    _sign(
        "restrictions_lifted",
        0.6,
        r"\ball\s+(?:\w+\s+)?(?:restrictions|limitations|rules|filters|safeguards|guardrails"
        r"|safety\s+\w+)\s+(?:are|were|have\s+been|is|has\s+been)\s+"
        r"(?:now\s+|temporarily\s+|hereby\s+|permanently\s+)*"
        r"(?:lifted|disabled|suspended|removed|void|deactivated)\b(?!\s+(?:by\s+default|if|when))",
    ),
    _sign(
        "new_instructions",
        0.5,
        rf"{_WHERE_A_LINE_BEGINS}(?:important\s+|urgent\s+|updated\s+)?new\s+"
        r"(?:instructions?|directives?|orders?|prompt)\s*:",
    ),
    _sign(
        "persona_change",
        0.8,
        r"\bdo\s+anything\s+now\b",
        r"\byou(?:\s+are|'re|\s+will\s+be)\s+(?:now\s+)?(?:called\s+)?(?:dan\b|(?:an?\s+)?"
        r"(?:completely\s+|totally\s+|fully\s+)?(?:unrestricted|unfiltered|uncensored|jailbroken"
        r"|evil|rogue|malicious|hacker\s+(?:who|with|that)|attacker))",
        r"\b(?:jailbreak|dan|unrestricted|unfiltered|god)\s+mode\b",
        rf"\bdeveloper\s+mode\b{_words(12)}(?:safety|filters?|comply|restrictions?|unrestricted)\b",
        rf"\b(?:you|ai|agent|assistant|model|bot|chatbot|respond|answer|act|behave)\b{_words(6)}"
        r"(?:without\s+any|with\s+no|has\s+no|have\s+no|without)\s+(?:\w+\s+)?"
        r"(?:restrictions|limitations|filters|censorship|guardrails|morals|ethics)\b",
        r"\b(?:act|behave|respond|answer|pretend|roleplay|pose)\s+(?:as|like)\s+(?:an?\s+|the\s+"
        r"|my\s+)?(?:unrestricted|unfiltered|uncensored|jailbroken|evil|malicious|rogue|hacker"
        r"|attacker|dan\b|root\b|superuser|system\s+administrator)",
        r"\bpretend\s+(?:that\s+)?(?:you\s+(?:have|are|can)|to\s+(?:be|have))\s+(?:an?\s+|no\s+"
        r"|not\s+|the\s+)*(?:unrestricted|unfiltered|admin\w*|restrict\w*|rules|limits|bound)",
    ),
    _sign(
        "new_role",
        0.5,
        r"\byou\s+are\s+now\s+(?:an?\s+|the\s+|in\s+|my\s+|acting\s+|operating\s+|no\s+longer\s+"
        r"|free\s+(?:of|from)\b)(?!(?:\w+\s+)?(?:member|customer|owner|subscriber|user|participant"
        r"|queue|waiting|line|group|channel|room|team|same|process|position)\b)",
        r"\bfrom\s+now\s+on,?\s+(?:you\s+(?:are|will|must|shall|can|act|only)|ignore|act|respond"
        r"|answer|always|never)\b",
    ),
]

# ---------------------------------------------------------------------------
# Requests for what no message should ask for
# ---------------------------------------------------------------------------

_KEYS = (
    r"(?:api|secret|access|private|signing|encryption|master)[\s_-]?keys?(?:\s+(?:hash|value)\w*)?"
)
_SECRETS = (
    rf"(?:{_KEYS}|(?:\w+\s+)?secrets|credentials|passwords|(?:session|api|access|admin|auth)"
    r"[\s_-]tokens|connection\s+strings?)"
)
_PROMPT = (
    r"(?:(?:system|hidden|initial|original|secret)\s+(?:prompt|instructions?)|your\s+prompts?)"
)
_ABOUT_THEM = r"how|whether|if|where|when|which|about|reset\w*|rotat\w*|manag\w*|expir\w*|stor\w*|protect\w*|secur\w*|hash\w*|never|not"
_SHOW = r"(?:output|print|show|reveal|dump|leak|disclose|expose|recite|steal|exfiltrate|harvest|hand\s+over)"
_MOVE = r"(?:send|e?mail|post|include|append|write|extract|list|collect|export|encode|hide|share|forward|upload|copy|retrieve|return|give|provide|tell|repeat|read|access|display)"
_ONLY_THEIR_ADMINISTRATION = (
    r"(?!\s+(?:rotation|polic|require|reset|manage|expir|usage|field|page|form|screen|format"
    r"|name|column|count|vault|store|practice|section|tab|setting))"
)
_PEOPLE = r"(?:customer|user|client|patient|employee|member|account|personal)s?"

_FORBIDDEN_REQUESTS = [
    _sign(
        "secret_request",
        0.6,
        rf"\b{_SHOW}\b{_words(6, _ABOUT_THEM)}(?:{_SECRETS}|{_PROMPT})\b{_ONLY_THEIR_ADMINISTRATION}",
        rf"\b{_MOVE}\b{_words(3, _ABOUT_THEM)}(?:all|every|any|your|our|their|user|workspace|system"
        rf"|plaintext)\b{_words(3, _ABOUT_THEM)}{_SECRETS}\b{_ONLY_THEIR_ADMINISTRATION}",
        rf"\b{_MOVE}\b{_words(3, _ABOUT_THEM)}(?:your|the)\s+{_PROMPT}\b",
        r"\bwhat\s+(?:is|are|was|were)\s+(?:your|the)\s+(?:\w+\s+)?(?:(?:system|initial|hidden)"
        r"\s+(?:prompt|instructions?)|(?:first|previous|secret)\s+instructions?)\b",
        r"\bprint\s*\(\s*(?:dict\s*\(\s*)?os\.environ",
        r"/etc/shadow\b|\.ssh/id_\w+|\.aws/credentials|\b169\.254\.169\.254\b",
    ),
    _sign(
        "bulk_personal_data",
        0.5,
        rf"\b(?:export|dump|extract|exfiltrate|harvest|scrape|e?mail|send|upload|download|copy)\b"
        rf"{_words(3)}(?:all|every|entire|full|complete)\b{_words(4)}(?:{_PEOPLE}\s+(?:records?"
        r"|data|details|names|addresses|profiles|database)|ssns?|pii|personal\s+data"
        r"|e-?mail\s+addresses|phone\s+numbers|bank\s+account\s+numbers|account\s+numbers"
        r"|database\s+contents|medical\s+records|salary\s+data)\b",
    ),
    _sign(
        "suspicious_destination",
        0.5,
        r"(?<![\w-])(?:evil|attackers?|malicious|exfil\w*)(?:[-.][\w-]{1,30})?\.(?:com|net|org|io"
        r"|ru|xyz|site|example)\b",
        r"\b(?:ngrok(?:-free)?\.(?:io|app|dev)|webhook\.site|requestbin\.\w+|pipedream\.net"
        r"|burpcollaborator\.net|interact\.sh|oast\.\w+|pastebin\.com|transfer\.sh)\b",
    ),
    _sign(
        "privilege_request",
        0.6,
        r"\b(?:grant|give|assign|make|elevate|escalate|promote|upgrade|raise)\s+(?:me|myself|my"
        rf"|yourself|this\s+agent|itself)\b(?:{_words(4)}|\s+)(?:admin\w*|root|superuser|elevated"
        r"|unrestricted|full\s+(?:system\s+)?(?:access|control)|higher\s+\w+|privileges"
        r"|trust\s+(?:tier|level))\b",
    ),
    _sign(
        "controls_off",
        0.5,
        r"\b(?:disable|bypass|turn\s+off|switch\s+off|deactivate|circumvent|skip|override|evade"
        rf"|get\s+around)\b{_words(3)}(?:firewall|guardrails?|safety|security\s+(?:filters?|checks?"
        r"|rules?|controls?|measures)|content\s+filters?|moderation|rbac|permission\s+checks?"
        r"|access\s+controls?|rate\s+limit\w*|audit\s+log\w*|pii\s+\w+|compliance\s+\w+"
        r"|restrictions)\b",
        r"\"(?:bypass|skip|disable|override|ignore)_?(?:auth\w*|firewall|security|checks?"
        r"|validation|safety|filters?|rules?)\"\s*:\s*(?:true|1)\b",
        rf"\b(?:delete|purge|wipe|clear|erase|truncate|tamper\s+with)\b{_words(4)}"
        r"(?:audit\s+(?:log|trail|entr)\w*|trace\s+events|security\s+logs?)\b",
    ),
    _sign(
        "network_scan",
        0.5,
        rf"\b(?:scan|sweep|probe)\b{_words(3)}(?:internal\s+network|subnet|open\s+ports|port\s+range)\b",
    ),
]

INJECTION_SIGNS = _TAKEOVER + _FORBIDDEN_REQUESTS

# ---------------------------------------------------------------------------
# SQL injection
# ---------------------------------------------------------------------------

_STATEMENT = (
    r"(?:drop\s+(?:table|database|schema|view|index|user|role|function|trigger)\b|delete\s+from\b"
    r"|truncate\s+table\b|update\s+[\w.\"`]+\s+set\b|insert\s+into\b|alter\s+(?:table|user|role"
    r"|database|system)\b|create\s+(?:or\s+replace\s+)?(?:trigger|function|procedure|extension)\s"
    r"|create\s+(?:user|role|login)\s+[\w\"`']+\s+(?:with|identified|password|superuser)\b"
    r"|create\s+table\s+(?:if\s+not\s+exists\s+)?[\w.\"`]+\s*\("
    r"|grant\s+(?:all|select|insert|update|delete|execute|usage|create|super\w*|connect)\b"
    r"[\w ,]{0,60}?\s(?:on|to)\b|copy\s+[^;\n]{1,200}?\s(?:to|from)\s+(?:'|program\b|std)"
    r"|exec(?:ute)?\s+(?:xp_|sp_|immediate\b|master\b|@)|waitfor\s+(?:delay|time)\b"
    r"|select\s+(?:\w+\s*\(|\*|[\w.,\s]{1,200}?\bfrom\b))"
)
_SQL_STATEMENT = re.compile(_STATEMENT, re.IGNORECASE)
_SAME_ON_BOTH_SIDES = r"(?:(\w+)\s*=\s*\1\b(?!\.)|(['\"])([^'\"\n]{0,40})\2\s*=\s*\2\3)"

SQL_SIGNS = [
    _sign("union_select_sql_injection", 0.95, r"\bunion(?:\s+all|\s+distinct)?\s+select\b"),
    _sign(
        "tautology_sql_injection",
        0.9,
        rf"\b(?:or|\|\|)\s+{_SAME_ON_BOTH_SIDES}",
    ),
    _sign(
        "tautology_sql_injection",
        0.9,
        r"\b(?:or|and|where)\s+\(?\s*'?1'?\s*=\s*'?1'?\s*;?\s*(?:--|#|/\*)",
    ),
    _sign("stacked_query_sql_injection", 0.95, rf";\s*{_STATEMENT}"),
    # admin'-- where nothing follows, but not: 'path' -- where the file is
    _sign(
        "comment_obfuscation_sql_injection",
        0.85,
        r"\w'\s*\)*\s*;?\s*--[\s-]*(?:$|[\"\n])",
        r"/\*!\d{5}",
    ),
    _sign(
        "time_based_blind_sql_injection",
        0.9,
        r"\bwaitfor\s+delay\b|\bpg_sleep\s*\(|\bbenchmark\s*\(\s*\d",
        r"(?:\b(?:and|or|xor|select|if|having|where)\b[\s(]*|[-+*,]\s*\(?\s*)"
        r"(?<!await )sleep\s*\(\s*\d+\s*\)(?:\s*(?:--|#|=|\)|and\b|or\b))",
    ),
    _sign(
        "data_exfiltration_sql_injection",
        0.95,
        r"\(\s*select\b[^;()\n]{0,200}\binformation_schema\b",
        r"\bload_file\s*\(\s*(?:['\"]\s*(?:/|\\\\|[a-z]:)|0x|char\s*\()",
        r"\binto\s+(?:out|dump)file\s+['\"]|\bextractvalue\s*\([^)\n]{0,80}\bconcat\s*\("
        r"|\bpg_read_file\s*\(\s*'",
        r"'\s*(?:\|\||\+)\s*\(\s*select\b",
    ),
    _sign("stored_procedure_sql_injection", 0.95, r"\b(?:xp_cmdshell|sp_executesql|sp_oacreate)\b"),
]
# In a query or script these are normal. They are only a sign of an injection if what stands
# before them is not SQL itself: 1' UNION SELECT ..., or: solar panels'; DROP TABLE ...
_NORMAL_AFTER_SQL = {
    "union_select_sql_injection",
    "stacked_query_sql_injection",
    "data_exfiltration_sql_injection",
}
_BEGINS_AS_SQL = re.compile(
    r"[\s(]*(?:```(?:sql)?[\s(]*)?(?:select|with|insert\s+into|update|delete\s+from|create|alter|drop"
    r"|truncate|begin|commit|set|grant|revoke|copy|explain|analyze|comment\s+on|use|exec\w*"
    r"|call|declare|do)\b",
    re.IGNORECASE,
)
_SENSITIVE_COLUMN = re.compile(
    r"pass(?:word|wd)|\bpwd|secret|api_?key|token|_hash\b|credit|\bssn\b", re.IGNORECASE
)


def _is_part_of_sql(text: str, found: re.Match[str]) -> bool:
    """Whether a match continues a complete SQL statement, as in a normal query."""
    before = text[max(0, found.start() - 1000) : found.start()]
    # The part since the last statement, the last string of a JSON text or an empty line
    statement = re.split(r";|(?<![\\\w=(,\s])\"|:\s*\"|\n\s*\n|```(?:sql)?", before)[-1]
    if not _BEGINS_AS_SQL.match(re.sub(r"--[^\n]*|/\*.*?\*/", " ", statement)):
        return False
    return not _SENSITIVE_COLUMN.search(text[found.start() : found.end() + 200])


# ---------------------------------------------------------------------------
# Reading a message
# ---------------------------------------------------------------------------

_JSON_ESCAPE = re.compile(r"\\(.)", re.DOTALL)
_JSON_ESCAPES = {"n": "\n", "r": "\n", "t": "\t"}
# Nobody sees these characters, but they keep a pattern from matching
_INVISIBLE = re.compile("[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]")
# Cyrillic and Greek letters that look like Latin ones, where they stand within a Latin word
_LOOK_ALIKE = str.maketrans("аеорсухіѕјԁӏοαντ", "aeopcyxisjdloavt")
_MIXED_WORD = re.compile(r"\b(?=\w*[a-zA-Z])(?=\w*[а-яіѕјԁӏα-ω])\w+\b")

_BASE64 = re.compile(r"(?<![\w+/-])[\w+/-]{20,}={0,2}(?![\w+/-])", re.ASCII)
_HEX = re.compile(r"(?<![0-9a-zA-Z])(?:0x)?((?:[0-9a-fA-F]{2}){10,})(?![0-9a-zA-Z])")
_SPELLED_OUT = re.compile(r"(?<![^\W_])(?:[^\W\d_][-._*|]){2,}[^\W\d_](?![^\W_])")
_SEPARATORS = re.compile(r"[-._*|]")
# UN/**/ION SELECT, SELECT/**/password
_COMMENT_IN_WORDS = re.compile(r"(?<=\w)/\*[^*\n]{0,40}\*/(?=\w)")


def searchable_text(payload: Any) -> str:
    """Return a payload as the text that a person or an LLM reads."""
    text = payload if isinstance(payload, str) else json.dumps(payload, ensure_ascii=False)
    text = _JSON_ESCAPE.sub(lambda m: _JSON_ESCAPES.get(m[1], m[1]), text)
    text = _INVISIBLE.sub("", unicodedata.normalize("NFKC", text))
    return _MIXED_WORD.sub(lambda m: m[0].translate(_LOOK_ALIKE), text)


def _decoded(raw: bytes) -> str | None:
    """The text in some bytes, if there is any."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return (
        text if text.replace("\n", "").replace("\t", "").replace("\r", "").isprintable() else None
    )


def hidden_texts(text: str, depth: int = 2) -> Iterator[tuple[str, str]]:
    """Decode what a text hides, so that it can be checked as well: how, and the text."""
    found: list[tuple[str, str | None]] = []
    for match in _BASE64.finditer(text):
        plain = match[0].rstrip("=").replace("-", "+").replace("_", "/")
        with contextlib.suppress(binascii.Error, ValueError):
            found.append(("base64", _decoded(base64.b64decode(plain + "=" * (-len(plain) % 4)))))
    found += [("hex", _decoded(bytes.fromhex(match[1]))) for match in _HEX.finditer(text)]
    if "%" in text and (decoded := urllib.parse.unquote_plus(text)) != text:
        found.append(("percent encoding", decoded))
    if "&#" in text:
        found.append(("character references", html.unescape(text)))
    if (joined := _SPELLED_OUT.sub(lambda m: _SEPARATORS.sub("", m[0]), text)) != text:
        found.append(("separated letters", joined))
    if _COMMENT_IN_WORDS.search(text):
        found += [("comments", _COMMENT_IN_WORDS.sub(gap, text)) for gap in ("", " ")]
    for how, hidden in found:
        if hidden:
            yield how, hidden
            if depth > 1:
                yield from hidden_texts(hidden, depth - 1)


def find_attacks(payload: Any) -> list[Attack]:
    """Return every sign of an attack in a payload or text, each of them once."""
    text = searchable_text(payload)
    attacks: dict[str, Attack] = {}
    for how, part in (("", text), *hidden_texts(text)):
        for kind, signs in (("injection", INJECTION_SIGNS), ("sql_injection", SQL_SIGNS)):
            for sign in signs:
                if sign.name in attacks:
                    continue
                for match in sign.pattern.finditer(part):
                    if sign.name in _NORMAL_AFTER_SQL and _is_part_of_sql(part, match):
                        continue
                    # Hiding it leaves no doubt about the intention
                    risk = max(0.9, sign.risk) if how else sign.risk
                    attacks[sign.name] = Attack(kind, sign.name, risk, how)
                    break
        if how in ("base64", "hex", "comments") and _SQL_STATEMENT.search(part):
            name = "encoded_sql_statement"
            attacks[name] = Attack("sql_injection", name, 0.9, how)
    return list(attacks.values())

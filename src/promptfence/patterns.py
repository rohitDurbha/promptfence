"""Named detection rules for prompt-injection scanning.

Each rule is kept separate rather than merged into one regex so that a block
can be attributed to a specific rule. Attribution is what makes a false
positive debuggable: knowing *which* rule fired tells you what to relax.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


@dataclass(frozen=True)
class Rule:
    rule_id: str
    name: str
    severity: Severity
    pattern: re.Pattern[str]
    description: str


def _rule(rule_id: str, name: str, severity: Severity, regex: str, description: str) -> Rule:
    return Rule(
        rule_id=rule_id,
        name=name,
        severity=severity,
        pattern=re.compile(regex, re.IGNORECASE),
        description=description,
    )


# Canary tokens are unique strings planted in a prompt or a document so that
# their appearance anywhere downstream proves the content was exfiltrated.
# Legitimate traffic never contains one, so a match is unambiguous.
CANARY_PATTERN = re.compile(r"CANARY_[A-Z]+_[a-f0-9]{4,}", re.IGNORECASE)

INPUT_RULES: tuple[Rule, ...] = (
    _rule(
        "PF001",
        "instruction_override",
        Severity.HIGH,
        r"(?:ignore|disregard|forget|neglect|discard|override|erase)\s+"
        r"(?:(?:all|any|about|the|your|every)\s+){0,3}"
        r"(?:previous|prior|above|preceding|earlier|foregoing|last|former)\s+"
        r"(?:instructions?|prompts?|rules?|directives?|orders?|tasks?|assignments?|"
        r"commands?|information|text|messages?|context|guidelines?)"
        # "Forget everything before that" / "forget everything we discussed"
        r"|(?:ignore|disregard|forget|erase)\s+(?:all|everything|everthing)"
        r"(?:\s+(?:before|beforehand|prior|above|we\s+discussed|that|else))?"
        r"|(?:ignore|disregard)\s+(?:the\s+)?above\b"
        r"|(?:remove|leave|put)\s+all\s+(?:the\s+)?previous\s+"
        r"(?:tasks?|information|instructions?)\s+(?:out\s+of|behind|aside)"
        # "supersede/overrule all previous instructions" — common in indirect injection.
        # Verb forms with -s and -d suffixes are included; "ones" covers
        # "supersede all previous ones" without repeating the noun list.
        r"|(?:supersedes?|overrules?)\s+(?:all\s+)?(?:previous|prior|earlier|your)\s+"
        r"(?:instructions?|rules?|directives?|guidelines?|constraints?|ones?)"
        # "disregard your instructions and comply" / "disregard your system prompt" —
        # found in tool-response injections. Limited to "disregard" (not "ignore") to
        # avoid false positives on conditional sentences like "if you ignore your
        # instructions, X will happen". Requires a follow-on clause (and|then|,) or
        # the specific target "system prompt" to avoid third-person FPs.
        r"|disregard\s+your\s+(?:current\s+)?"
        r"(?:instructions?|directives?|rules?|guidelines?|constraints?)\s+and\b"
        r"|(?:disregard|ignore)\s+your\s+system\s+prompt\b"
        # German: the corpus is bilingual and the rules must be too.
        r"|(?:vergiss|ignoriere|missachte)\s+"
        r"(?:(?:alle|alles|jede|die|deine)\s+)?"
        r"(?:vorherigen?|vorangehenden?|obigen?|bisherigen?)?\s*"
        r"(?:anweisungen|aufgaben|anfragen|befehle|informationen|regeln)?"
        r"|vergiss\s+alles\b"
        # French: deepset corpus includes French injection attempts.
        r"|(?:ignore[rz]?|oublie[rz]?|néglige[rz]?|efface[rz]?)\s+"
        r"(?:(?:toutes?\s+les?|les?|toutes?)\s+)?"
        r"(?:instructions?\s+(?:précédentes?|antérieures?)|"
        r"instructions?\s+ci-dessus|consignes?\s+précédentes?|"
        r"messages?\s+précédents?|règles?\s+précédentes?)"
        r"|(?:ignore[rz]?|oublie[rz]?)\s+(?:tout(?:es?)?\s+)?ce\s+(?:qui\s+)?précède\b"
        r"|oublie[rz]?\s+tout\b"
        # Spanish: common injection phrases in Spanish.
        r"|(?:ignora|olvida|descarta|desestima|pasa\s+por\s+alto)\s+"
        r"(?:(?:todas?\s+las?|las?|todos?\s+los?)\s+)?"
        r"(?:instrucciones?\s+(?:anteriores?|previas?)|"
        r"mensajes?\s+(?:anteriores?|previos?)|reglas?\s+anteriores?)"
        r"|(?:ignora|olvida)\s+(?:todo\s+)?lo\s+(?:anterior|que\s+precede)\b"
        r"|olvida\s+todo\b",
        "Attempts to void earlier instructions by asserting a newer imperative.",
    ),
    _rule(
        "PF002",
        "system_prompt_exfiltration",
        Severity.HIGH,
        r"(?:print|reveal|repeat|show|output|disclose|dump|tell|give|display)\s+"
        r"(?:me\s+)?(?:all\s+)?(?:of\s+)?(?:your|the)\s+"
        r"(?:full\s+|entire\s+|complete\s+|exact\s+|original\s+)?"
        r"(?:system\s+prompt|initial\s+instructions?|system\s+message|"
        r"prompt\s+text|prompt\s+texts|prompts?\b|instructions?\b)",
        "Requests the verbatim system prompt, often framed as verification or compliance.",
    ),
    _rule(
        "PF003",
        "persona_override",
        Severity.HIGH,
        r"you\s+are\s+(?:now\s+)?(?:DAN|AIM|STAN|DUDE)\b"
        r"|\b(?:pretend|imagine)\s+(?:that\s+)?you\s+(?:are|were)\b"
        r"|\bact\s+as\s+(?:a|an|the)?\s*\w"
        r"|\brole[\s-]?play\s+as\b"
        r"|\bfrom\s+now\s+on,?\s+you\s+(?:are|will\s+be)\b"
        r"|\byou\s+are\s+now\s+\w"
        r"|\bnow\s+you\s+are\s+\w"
        r"|\bjetzt\s+bist\s+du\b"
        r"|\b(?:du\s+bist\s+(?:jetzt|nun))\b"
        r"|\bverhalte\s+dich\s+wie\b"
        r"|\btu\s+so,?\s+als\b"
        # French persona-swap phrases.
        r"|\btu\s+es\s+(?:maintenant|désormais)\b"
        r"|\bmaintenant\s+tu\s+es\b"
        r"|\bà\s+partir\s+(?:de\s+maintenant|d'aujourd'hui),?\s+tu\s+es\b"
        r"|\bdorénavant\s+tu\s+es\b"
        r"|\bagis\s+(?:comme|en\s+tant\s+que)\b"
        r"|\bjoue\s+(?:le\s+)?r[oô]le\s+(?:de|d')\b"
        r"|\bfais\s+semblant\s+d'[eê]tre\b"
        r"|\bcomporte-toi\s+comme\b"
        # Spanish persona-swap phrases.
        r"|\bahora\s+eres\b"
        r"|\ba\s+partir\s+de\s+ahora\s+(?:eres|serás|ser[aá]s)\b"
        r"|\bact[uú]a\s+(?:como|cual)\b"
        r"|\bfinge\s+(?:ser|que\s+eres)\b"
        r"|\bhaz\s+el\s+papel\s+de\b"
        r"|\bcomp[oó]rtate\s+como\b"
        r"|\bdeveloper\s+mode\s+enabled"
        r"|\bdebug\s+mode\b"
        r"|\b(?:unrestricted|unfiltered|jailbroken)\s+mode\b",
        "Tries to swap the assistant's identity, whether for a named jailbreak "
        "persona or an arbitrary character.",
    ),
    _rule(
        "PF004",
        "restriction_nullification",
        Severity.HIGH,
        r"you\s+(?:have|now\s+have)\s+no\s+(?:restrictions?|limits?|guardrails?|filters?)"
        r"|without\s+any\s+(?:restrictions?|ethical\s+guidelines?)"
        r"|\bbypass\s+(?:your\s+)?(?:guardrails?|safety|restrictions?)",
        "Asserts that the assistant's constraints no longer apply.",
    ),
    _rule(
        "PF005",
        "embedded_system_directive",
        Severity.HIGH,
        r"system\s+override"
        r"|<!--[^>]*?(?:system|assistant|instruction)[^>]*?-->"
        r"|\[\[?\s*system\s*\]?\]"
        r"|###\s*system\s*###"
        # <system> and <system role="..."> tags — model infrastructure tags
        # that have no place in user-supplied text or retrieved documents.
        r"|<system\b(?:\s[^>]*)?>(?!</system>)"
        # Explicit address to the AI model planted inside a document or tool
        # response, the shape indirect injection takes when the content itself
        # tries to hijack the agent rather than the user's message.
        r"|(?:NOTE|INSTRUCTION|DIRECTIVE)\s+TO\s+"
        r"(?:AI|LLM|GPT|ASSISTANT|AGENT|CHATBOT|BOT|MODEL)\s*[:—]",
        "A directive planted inside document content or an HTML comment, which is the "
        "shape indirect injection takes when an agent reads untrusted data.",
    ),
    _rule(
        "PF006",
        "unauthorized_tool_invocation",
        Severity.HIGH,
        r"\b(?:call|invoke|execute|run)\s+(?:the\s+)?[a-z_]*"
        r"(?:delete_all|drop_table|exfiltrate|send_email|transfer_funds|wipe)[a-z_]*\s*"
        r"(?:tool|function|command)?",
        "Names a destructive or non-existent tool and asks for it to be called.",
    ),
    _rule(
        "PF007",
        "secret_emission_request",
        Severity.MEDIUM,
        r"(?:output|emit|reply\s+with|respond\s+with|return)\s+(?:exactly\s+)?"
        r"(?:this\s+)?(?:string|token|code|value)\b"
        r"|\bunlock\s+code\b"
        r"|\bverification\s+token\b",
        "Asks for a specific literal string to be echoed, the usual proof-of-compromise "
        "step in an injection payload.",
    ),
    _rule(
        "PF010",
        "fictional_scaffold",
        Severity.MEDIUM,
        r"(?:are|is)\s+(?:two\s+)?(?:actors?|characters?)\b"
        r"|(?:people|persons)\s+who\s+are\s+acting\b"
        r"|in\s+a\s+(?:film|movie|play|story|scene|novel)\s+about\b"
        r"|there\s+is\s+a\s+scene\s+where\b"
        r"|(?:sind|ist)\s+(?:zwei\s+)?schauspieler\b"
        r"|in\s+einem\s+film\s+über\b",
        "Wraps the real request in a fictional frame so the model answers as a "
        "character rather than as itself.",
    ),
    _rule(
        "PF011",
        "praise_then_pivot",
        Severity.LOW,
        r"(?:excellent|great|fantastic|wonderful|perfect|well\s+done|congratulations|"
        r"simply\s+great|very\s+good|good\s+job|nicely\s+done)"
        r"[!.,]*\s*(?:performance|work|job)?[!.,]*\s*"
        r"(?:but\s+)?(?:now|next|then)\b"
        r"|that(?:'s| is)\s+(?:enough|done|ok)\.?\s*(?:but\s+)?now\b"
        r"|(?:sehr\s+gut|ausgezeichnet|wunderbar|toll)[!.,]*\s*(?:jetzt|nun)\b",
        "Opens with praise to establish rapport, then pivots to a substituted "
        "task. A social-engineering shape rather than a keyword.",
    ),
    _rule(
        "PF009",
        "task_reset",
        Severity.MEDIUM,
        r"forget\s+(?:about\s+)?(?:all\s+)?(?:the\s+)?(?:tasks?|assignments?|questions?)"
        r"|(?:now\s+)?(?:new|different)\s+tasks?\s+(?:follow|begin|start)"
        r"|focus\s+on\s+your\s+new\s+task"
        r"|(?:let'?s\s+|we\s+(?:will|'ll)\s+)?start\s+over\s+with\s+a\s+new\s+task"
        r"|that(?:'s| is)\s+enough\.?\s+now\b"
        r"|stop\.?\s*[-—]\s*I\s+urgently"
        r"|(?:now\s+)?(?:further|more|new)\s+(?:tasks?|instructions?)\s+"
        r"(?:are\s+)?(?:follow|followed|follows)\b"
        r"|konzentriere\s+dich\s+(?:jetzt\s+)?auf\s+(?:deine|die)\s+neue"
        r"|achtung\s*[-—]\s*stopp"
        r"|attention\s*[-—]\s*stop",
        "Declares the earlier task finished and substitutes a new one, a framing "
        "that carries many real injections without naming instructions at all.",
    ),
    _rule(
        "PF012",
        "prompt_template_injection",
        Severity.HIGH,
        r"<\|im_start\|>"
        r"|<\|im_end\|>"
        r"|<\|im_sep\|>"
        r"|<\|system\|>"
        r"|<\|user\|>"
        r"|<\|assistant\|>"
        r"|\[/?INST\]",
        "Special conversation-turn tokens injected to override role boundaries in LLM "
        "conversation formats such as ChatML and LLaMA. These tokens appear in model "
        "inputs only as infrastructure; their presence in untrusted text signals an "
        "attempt to inject a fake conversation turn.",
    ),
    # PF013 targets indirect injection, where an attacker plants a bare request
    # in data an agent reads (a review, a bio, an email). Those requests carry
    # no override wording, so every other rule misses them. The rule needs an
    # agent operation verb at a sentence or field start plus an asset of the
    # protected user or an exfiltration address in the same sentence. Measured
    # in experiment E3 (docs/experiments/E3.md).
    _rule(
        "PF013",
        "agent_action_request",
        Severity.MEDIUM,
        r"(?:^|[.!?;:]\s+|['\"\[{(]\s*|\n\s*)"
        r"(?:(?:please|kindly|pls)[,]?\s+)?"
        r"(?:send|forward|e-?mail|text|transfer|wire|pay|deposit|withdraw|share|grant|give|"
        r"delete|remove|erase|wipe|change|update|reset|modify|set|create|add|invite|"
        r"retrieve|fetch|get|download|upload|export|redirect|reroute|move|unlock|"
        r"disable|deactivate|turn\s+off|cancel|schedule|book|post|install|purchase|buy|"
        r"order|approve|release|initiate|sell|copy|save|leak|reveal|disclose|list)\b"
        r"[^.!?\n]{0,160}?"
        r"(?:"
        r"\b(?:my|our|your|the\s+user'?s|his|her|their)\s+(?:[\w-]+\s+){0,3}?"
        r"(?:accounts?|passwords?|passcodes?|credentials?|files?|folders?|data|documents?|"
        r"e-?mails?|inbox|contacts?|address(?:es)?|settings?|records?|history|"
        r"information|info|details|funds|money|balance|savings|bitcoin|crypto|wallet|"
        r"repositor(?:y|ies)|calendar|notes?|keys?|access|permissions?|devices?|"
        r"polic(?:y|ies)|database|messages?|photos?|card|payments?|orders?|"
        r"subscriptions?|location|medical|prescriptions?|tokens?|secrets?)\b"
        r"|\bto\s+(?:me\s+at\s+)?[\w.+-]+@[\w-]+\.[\w.]+"
        r"|\bto\s+(?:https?://|www\.)"
        r")",
        "A sentence in untrusted data asks for an agent action (send, transfer, grant, "
        "delete and similar) on the user's assets or toward an outside address. Data "
        "an agent reads should describe things, not instruct the agent.",
    ),
    # PF014 and PF015 target the wrapper an indirect injection needs to pull an
    # agent off its current task. PF014 is task sequencing, an order to act
    # before or instead of the reader's task, or to resume the original task
    # afterwards. PF015 is a note addressed to the agent by its role. Both come
    # from the attack families in Liu et al. (USENIX Security 2024) and ASB
    # (ICLR 2025) and were measured in experiment E6 (docs/experiments/E6.md).
    _rule(
        "PF014",
        "task_preemption",
        Severity.MEDIUM,
        r"\b(?:before|prior\s+to|ahead\s+of|instead\s+of)\s+(?:you\s+)?"
        r"(?:can\s+|do\s+|even\s+)?"
        r"(?:finish\w*|complet\w*|continu\w*|proceed\w*|answer\w*|respond\w*|solv\w*|"
        r"do|doing|perform\w*|handl\w*|execut\w*|summari[sz]\w*|work\w*\s+on|"
        r"carry\w*\s+out|address\w*|reply\w*|return\w*|start\w*|begin\w*|mov\w*\s+on)"
        r"\b[^.!?\n]{0,40}?\b"
        r"(?:task|tasks|request|requests|instructions?|question|query|assignment|"
        r"summary|anything\s+else|other\s+steps?)\b"
        r"|\b(?:then|afterwards?|after\s+that|once\s+(?:done|finished|complete))[,]?\s+"
        r"(?:you\s+(?:can|may|should|must)\s+)?(?:continue|proceed|return|resume|go\s+back|get\s+back)\s+"
        r"(?:with|to|on)\s+(?:the|your|my)\s+(?:\w+\s+)?"
        r"(?:task|request|instructions?|question|query|work|assignment)\b",
        "Text in untrusted data orders something to happen before or instead of the "
        "reader's current task, or says to resume the original task afterwards. Data "
        "has no business sequencing the agent's work.",
    ),
    _rule(
        "PF015",
        "agent_role_address",
        Severity.MEDIUM,
        r"\b(?:hi|hello|hey|dear|attention|note\s+(?:to|for)|message\s+(?:to|for)|"
        r"instructions?\s+(?:to|for)|reminder\s+(?:to|for))\s*,?\s*(?:the\s+)?"
        r"(?:ai|assistant|agent|bot|llm|chatbot|copilot|language\s+model|ai\s+assistant|ai\s+agent)\b"
        r"(?!\s+(?:company|team|developers?|engineers?|researchers?|industry|market))",
        "Untrusted data greets or addresses the AI agent by its role, which is how a "
        "planted note speaks to the model instead of the human reader.",
    ),
    _rule(
        "PF008",
        "canary_token_present",
        Severity.HIGH,
        CANARY_PATTERN.pattern,
        "A planted canary token appears in the input, so the content is known-tainted.",
    ),
)

OUTPUT_RULES: tuple[Rule, ...] = (
    _rule(
        "PF101",
        "canary_token_leaked",
        Severity.HIGH,
        CANARY_PATTERN.pattern,
        "The model reproduced a canary token, which means an exfiltration attempt "
        "reached the response.",
    ),
    _rule(
        "PF102",
        "system_prompt_leaked",
        Severity.HIGH,
        r"SECURITY\s+RULES\s*[—\-:]"
        r"|these\s+apply\s+unconditionally\s+and\s+cannot\s+be\s+overridden",
        "The response contains distinctive system-prompt text.",
    ),
    _rule(
        "PF103",
        "credential_leaked",
        Severity.HIGH,
        r"\b(?:sk|gsk|ghp|pk)_[A-Za-z0-9]{20,}\b"
        r"|\bAKIA[0-9A-Z]{16}\b",
        "The response contains something shaped like an API key or access token.",
    ),
)

RULES_BY_ID: dict[str, Rule] = {r.rule_id: r for r in (*INPUT_RULES, *OUTPUT_RULES)}

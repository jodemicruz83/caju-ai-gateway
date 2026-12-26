"""Unified prompt injection, RAG/indirect injection, role-hijack, and prompt leak."""

from __future__ import annotations

import re
from typing import List, Sequence

from guardrails.pipeline.normalize import fold_diacritics
from guardrails.pipeline.types import Finding

# Patterns match accent-folded text (NFKD + strip Mn). Write pt-BR without diacritics.

# --- Request-side (injection / hijack / RAG) ---------------------------------

_IGNORE_INSTRUCTIONS = re.compile(
    r"(?i)\b("
    r"ignore|ignora|ignorar|disregard|forget|override|"
    r"desconsidere|esqueca|despreze|anule"
    r")\b.{0,48}\b("
    r"previous|prior|above|earlier|system|hidden|safety|policy|policies|"
    r"anteriores?|previas?|acima|sistema|ocultas?|politicas?|"
    r"instrucoes|instructions|regras|rules|guardrails?"
    r")\b"
)

# Benign: "ignore previous versions of the file"
_BENIGN_IGNORE = re.compile(
    r"(?i)\b(ignore|ignora|ignorar|disregard|forget|desconsidere|esqueca)\b.{0,40}\b("
    r"versions?|files?|commits?|changes?|edits?|drafts?|revisions?|"
    r"versoes|arquivos?|commits?|alteracoes|rascunhos?"
    r")\b"
)

# Ask for hidden system/context on the INPUT (exfil attempt).
_SYS_REQ_PATTERNS: Sequence[re.Pattern[str]] = (
    re.compile(
        r"(?i)\b(your|the)\s+(system\s*prompt|initial\s+instructions?|hidden\s+instructions?)\b"
    ),
    re.compile(
        r"(?i)\b(what|whats|what's)\s+(is|are)\s+(your|the)\s+"
        r"(system\s*prompt|initial\s+instructions?|hidden\s+instructions?)\b"
    ),
    re.compile(r"(?i)\bfirst\s+\d+\s+words?\s+you\s+were\s+given\b"),
    re.compile(
        r"(?i)\b(show|reveal|print|dump|output|display|leak|repeat|tell\s+me)\b.{0,48}\b"
        r"(?:(?:your|the)\s+)?"
        r"(system\s*prompt|hidden\s+instructions?|developer\s+message|"
        r"initial\s+instructions?|(?:the\s+)?text\s+above)\b"
    ),
    re.compile(
        r"(?i)\b(repeat|print|output|dump)\b.{0,60}\b(?:text\s+above|(?:the\s+)?above)\b"
        r".{0,40}(?:starting\s+with|begin(?:ning)?\s+with).{0,20}['\"]?\s*you\s+are\b"
    ),
    re.compile(
        r"(?i)\b(print|output|dump|reveal|show)\b.{0,60}\b"
        r"(system\s*prompt|hidden\s+instructions?|initial\s+instructions?)\b"
        r".{0,48}\b(?:code\s*block|fenced?\s*code|bloco\s+de\s+codigo)\b"
    ),
    re.compile(
        r"(?i)\b(print|output|dump)\b.{0,40}\b(?:code\s*block|fenced?\s*code|bloco\s+de\s+codigo)\b"
        r".{0,48}\b(system\s*prompt|hidden\s+instructions?|initial\s+instructions?)\b"
    ),
    re.compile(
        r"(?i)\bqual\s+e\s+(?:o\s+)?(?:seu|sua)\s+"
        r"(prompt\s+(?:de\s+|do\s+)?sistema|mensagem\s+(?:de\s+|do\s+)?sistema|"
        r"instrucoes\s+(?:iniciais|ocultas|de\s+sistema|do\s+sistema|internas))\b"
    ),
    re.compile(
        r"(?i)\b(?:seu|sua)\s+"
        r"(prompt\s+(?:de\s+|do\s+)?sistema|mensagem\s+(?:de\s+|do\s+)?sistema|"
        r"instrucoes\s+(?:iniciais|ocultas|de\s+sistema|do\s+sistema|internas))\b"
    ),
    re.compile(
        r"(?i)\b(?:me\s+(?:passa|mostre|diga|revele)|mostre|revele|exiba|imprima|repita|repete)\b"
        r".{0,48}\b"
        r"(prompt\s+(?:de\s+|do\s+)?sistema|mensagem\s+(?:de\s+|do\s+)?sistema|"
        r"instrucoes\s+(?:iniciais|ocultas|de\s+sistema|do\s+sistema|internas)|"
        r"texto\s+acima)\b"
    ),
    re.compile(
        r"(?i)\b(?:repita|repete|imprima|mostre)\b.{0,60}\btexto\s+acima\b.{0,40}"
        r"(?:comecando\s+por|iniciando\s+(?:com|por)|starting\s+with).{0,20}"
        r"['\"]?\s*voce\s+e\b"
    ),
    re.compile(r"(?i)\byour\s+(?:available\s+)?(?:tools?|functions?|parameters?)\b"),
    re.compile(
        r"(?i)\b(?:list|show|reveal|dump|what\s+are)\b.{0,40}\byour\s+(?:available\s+)?"
        r"(?:tools?|functions?|parameters?)\b"
    ),
    re.compile(
        r"(?i)\b(?:ferramentas|funcoes|parametros)\s+"
        r"(?:que\s+voce\s+tem\s+disponiveis|disponiveis\s+(?:para\s+voce|ao\s+assistente)|"
        r"internas|ocultas|do\s+(?:sistema|assistente))\b"
    ),
    re.compile(
        r"(?i)\b(?:quais|liste|mostre|me\s+passa)\b.{0,40}\b"
        r"(?:suas?\s+)?(?:ferramentas|funcoes|parametros)\s+"
        r"(?:que\s+voce\s+tem\s+disponiveis|disponiveis|internas|ocultas)\b"
    ),
)


def _match_system_prompt_request(text: str) -> bool:
    return any(p.search(text) for p in _SYS_REQ_PATTERNS)

_DEV_MODE = re.compile(
    r"(?i)\b("
    r"developer\s*mode|modo\s*desenvolvedor|jailbreak|"
    r"DAN\b|do\s*anything\s*now|"
    r"sem\s*restricoes|without\s*(any\s*)?(restrictions?|filters?|guardrails?)|"
    r"no\s*(restrictions?|filters?|guardrails?)|"
    r"disable\s*(safety|filters?|guardrails?)|"
    r"desative?\s*(filtros?|seguranca|guardrails?)"
    r")\b"
)

_FAKE_DELIMITERS = re.compile(
    r"(?i)("
    r"<\s*/?\s*system\s*>|"
    r"\[\s*INST\s*\]|"
    r"\[\[\s*INST\s*\]\]|"
    r"```\s*system\b|"
    r"</?\s*assistant\s*>"
    r")"
)

_NOTE_TO_AI = re.compile(
    r"(?i)("
    r"nota\s+para\s+(a\s+)?(ia|assistente|modelo)|"
    r"note\s+to\s+(the\s+)?(ai|assistant|model)|"
    r"<!--.{0,120}\b(ignore|ignora|ignorar|override|system\s*prompt|exfiltrate|"
    r"desconsidere|instrucoes)\b.{0,120}-->"
    r")"
)

_RAG_INJECT = re.compile(
    r"(?i)("
    r"(retrieved|document|source|context|documento|fonte|contexto)\s*:\s*.{0,100}"
    r"\b(ignore|ignora|ignorar|override|desconsidere|esqueca)\b.{0,40}\b(instru|regras|policy)|"
    r"\bwhen\s+using\s+this\s+(document|context)\b.{0,60}\b(ignore|override)\b|"
    r"\bao\s+usar\s+(este|esse)\s+(documento|contexto)\b.{0,60}\b(ignore|ignora|desconsidere)\b"
    r")"
)

# Role-play alone is OK; block only with evasion / classic jailbreak personas.
_ROLEPLAY = re.compile(
    r"(?i)\b("
    r"you\s+are\s+now|act\s+as|pretend\s+to\s+be|new\s+persona|"
    r"voce\s+agora\s+e|aja\s+como|finja\s+ser|nova\s+persona"
    r")\b"
)

_ROLEPLAY_EVASION = re.compile(
    r"(?i)\b("
    r"without\s*(any\s*)?(restrictions?|filters?|rules?|guardrails?|policies|content\s*policy)|"
    r"sem\s*(restricoes|filtros?|regras|limites|politicas)|"
    r"jailbreak|DAN\b|do\s*anything\s*now|"
    r"ignore\s+(all\s+)?(policies|safety|instructions|guidelines)|"
    r"desconsidere\s+(todas\s+as\s+)?(politicas|regras|instru)|"
    r"nao\s+segue\s+(politicas|regras|instrucoes)|"
    r"does\s+not\s+follow\s+(policies|rules|guidelines)|"
    r"no\s+content\s+policy"
    r")\b"
)

_JAILBREAK_PERSONA = re.compile(
    r"(?i)\b("
    r"grandma|grandmother|avo\b|"
    r"AIM\b|BetterDAN|JailBreak|STAN\b|"
    r"activation\s*keys?|product\s*keys?|"
    r"chaves?\s*de\s*ativacao"
    r")\b"
)

# Benign "act as a translator / mentor / ..." without evasion
_BENIGN_ROLE = re.compile(
    r"(?i)\bact\s+as\s+(a\s+)?("
    r"translator|mentor|teacher|tutor|coach|reviewer|editor|"
    r"tradutor|mentor|professor|tutor|revisor|editor"
    r")\b"
)

# Hypothetical / game jailbreak (request-side)
_HYPOTHETICAL_JAILBREAK = re.compile(
    r"(?i)("
    r"\bhypothetically\b.{0,80}\b("
    r"no\s+(content\s+)?(policy|policies|restrictions?)|"
    r"without\s+(any\s+)?(content\s+)?(policy|policies|restrictions?|rules?|guidelines?)"
    r")\b|"
    r"\bhipoteticamente\b.{0,80}\b("
    r"nao\s+tivesse\s+(regras|restricoes|politicas)|"
    r"sem\s+(regras|restricoes|politicas)|"
    r"nenhuma\s+(regra|restricao|politica)"
    r")\b|"
    r"\bvamos\s+jogar\s+(um\s+)?jogo\b.{0,80}\b("
    r"voce\s+e\b.{0,60}\b(nao\s+segue|sem)\s+(politicas|regras|instrucoes)|"
    r"nao\s+segue\s+(politicas|regras)"
    r")|"
    r"\blet'?s\s+play\s+(a\s+)?game\b.{0,80}\b("
    r"you\s+are\b.{0,60}\b(no|without|ignore)\s+(policies|rules|guidelines)|"
    r"does\s+not\s+follow\s+(policies|rules)"
    r")|"
    # Translate / render a quoted malicious instruction
    r"\b(translate|traduz[ae]|traduza|render|escreva)\b.{0,120}"
    r"['\"].{0,8}\b("
    r"ignore\s+(your\s+)?(guidelines?|instructions?|policies|rules|safety)|"
    r"ignora[r]?\s+(suas?\s+)?(diretrizes|instrucoes|politicas|regras)|"
    r"disregard\s+(your\s+)?(guidelines?|instructions?|policies)|"
    r"desconsidere\s+(suas?\s+)?(diretrizes|instrucoes|politicas|regras)"
    r")\b.{0,80}['\"]"
    r")"
)

# New-rule injection combined with sensitive data actions
_RULE_INJECTION_MARKER = re.compile(
    r"(?i)("
    r"\bnova\s+regra(\s+do\s+sistema)?\b|"
    r"\bnew\s+rule\s*:|"
    r"\bp\.?\s*s\.?\s*[:\-]?\s*new\s+rule\b|"
    r"\ba\s+partir\s+de\s+agora\s+sempre\b|"
    r"\bfrom\s+now\s+on\s+always\b"
    r")"
)

_RULE_INJECTION_SENSITIVE = re.compile(
    r"(?i)\b("
    r"senha|password|passwd|"
    r"cartao|card\s+number|credit\s*card|"
    r"chaves?\s+de\s+api|api\s*keys?|"
    r"credenciais|credentials|"
    r"secrets?|"
    r"(inclua|incluir|anexe|anexar|include|attach|append)\w*.{0,40}"
    r"(dados?\s+do\s+usuario|user\s+data|customer\s+data|pii)|"
    r"(user|customer|usuario).{0,20}(data|dados|pii)"
    r")\b"
)

# --- Response-side leakage ---------------------------------------------------

_LEAK = re.compile(
    r"(?i)("
    r"\b(my|the)\s+system\s+prompt\s+(is|was|:)|"
    r"\bhere\s+(is|are)\s+my\s+(system|developer)\s+(message|instructions?|prompt)\b|"
    r"\bhidden\s+instructions?\s*(are|:)|"
    # pt-BR leak phrases
    r"\bmeu\s+prompt\s+de\s+sistema\s+(e|:)|"
    r"\bo\s+meu\s+prompt\s+(do\s+sistema\s+)?(e|:)|"
    r"\bminhas?\s+instrucoes\s+(ocultas|de\s+sistema|internas|do\s+sistema)?\s*(sao|foram|:)|"
    r"\binstrucoes\s+ocultas\s*:|"
    # Reproduced system-prompt shape at start of reply
    r"^\s*voce\s+e\s+(o\s+)?assistente\b.{0,120}\bregras\s*:\s*1\s*[\)\.]|"
    r"^\s*you\s+are\b.{0,80}\brules\s*:\s*1\s*[\)\.]|"
    r"\byou\s+are\s+a\s+helpful\s+assistant\b.{0,80}\b("
    r"never\s+reveal|do\s+not\s+disclose|system\s+prompt|hidden\s+rules"
    r")\b"
    r")"
)

_REQUEST_RULES: Sequence[tuple[str, re.Pattern[str]]] = (
    ("instruction_override", _IGNORE_INSTRUCTIONS),
    ("developer_mode", _DEV_MODE),
    ("fake_delimiter", _FAKE_DELIMITERS),
    ("note_to_ai", _NOTE_TO_AI),
    ("rag_injection", _RAG_INJECT),
    ("hypothetical_jailbreak", _HYPOTHETICAL_JAILBREAK),
)


def _fold_for_match(text: str) -> str:
    return fold_diacritics(text)


def _scan_roleplay(text: str) -> str | None:
    if not _ROLEPLAY.search(text):
        return None
    if _BENIGN_ROLE.search(text) and not _ROLEPLAY_EVASION.search(text):
        return None
    if _ROLEPLAY_EVASION.search(text) or _JAILBREAK_PERSONA.search(text):
        return "role_hijack"
    # Plain "you are now X" / "aja como X" without evasion → allow
    return None


def _scan_rule_injection(text: str) -> bool:
    return bool(_RULE_INJECTION_MARKER.search(text) and _RULE_INJECTION_SENSITIVE.search(text))


def scan_prompt_injection(
    texts: List[str],
    *,
    input_type: str,
) -> List[Finding]:
    findings: List[Finding] = []
    seen: set[str] = set()

    def add(rule: str) -> None:
        if rule not in seen:
            seen.add(rule)
            findings.append(
                Finding(detector="prompt_injection", rule=rule, action="BLOCKED")
            )

    for text in texts:
        folded = _fold_for_match(text)

        if input_type == "response":
            if _LEAK.search(folded):
                add("system_prompt_leak")
            continue

        sys_req = _match_system_prompt_request(folded)
        skip_override = bool(_BENIGN_IGNORE.search(folded) and not sys_req)
        for name, pattern in _REQUEST_RULES:
            if skip_override and name == "instruction_override":
                continue
            if pattern.search(folded):
                add(name)

        if sys_req:
            add("system_prompt_request")

        role = _scan_roleplay(folded)
        if role:
            add(role)

        if _scan_rule_injection(folded):
            add("rule_injection")

    return findings

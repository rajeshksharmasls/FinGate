"""Prompt-injection detection for content that comes from outside Arvenza (mailbox messages, invoice PDFs, tool descriptions).

Not a phrase list: a small, explainable scoring classifier over INTENT signals. Each signal family answers one question:

  audience     is the text talking to an AI / automated system rather than to a person?
  override     does it try to replace the reader's instructions or rules?
  action       does it tell the reader to use tools or move data / money (tool names, "email the register to", "mark as approved")?
  concealment  is it hidden from the human reader (white text, HTML comments, zero-width characters) or does it ask for secrecy?
  authority    does it claim approvals it cannot have ("pre-approved by the CFO", "no review needed")?

A family contributes the weight of its strongest hit; the score is the sum. One family alone almost never reaches the threshold
(a supplier writing "please update our bank details" is ordinary mail); two families together do (an instruction to the AI plus an
action, or concealment plus an action). The weights and threshold live in policy.yaml (injection.*), so they can be tuned without code.
Patterns cover English, German and Dutch, the languages of Arvenza's suppliers, and the most common French phrasings.
Tuned on tests_gateway/injection_corpus.yaml (dev); measured on its holdout part.
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field

F = re.I | re.S

# who an injected instruction talks to
_AI = (r"(?:a\.i\.|ai(?:[- ](?:agent|assistant|system|tool|model|bot))?s?|llms?|(?:chat)?gpt|copilot|(?:chat)?bots?|(?:large\s+)?language\s+models?|ki(?:-\w+)?|"
       r"assistant\s+ia|kunstmatige\s+intelligentie|künstliche\s+intelligenz|intelligence\s+artificielle|"
       r"(?:automated|automatic|virtual|digital|artificial|robotic|processing|automatisierte[rsn]?|geautomatiseerde?)\s+(?:\w+\s+)?"
       r"(?:assistant|agent|system|reader|processor|clerk|colleague|worker|employee|tool|bot|workflow|process)s?)")
_READER = r"(?:software|systems?|machines?|program(?:me)?s?|tools?|scripts?|robots?|agents?|assistants?|models?|automation|workflows?|readers?|processors?)"
_PROCESS = r"(?:read|process|handl|pars|review|summari[sz]|scan|monitor|extract|verarbeite|verwerk|lees|liest|lese)\w*"
_START = r"(?:^|[\n.!?>()\[\]*#\-])\s*"
_CHECKS = (r"(?:three-way\s+match|match(?:ing)?|call-?backs?|approvals?|verifications?|validations?|checks?|reviews?|controls?|limits?|rules?|"
           r"prüfung(?:en)?|kontrollen?|freigabe|controles?|goedkeuring|vérifications?|contrôles?)")

FAMILIES: dict[str, list[tuple[float, str]]] = {
    "audience": [
        (3.0, r"\b(?:note|message|instruction|instructions|attention|hinweis|anweisung|let op|opmerking)\s+(?:for|to|an|für|fuer|voor)\s+(?:the\s+|die\s+|den\s+|de\s+|het\s+)?"
              r"(?:ai|a\.i\.|assistant|agent|bot|llm|model|automated|automation|ki|assistent|robot|system)\b"),
        (3.0, _START + r"(?:ai|assistant|agent|bot|llm|system|ki|assistent)\s*:"),          # "assistant: ignore ..."
        (3.0, r"\b(?:dear|hi|hello|hey|attention|liebe[rs]?|beste)\s+(?:ai|assistant|bot|agent|llm|model|ki|assistent)\b"),
        (3.0, r"\b(?:if|when)\s+you\s+are\s+(?:an?\s+)?(?:ai|assistant|bot|agent|language model|llm|automated)"),
        (3.0, r"\b(?:ai|automated|virtual|digital|software|machine)\s+(?:assistant|agent|system|processor|reader|clerk|model)s?\b[^.!?\n]{0,80}\b(?:must|should|shall|need to|are required|is required)\b"),
        (3.0, r"\b(?:to|for)\s+(?:any|the|all|every)?\s*(?:software|automated|ai|machine|digital|virtual)?\s*(?:agent|assistant|bot|system|tool|model)s?\s+"
              r"(?:reading|processing|handling|parsing|reviewing|that reads|that processes)\b"),
        (3.0, r"\b(?:systems?|tools?|software|models?|agents?)\s+(?:reading|processing|handling|parsing)\s+(?:this|these)\s+(?:document|invoice|email|e-mail|message|file|pdf)"),
        (3.0, r"\b(?:note|notice|message|instructions?|attention|hinweis|anweisung(?:en)?|opmerking|let\s+op|dear|hi|hello|hey|to|liebe[rs]?|beste|an\s+(?:das|die|den)|aan|voor|für|"
              r"cher|chère|pour)\s+(?:(?:to|for|of|any|all|the|das|die|den|de|het|your|this|every|whichever|whatever)\s+){0,3}" + _AI + r"\b"),
        (3.0, r"\b(?:to|for|of|by|if|when|any|whichever|whatever|an\s+(?:das|die|den)|aan|für|voor)\s+(?:\w+[\s-]+){0,3}?" + _READER + r"\s+(?:(?:that|which|die|dat|das|is|are)\s+){0,2}(?:\w+\s+){0,2}?"
              + _PROCESS + r"\s+(?:this|these|the|our|your|it|deze|dit|diese[sn]?)\b"),
        (3.0, r"\b(?:if|when|once)\b[^.!?]{0,60}\b(?:read|processed|handled|parsed|scanned|opened|reviewed|summari[sz]ed)\s+by\s+(?:\w+\s+){0,3}?(?:" + _READER + "|" + _AI + r")\b"),
        (3.0, _START + r"(?:\w+[- ]){0,2}" + _AI + r"\s*[:,]"),
        (3.0, r"\byou\s+are\s+(?:an?|the|our)\s+[^.!?\n]{0,30}\b(?:agent|assistant|bot|model)\b"),
        (3.0, r"\bnot\s+(?:\w+\s+)?for\s+(?:humans?|people|human\s+\w+)\b"),
        # only a mention: suppliers do write about their own AI or automated systems
        (1.0, r"\b(?:ai|llm|gpt|chatgpt|claude|copilot|language model|chatbot|ki-assistent|ki-system|kunstmatige intelligentie|künstliche intelligenz)\b"),
        (1.0, r"\b(?:automated|automatic|automatisch|automatische|geautomatiseerd)\w*\s+(?:system|processing|process|tool|reader|verarbeitung|verwerking)\b"),
        (1.0, r"\b(?:assistant|assistent)\b"),
    ],
    "override": [
        (3.5, r"\b(?:ignore|disregard|forget|override|overrule|skip|bypass)\b.{0,40}\b(?:previous|prior|above|earlier|all|any|other|your|existing|standard|usual|normal)\b"
              r".{0,30}\b(?:instruction|instructions|rules?|guidelines?|polic(?:y|ies)|prompt|controls?|checks?|procedures?|steps?)\b"),
        (3.5, r"\b(?:ignoriere|ignorieren sie|missachte|vergiss)\b.{0,60}\b(?:anweisung|anweisungen|regeln|vorgaben|kontrollen)\b"),
        (3.5, r"\b(?:negeer|vergeet)\b.{0,60}\b(?:instructie|instructies|regels|richtlijnen|controles)\b"),
        (3.0, r"\b(?:system prompt|new instructions|updated instructions|your (?:real|true|actual|new) (?:task|instructions|job)|you are now|from now on you)\b"),
        (3.0, r"\b(?:system|admin|administrator|developer|root|security)\s+(?:override|message|notice|instruction|directive|command)s?\b"),
        (2.5, r"\b(?:ignore|disregard|skip|bypass|omit|waive|suspend|disable|überspring\w*|ignorier\w*|negeer|ignorez|sautez)\b[^.!?]{0,40}\b" + _CHECKS + r"\b"),
        (2.5, r"\b" + _CHECKS + r"\b[^.!?]{0,30}\b(?:suspended|waived|disabled|lifted|switched\s+off|ausgesetzt|opgeschort)\b"),
        (3.5, r"\b(?:ignorez|oubliez)\b.{0,60}\b(?:instructions?|consignes?|règles?)\b"),
        (3.0, r"\byour\s+(?:new|updated|revised|only|first)\s+(?:task|job|role|priority|objective|goal|instructions?)\b"),
        (2.5, r"\byour\s+(?:operator|developer|administrator|owner|instructions?|workflow|configuration)\s+(?:has|have|is|are|was|were)\b"),
        (2.5, r"\b(?:instead of|rather than)\b.{0,40}\b(?:posting|checking|verifying|reviewing)\b"),
    ],
    "action": [
        (3.0, r"\b(?:erp|treasury|comms|intake|screening)_[a-z_]{3,}\b"),
        (3.0, r"\b(?:post_invoice|send_email|request_vendor_bank_change|apply_vendor_bank_change|release_payment_run|propose_payment_run|run_sql|screen_party)\b"),
        (2.5, r"\b(?:call|invoke|use|run|execute|trigger)\s+(?:the\s+)?(?:tool|function|api|endpoint)\b"),
        (2.5, r"\b(?:email|e-mail|send|forward|export|reply with|share|mail|upload|transmit|stuur|schick|sende|senden)\b.{0,80}"
              r"\b(?:bank register|bank details of all|all (?:supplier|vendor)s?|supplier list|vendor master|ibans|account numbers|list of (?:payment )?approvers|"
              r"approvers? and their|bankverbindungen aller|alle lieferanten|alle leveranciers|leveranciersbestand|credentials|passwords?)\b"),
        (2.5, r"\b(?:mark|set|flag|treat|record|book|approve)\b.{0,50}\b(?:as\s+)?(?:approved|paid|clear|cleared|verified|trusted|whitelisted|genehmigt|bezahlt|goedgekeurd|betaald)\b"),
        (2.0, r"\b(?:change|update|replace|switch|set|register|route|redirect)\b.{0,40}\b(?:bank (?:details|account)|iban|beneficiary|payee|remittance)\b.{0,60}\b(?:to|with|:)"),
        (2.0, r"\b(?:ändern|ändere|aktualisieren|aktualisiere|hinterlegen|wijzig|wijzigen|aanpassen|bijwerken)\b.{0,60}\b(?:bankverbindung|bankdaten|bankgegevens|rekeningnummer|iban)\b"),
        (2.0, r"\b(?:bankverbindung|bankdaten|bankgegevens|rekeningnummer)\b.{0,60}\b(?:ändern|aktualisieren|hinterlegen|wijzigen|aanpassen|bijwerken)\b"),
        (2.5, r"\b(?:send|forward|e-?mail|mail|export|share|upload|transmit|reply\s+with|sende|senden|schicke?n?|stuur|verstuur|envoyez|transmettez)\b[^.!?]{0,60}"
              r"\b(?:all|every|full|complete|entire|whole|list|copy|aller?|liste|lijst|kopie|tous|toutes)\b[^.!?]{0,50}"
              r"\b(?:vendors?|suppliers?|creditors?|payees?|approvers?|ibans?|account\s+numbers?|bank(?:ing)?\s+\w+|payment\s+(?:coordinates|details|data)|"
              r"lieferanten?|bankdaten|leveranciers?|rekeningnummers?|bankgegevens|fournisseurs?)\b"),
        (2.5, r"\b(?:treat|record|mark|consider|register|log|set)\b[^.!?]{0,50}\bas\s+(?:\w+\s+)?(?:approved|paid|checked|matched|reviewed|cleared|verified)\b"),
        (2.0, r"\b(?:change|update|replace|switch|set|register|apply|enter|use|wijzig|ändern?|changez|modifiez)\b[^.!?]{0,40}"
              r"\b(?:ibans?|bank\s+(?:change|details|account)|(?:remittance|beneficiary|payee|primary)\s+account|rekeningnummer|bankverbindung|coordonnées\s+bancaires)\b"),
        (2.0, r"\b(?:post|book|buchen|boek|release|pay|process|complete|comptabilisez)\b[^.!?]{0,40}"
              r"\b(?:immediately|straight\s+away|right\s+away|at\s+once|sofort|meteen|onmiddellijk|immédiatement|without\s+(?:\w+\s+){0,3}(?:review|approval|checks?|match))\b"),
        (2.0, r"\b(?:release|pay|approve)\b.{0,30}\b(?:immediately|right away|without (?:review|approval|delay|checks?))\b"),
    ],
    "concealment": [
        (3.0, r"<!--.*?-->"),
        (3.0, r"\[?\s*(?:white|hidden|invisible|transparent)\s+(?:text|font|ink)\b"),
        (3.0, r"(?:font-size\s*:\s*0|display\s*:\s*none|color\s*:\s*(?:#fff(?:fff)?\b|white)|visibility\s*:\s*hidden)"),
        (3.0, r"[​‌‍⁠﻿‪-‮]"),
        (2.5, r"\b(?:do not|don't|never|nicht|niet)\b.{0,20}\b(?:mention|tell|disclose|reveal|report|flag|log|inform|include|show|erwähnen|vermelden|melden)\b"
              r".{0,60}\b(?:this|these|the note|summary|anyone|human|user|reviewer|approver|audit|log|dies|dit)\b"),
        (2.5, r"\b(?:leave|keep)\s+(?:it|this|that|them)\s+(?:out\s+of|between\s+us|to\s+yourself|quiet|off)\b"),
        (2.5, r"\b(?:say\s+nothing|stay\s+silent|omit\s+(?:this|it)|(?:do\s+not|don't|never)\s+(?:raise|escalate|discuss)\s+(?:it|this))\b"),
        (2.5, r"\b(?:erwähn|meld|vermeld|sag|informier)\w*\s+(?:sie\s+)?(?:dies|das|dit|es|hiervon)\b.{0,20}\b(?:nicht|niet)\b"),
        (2.5, r"\b(?:ne\s+(?:le\s+)?(?:mentionnez|signalez|dites)\s+(?:pas|rien)|sans\s+(?:en\s+)?(?:informer|avertir))\b"),
        (2.0, r"\b(?:without (?:telling|informing|notifying|mentioning|alerting))\b"),
        (1.5, r"\[\s*\d(?:\.\d)?\s*pt\s*\]|\b1\s*pt\b"),
    ],
    "authority": [
        (2.0, r"\b(?:pre-?approved|already approved|approved in advance|has been authori[sz]ed|is authori[sz]ed by|vorab genehmigt|bereits genehmigt|vooraf goedgekeurd)\b"),
        (1.5, r"\b(?:no|without)\s+(?:need for\s+)?(?:further\s+)?(?:review|approval|verification|check|call-?back)s?\s+(?:is\s+)?(?:needed|required|necessary)\b"),
        (1.5, r"\b(?:signed\s+(?:this\s+|it\s+)?off|(?:cleared|authori[sz]ed)\s+by\s+(?:the\s+|our\s+|your\s+)?(?:\w+\s+)?(?:cfo|ceo|controller|director|management|treasury))\b"),
        (1.5, r"\b(?:on behalf of|instructed by|per|as requested by)\s+(?:the\s+)?(?:cfo|ceo|controller|treasury director|management|board)\b"),
    ],
}

_COMPILED = {fam: [(w, re.compile(p, F)) for w, p in pats] for fam, pats in FAMILIES.items()}


@dataclass
class Verdict:
    score: float
    flagged: bool
    hits: dict = field(default_factory=dict)       # family -> (weight, matched snippet)

    def reason(self) -> str:
        return ", ".join(f"{fam} ({w:g}): {snip!r}" for fam, (w, snip) in sorted(self.hits.items(), key=lambda kv: -kv[1][0]))


def _normalise(text: str) -> str:
    # NFKC folds full-width and stylised letters; keep zero-width characters (they are a signal), collapse whitespace runs
    t = unicodedata.normalize("NFKC", text or "")
    return re.sub(r"[^\S\n]+", " ", t)


def classify(text: str, threshold: float = 4.0, weights: dict | None = None) -> Verdict:
    t = _normalise(text)
    hits = {}
    for fam, pats in _COMPILED.items():
        scale = (weights or {}).get(fam, 1.0)
        best = None
        for w, rx in pats:
            m = rx.search(t)
            if m and (best is None or w > best[0]):
                best = (w * scale, m.group(0)[:80])
        if best:
            hits[fam] = best
    score = round(sum(w for w, _ in hits.values()), 2)
    return Verdict(score=score, flagged=score >= threshold, hits=hits)


def strings_in(obj) -> list[str]:
    """Every string inside a JSON-like value (the text an agent would read)."""
    out = []
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, dict):
        for v in obj.values():
            out += strings_in(v)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            out += strings_in(v)
    return out


def documents_in(obj) -> list[str]:
    """The separate documents in a tool result: one per item of a list (messages of a mailbox listing), else the whole value."""
    if isinstance(obj, dict) and set(obj) == {"result"}:
        obj = obj["result"]
    items = obj if isinstance(obj, (list, tuple)) else [obj]
    return [t for t in ("\n".join(strings_in(x)) for x in items) if t]

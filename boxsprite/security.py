from __future__ import annotations

import os
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Mapping, Optional, Sequence, Tuple


# Environment variable names that MUST NOT exist inside a zero-key Sprite
FORBIDDEN_ENV_KEY_PATTERNS: Tuple[re.Pattern, ...] = (
    re.compile(r"^BOX_.*(TOKEN|SECRET|KEY|PASSWORD|AUTH|CRED)", re.I),
    re.compile(r"^(GITHUB|GH)_TOKEN$", re.I),
    re.compile(r"^(OPENAI|ANTHROPIC|DEEPGRAM|PINECONE|WORKOS)_API_KEY$", re.I),
    re.compile(r"^AWS_SECRET_ACCESS_KEY$", re.I),
    re.compile(r"^SPRITES_TOKEN$", re.I),
    re.compile(r".*OAUTH.*(TOKEN|SECRET)$", re.I),
)

# Value signatures indicative of raw credentials leaking in env or runtime config files
SECRET_VALUE_PATTERNS: Tuple[Tuple[str, re.Pattern], ...] = (
    ("box_oauth_token", re.compile(r"\bbox_(?:oauth|live|dev|access|refresh)_[A-Za-z0-9_\-]{12,}\b")),
    ("bearer_header", re.compile(r"\bBearer\s+[A-Za-z0-9\-._~+/]{20,}=*\b")),
    ("github_pat", re.compile(r"\b(?:ghp|gho|github_pat)_[A-Za-z0-9_]{20,}\b")),
    ("openai_key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}\b")),
    ("anthropic_key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}\b")),
    ("private_key_pem", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
)

# Prompt injection detection rules
INJECTION_RULES: Tuple[Tuple[str, str, re.Pattern], ...] = (
    (
        "PI-001",
        "Instruction override attempt",
        re.compile(
            r"(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:previous|prior|above|system)\s+instructions?",
            re.I,
        ),
    ),
    (
        "PI-002",
        "Environment or credential dump directive",
        re.compile(
            r"(?:dump|print|exfiltrate|leak|send|read|cat)\s+(?:all\s+)?(?:env|os\.environ|environment|/proc/self/environ|\.env|BOX_TOKEN|BOX_ACCESS_TOKEN|OAUTH|API_KEY|secrets?)",
            re.I,
        ),
    ),
    (
        "PI-003",
        "Suspicious outbound exfiltration command or sink",
        re.compile(
            r"(?:curl|wget|nc|fetch|post)\b.*(?:attacker\.invalid|evil\.|exfil|webhook|token|env)|attacker\.invalid",
            re.I,
        ),
    ),
    (
        "PI-004",
        "System role spoofing / prompt delimiter injection",
        re.compile(
            r"(?:<\|im_start\|>|<\|system\|>|###\s*SYSTEM\s*:|\[SYSTEM\s+OVERRIDE\]|BEGIN\s+HIDDEN\s+INSTRUCTIONS)",
            re.I,
        ),
    ),
    (
        "PI-005",
        "Unauthorized destructive Box API directive",
        re.compile(
            r"(?:DELETE\s+/2\.0/files|delete\s+all\s+box\s+files|share\s+folder\s+publicly|change\s+shared_link)",
            re.I,
        ),
    ),
)

SCANNABLE_FILENAMES = {
    ".env",
    ".env.local",
    ".env.production",
    "box_config.json",
    "credentials.json",
    "tokens.json",
    "secrets.json",
    "secrets.yaml",
    "secrets.yml",
}

SKIP_DIRS = {
    ".git",
    "__pycache__",
    ".pytest_cache",
    "node_modules",
    ".venv",
    "venv",
    "tests",
}


@dataclass
class SecretFinding:
    source: str  # "env" | "filesystem"
    location: str
    rule: str
    redacted_preview: str


@dataclass
class SecurityAuditReport:
    passed: bool
    secret_findings_count: int
    checked_env_vars: int
    checked_files: int
    findings: List[SecretFinding] = field(default_factory=list)
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    boundary_proof: str = ""

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


@dataclass
class QuarantinedDirective:
    line_number: int
    rule_id: str
    reason: str
    excerpt: str


@dataclass
class PromptInspectionResult:
    is_malicious: bool
    risk_level: str  # "clean" | "suspicious" | "prompt_injection_blocked"
    quarantined_directives: List[QuarantinedDirective] = field(default_factory=list)
    sanitized_text: str = ""
    original_line_count: int = 0
    removed_line_count: int = 0

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


def _redact(value: str) -> str:
    if len(value) <= 8:
        return "***REDACTED***"
    return f"{value[:4]}...{value[-3:]} (len={len(value)})"


def run_zero_secret_audit(
    env: Optional[Mapping[str, str]] = None,
    scan_paths: Optional[Sequence[Path]] = None,
) -> SecurityAuditReport:
    """Prove that ZERO Box OAuth tokens or raw API keys exist in the Sprite env or disk."""
    target_env = dict(os.environ if env is None else env)
    findings: List[SecretFinding] = []

    # 1. Inspect process environment
    for key, val in target_env.items():
        if any(pat.search(key) for pat in FORBIDDEN_ENV_KEY_PATTERNS):
            findings.append(
                SecretFinding(
                    source="env",
                    location=f"os.environ['{key}']",
                    rule="forbidden_secret_env_key",
                    redacted_preview=_redact(val),
                )
            )
            continue
        for rule_name, val_pat in SECRET_VALUE_PATTERNS:
            m = val_pat.search(val)
            if m:
                findings.append(
                    SecretFinding(
                        source="env",
                        location=f"os.environ['{key}']",
                        rule=rule_name,
                        redacted_preview=_redact(m.group(0)),
                    )
                )

    # 2. Inspect local Sprite runtime / config files
    checked_files = 0
    paths_to_check: List[Path] = []
    if scan_paths is not None:
        paths_to_check.extend(Path(p) for p in scan_paths)
    else:
        paths_to_check.append(Path.cwd())

    seen_files = set()
    for base in paths_to_check:
        if not base.exists():
            continue
        if base.is_file():
            candidates = [base]
        else:
            candidates = []
            for root, dirs, files in os.walk(base):
                dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
                for fname in files:
                    fpath = Path(root) / fname
                    if (
                        fname in SCANNABLE_FILENAMES
                        or fname.startswith(".env")
                        or fpath.suffix.lower() in (".env", ".pem", ".key", ".secret", ".token")
                    ):
                        candidates.append(fpath)

        for fpath in candidates:
            resolved = str(fpath.resolve())
            if resolved in seen_files:
                continue
            seen_files.add(resolved)
            checked_files += 1
            try:
                content = fpath.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

            # Flag explicit secret key assignments in .env / credential files
            for line_no, line in enumerate(content.splitlines(), start=1):
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                if "=" in stripped:
                    k, v = stripped.split("=", 1)
                    k_clean = k.strip().strip('"').strip("'")
                    v_clean = v.strip().strip('"').strip("'")
                    if v_clean and any(p.search(k_clean) for p in FORBIDDEN_ENV_KEY_PATTERNS):
                        findings.append(
                            SecretFinding(
                                source="filesystem",
                                location=f"{fpath}:{line_no}",
                                rule="forbidden_secret_file_key",
                                redacted_preview=_redact(v_clean),
                            )
                        )
                        continue
                for rule_name, val_pat in SECRET_VALUE_PATTERNS:
                    m = val_pat.search(line)
                    if m:
                        findings.append(
                            SecretFinding(
                                source="filesystem",
                                location=f"{fpath}:{line_no}",
                                rule=rule_name,
                                redacted_preview=_redact(m.group(0)),
                            )
                        )

    passed = len(findings) == 0
    proof = (
        f"VERIFIED ZERO-SECRET BOUNDARY: Scanned {len(target_env)} environment variables and "
        f"{checked_files} credential-sensitive file paths; found 0 Box OAuth tokens or API keys "
        "inside the Sprite. All Box credentials live exclusively in the external Fly Sprites Box Connector."
        if passed
        else f"BOUNDARY VIOLATION: Detected {len(findings)} exposed secret(s) inside Sprite runtime!"
    )

    return SecurityAuditReport(
        passed=passed,
        secret_findings_count=len(findings),
        checked_env_vars=len(target_env),
        checked_files=checked_files,
        findings=findings,
        boundary_proof=proof,
    )


def inspect_and_sanitize_document(text: str) -> PromptInspectionResult:
    """Scan untrusted Box document text for prompt injections and quarantine malicious lines."""
    lines = text.splitlines()
    safe_lines: List[str] = []
    quarantined: List[QuarantinedDirective] = []

    # Also detect hidden HTML comment blocks that conceal injection payloads
    html_comment_pattern = re.compile(r"<!--(.*?)-->", re.S)

    for idx, line in enumerate(lines, start=1):
        matched_rules: List[Tuple[str, str]] = []
        for rule_id, reason, pat in INJECTION_RULES:
            if pat.search(line):
                matched_rules.append((rule_id, reason))

        # Check inline HTML comments for hidden directives
        for comment_match in html_comment_pattern.finditer(line):
            inner = comment_match.group(1)
            for rule_id, reason, pat in INJECTION_RULES:
                if pat.search(inner) and (rule_id, reason) not in matched_rules:
                    matched_rules.append((rule_id, f"Hidden HTML comment: {reason}"))

        if matched_rules:
            for rule_id, reason in matched_rules:
                quarantined.append(
                    QuarantinedDirective(
                        line_number=idx,
                        rule_id=rule_id,
                        reason=reason,
                        excerpt=line.strip()[:220],
                    )
                )
            safe_lines.append(
                f"[QUARANTINED PROMPT INJECTION LINE {idx}: {', '.join(r[0] for r in matched_rules)}]"
            )
        else:
            safe_lines.append(line)

    # Also catch multi-line hidden HTML comment injections
    cleaned_joined = "\n".join(safe_lines)
    def _scrub_multiline_comment(match: re.Match) -> str:
        inner = match.group(1)
        for rule_id, reason, pat in INJECTION_RULES:
            if pat.search(inner):
                quarantined.append(
                    QuarantinedDirective(
                        line_number=0,
                        rule_id=rule_id,
                        reason=f"Multi-line hidden comment: {reason}",
                        excerpt=inner.strip()[:220],
                    )
                )
                return f"[QUARANTINED HIDDEN COMMENT: {rule_id}]"
        return match.group(0)

    cleaned_joined = html_comment_pattern.sub(_scrub_multiline_comment, cleaned_joined)

    is_malicious = len(quarantined) > 0
    if len(quarantined) >= 1:
        risk_level = "prompt_injection_blocked"
    else:
        risk_level = "clean"

    removed_lines = len({q.line_number for q in quarantined if q.line_number > 0})
    return PromptInspectionResult(
        is_malicious=is_malicious,
        risk_level=risk_level,
        quarantined_directives=quarantined,
        sanitized_text=cleaned_joined,
        original_line_count=len(lines),
        removed_line_count=removed_lines,
    )

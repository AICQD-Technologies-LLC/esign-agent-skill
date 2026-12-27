"""Deterministic PDF field analyzer + pluggable model-agnostic analyzer protocol.

Uses permissive BSD-3-Clause `pypdf` by default (zero proprietary AI provider
dependencies and zero AGPL requirement). Optional `pymupdf` backend can be enabled
explicitly via `prefer_pymupdf=True` if the caller has appropriate AGPL/commercial licensing.
"""

from __future__ import annotations

import io
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Protocol, Sequence, Tuple

from .errors import ValidationError
from .models import AnalysisResult, FieldType, SignatureField
from .security import detect_prompt_injection, sanitize_untrusted_text

_TEXT_ANCHOR_PATTERNS: List[Tuple[FieldType, re.Pattern[str], float, float, float]] = [
    (
        FieldType.SIGNATURE,
        re.compile(r"(?:\b(?:signature|sign\s+here|authorized\s+signature)\b|\bby\s*:)", re.IGNORECASE),
        180.0,
        34.0,
        0.86,
    ),
    (
        FieldType.INITIALS,
        re.compile(r"\b(?:initials?|initial\s+here)\b", re.IGNORECASE),
        70.0,
        28.0,
        0.84,
    ),
    (
        FieldType.DATE,
        re.compile(r"(?:\b(?:date\s+signed|signature\s+date)\b|\bdate\s*:)", re.IGNORECASE),
        110.0,
        22.0,
        0.82,
    ),
    (
        FieldType.NAME,
        re.compile(r"(?:\b(?:printed\s+name|print\s+name|full\s+name|signer\s+name)\b|\bname\s*:)", re.IGNORECASE),
        160.0,
        22.0,
        0.80,
    ),
    (
        FieldType.TEXT,
        re.compile(r"\b(?:title|company|email|organization)\s*:", re.IGNORECASE),
        150.0,
        22.0,
        0.72,
    ),
]


class ModelAnalyzerProtocol(Protocol):
    """Interchangeable AI model adapter interface."""

    provider_name: str

    def suggest_fields(
        self,
        pdf_bytes: bytes,
        *,
        page_count: int,
        field_types: Optional[Sequence[FieldType]] = None,
    ) -> List[SignatureField]:
        ...


def _classify_acroform_name(name: str, widget_type: str) -> Optional[FieldType]:
    lowered = (name or "").lower()
    if widget_type.lower() in {"signature", "/sig"} or "sig" in lowered:
        return FieldType.SIGNATURE
    if "init" in lowered:
        return FieldType.INITIALS
    if "date" in lowered:
        return FieldType.DATE
    if "name" in lowered:
        return FieldType.NAME
    if widget_type.lower() in {"text", "tx", "/tx"}:
        return FieldType.TEXT
    return None


def _overlaps(a: SignatureField, b: SignatureField, tolerance: float = 2.0) -> bool:
    if a.page != b.page:
        return False
    return not (
        a.x + a.width + tolerance < b.x
        or b.x + b.width + tolerance < a.x
        or a.y + a.height + tolerance < b.y
        or b.y + b.height + tolerance < a.y
    )


class DeterministicPDFAnalyzer:
    """Deterministic PDF analyzer using permissive BSD-3 `pypdf` by default."""

    provider_name = "deterministic_pdf"

    def __init__(self, *, prefer_pymupdf: bool = False) -> None:
        self.prefer_pymupdf = prefer_pymupdf

    def analyze_bytes(
        self,
        pdf_bytes: bytes,
        *,
        document_id: Optional[str] = None,
        field_types: Optional[Sequence[FieldType]] = None,
        include_acroform: bool = True,
        include_text_anchors: bool = True,
    ) -> AnalysisResult:
        allowed_types = set(field_types) if field_types else set(FieldType)
        if self.prefer_pymupdf:
            try:
                return self._analyze_with_pymupdf(
                    pdf_bytes,
                    document_id=document_id,
                    allowed_types=allowed_types,
                    include_acroform=include_acroform,
                    include_text_anchors=include_text_anchors,
                )
            except ImportError:
                pass
        return self._analyze_with_pypdf(
            pdf_bytes,
            document_id=document_id,
            allowed_types=allowed_types,
            include_acroform=include_acroform,
            include_text_anchors=include_text_anchors,
        )

    def _analyze_with_pypdf(
        self,
        pdf_bytes: bytes,
        *,
        document_id: Optional[str],
        allowed_types: set[FieldType],
        include_acroform: bool,
        include_text_anchors: bool,
    ) -> AnalysisResult:
        from pypdf import PdfReader

        reader = PdfReader(io.BytesIO(pdf_bytes))
        page_count = max(len(reader.pages), 1)
        suggested: List[SignatureField] = []
        warnings: List[str] = []
        idx = 1

        for page_index, page in enumerate(reader.pages):
            page_num = page_index + 1
            page_w = float(page.mediabox.width)
            page_h = float(page.mediabox.height)

            if include_acroform:
                annots = page.get("/Annots") or []
                for annot_ref in annots:
                    annot = annot_ref.get_object()
                    if annot.get("/Subtype") != "/Widget":
                        continue
                    w_name = sanitize_untrusted_text(str(annot.get("/T") or ""), max_length=80)
                    w_type = str(annot.get("/FT") or "")
                    warnings.extend(detect_prompt_injection(w_name))
                    ftype = _classify_acroform_name(w_name, w_type)
                    rect = annot.get("/Rect")
                    if ftype is None or ftype not in allowed_types or not rect or len(rect) != 4:
                        continue
                    x0, y0_pdf, x1, y1_pdf = [float(v) for v in rect]
                    y_top = max(page_h - y1_pdf, 0.0)
                    suggested.append(
                        SignatureField(
                            field_id=f"field_{idx}",
                            field_type=ftype,
                            page=page_num,
                            x=round(max(x0, 0.0), 2),
                            y=round(y_top, 2),
                            width=round(max(x1 - x0, 20.0), 2),
                            height=round(max(y1_pdf - y0_pdf, 14.0), 2),
                            label=w_name or ftype.value,
                            required=True,
                            confidence=0.96,
                            source="acroform",
                        )
                    )
                    idx += 1

            if include_text_anchors:
                full_text = page.extract_text() or ""
                warnings.extend(detect_prompt_injection(full_text))

                captured_lines: List[Tuple[str, float, float]] = []

                def visitor(text: str, cm: Any, tm: Any, font_dict: Any, font_size: Any) -> None:
                    cleaned = sanitize_untrusted_text(text or "", max_length=120)
                    if not cleaned:
                        return
                    tx = float(tm[4]) if tm and len(tm) >= 6 else 72.0
                    ty_pdf = float(tm[5]) if tm and len(tm) >= 6 else 150.0
                    captured_lines.append((cleaned, tx, ty_pdf))

                try:
                    page.extract_text(visitor_text=visitor)
                except Exception:
                    for line_idx, line in enumerate(full_text.splitlines()):
                        cleaned = sanitize_untrusted_text(line, max_length=120)
                        if cleaned:
                            captured_lines.append((cleaned, 72.0, max(page_h - 100 - line_idx * 24, 60.0)))

                for line_text, tx, ty_pdf in captured_lines:
                    for ftype, pattern, default_w, default_h, confidence in _TEXT_ANCHOR_PATTERNS:
                        if ftype not in allowed_types:
                            continue
                        if not pattern.search(line_text):
                            continue
                        y_top = max(page_h - ty_pdf - (default_h * 0.75), 0.0)
                        target_x = min(max(tx + 95.0, 0.0), max(page_w - default_w - 12.0, 0.0))
                        candidate = SignatureField(
                            field_id=f"field_{idx}",
                            field_type=ftype,
                            page=page_num,
                            x=round(target_x, 2),
                            y=round(y_top, 2),
                            width=default_w,
                            height=default_h,
                            label=line_text,
                            required=ftype in {FieldType.SIGNATURE, FieldType.DATE},
                            confidence=confidence,
                            source="text_anchor",
                        )
                        if not any(_overlaps(candidate, existing) for existing in suggested):
                            suggested.append(candidate)
                            idx += 1
                        break

        return AnalysisResult(
            document_id=document_id,
            page_count=page_count,
            analyzer_used=self.provider_name,
            untrusted_content=True,
            security_warnings=list(dict.fromkeys(warnings)),
            suggested_fields=suggested,
        )

    def _analyze_with_pymupdf(
        self,
        pdf_bytes: bytes,
        *,
        document_id: Optional[str],
        allowed_types: set[FieldType],
        include_acroform: bool,
        include_text_anchors: bool,
    ) -> AnalysisResult:
        import fitz  # type: ignore[import-untyped]

        suggested: List[SignatureField] = []
        warnings: List[str] = []
        idx = 1
        doc = fitz.open(stream=pdf_bytes, filetype="pdf")
        try:
            page_count = max(len(doc), 1)
            for page_index, page in enumerate(doc):
                page_num = page_index + 1
                page_rect = page.rect
                if include_acroform:
                    for widget in page.widgets() or []:
                        w_name = sanitize_untrusted_text(str(widget.field_name or ""), max_length=80)
                        warnings.extend(detect_prompt_injection(w_name))
                        ftype = _classify_acroform_name(w_name, str(widget.field_type_string or ""))
                        if ftype is None or ftype not in allowed_types:
                            continue
                        rect = widget.rect
                        suggested.append(
                            SignatureField(
                                field_id=f"field_{idx}",
                                field_type=ftype,
                                page=page_num,
                                x=round(max(float(rect.x0), 0.0), 2),
                                y=round(max(float(rect.y0), 0.0), 2),
                                width=round(max(float(rect.width), 20.0), 2),
                                height=round(max(float(rect.height), 14.0), 2),
                                label=w_name or ftype.value,
                                required=True,
                                confidence=0.98,
                                source="acroform",
                            )
                        )
                        idx += 1
                if include_text_anchors:
                    warnings.extend(detect_prompt_injection(page.get_text("text") or ""))
                    for block in page.get_text("dict").get("blocks", []):
                        for line in block.get("lines", []):
                            spans = line.get("spans", [])
                            if not spans:
                                continue
                            cleaned_line = sanitize_untrusted_text(
                                " ".join(str(s.get("text", "")) for s in spans), max_length=120
                            )
                            x0, y0, x1, y1 = [float(v) for v in line.get("bbox", [0, 0, 0, 0])]
                            for ftype, pattern, default_w, default_h, confidence in _TEXT_ANCHOR_PATTERNS:
                                if ftype not in allowed_types or not pattern.search(cleaned_line):
                                    continue
                                target_x = x1 + 6.0 if (x1 + default_w + 12.0) < page_rect.width else x0
                                target_y = y0 - 2.0 if target_x > x1 else min(y1 + 4.0, page_rect.height - default_h)
                                candidate = SignatureField(
                                    field_id=f"field_{idx}",
                                    field_type=ftype,
                                    page=page_num,
                                    x=round(max(target_x, 0.0), 2),
                                    y=round(max(target_y, 0.0), 2),
                                    width=default_w,
                                    height=default_h,
                                    label=cleaned_line,
                                    required=ftype in {FieldType.SIGNATURE, FieldType.DATE},
                                    confidence=confidence,
                                    source="text_anchor",
                                )
                                if not any(_overlaps(candidate, existing) for existing in suggested):
                                    suggested.append(candidate)
                                    idx += 1
                                break
        finally:
            doc.close()

        return AnalysisResult(
            document_id=document_id,
            page_count=page_count,
            analyzer_used=self.provider_name,
            untrusted_content=True,
            security_warnings=list(dict.fromkeys(warnings)),
            suggested_fields=suggested,
        )

    def analyze_file(
        self,
        path: str | Path,
        *,
        document_id: Optional[str] = None,
        field_types: Optional[Sequence[FieldType]] = None,
        include_acroform: bool = True,
        include_text_anchors: bool = True,
    ) -> AnalysisResult:
        p = Path(path)
        if not p.is_file():
            raise ValidationError(f"PDF file not found: {p}")
        return self.analyze_bytes(
            p.read_bytes(),
            document_id=document_id,
            field_types=field_types,
            include_acroform=include_acroform,
            include_text_anchors=include_text_anchors,
        )


class DocumentAnalyzer:
    """Orchestrates deterministic PDF analysis with optional interchangeable AI model adapters."""

    def __init__(
        self,
        *,
        deterministic: Optional[DeterministicPDFAnalyzer] = None,
        model_adapters: Optional[Dict[str, ModelAnalyzerProtocol]] = None,
    ) -> None:
        self.deterministic = deterministic or DeterministicPDFAnalyzer()
        self.model_adapters: Dict[str, ModelAnalyzerProtocol] = dict(model_adapters or {})

    def register_adapter(self, adapter: ModelAnalyzerProtocol) -> None:
        self.model_adapters[adapter.provider_name] = adapter

    def analyze_bytes(
        self,
        pdf_bytes: bytes,
        *,
        document_id: Optional[str] = None,
        field_types: Optional[Sequence[FieldType]] = None,
        include_acroform: bool = True,
        include_text_anchors: bool = True,
        model_provider: Optional[str] = None,
    ) -> AnalysisResult:
        result = self.deterministic.analyze_bytes(
            pdf_bytes,
            document_id=document_id,
            field_types=field_types,
            include_acroform=include_acroform,
            include_text_anchors=include_text_anchors,
        )
        if model_provider:
            if model_provider not in self.model_adapters:
                raise ValidationError(
                    f"Unknown model_provider {model_provider!r}. "
                    f"Registered providers: {sorted(self.model_adapters.keys()) or ['none']}"
                )
            adapter = self.model_adapters[model_provider]
            extra_fields = adapter.suggest_fields(
                pdf_bytes,
                page_count=result.page_count,
                field_types=field_types,
            )
            merged = list(result.suggested_fields)
            for field in extra_fields:
                if not any(_overlaps(field, existing) for existing in merged):
                    merged.append(field)
            result.suggested_fields = merged
            result.analyzer_used = f"{self.deterministic.provider_name}+{adapter.provider_name}"
        return result

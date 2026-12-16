"""Per-vulnerability-category spec: the one place a category's constants live.

Stage A (authoring + admission) and Stage B (planning + plan admission) used to
hardcode SQL injection everywhere - the scope token, the canonical tactic
identity, the required capabilities, the WSTG reference, the author/planner
prompts, and the category-specific gates. `CategorySpec` lifts all of that into a
single frozen record, and the registry below maps a `VulnerabilityCategory` to
its spec. Adding a new category (XSS, SSTI, ...) means registering one more spec,
not editing the gate code.

The category-specific *behaviour* (the safety gate, the plan-shape gate, the
per-capability argument builder, and the two prompt bodies) is carried as plain
callables, injected at registration time from the modules where they naturally
live. That keeps this module a dependency-free leaf: it imports nothing from
Stage A or Stage B, so those packages can import it without a cycle.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from ..domain.analysis_models import VulnerabilityCategory


class UnsupportedCategoryError(Exception):
    """Raised when no `CategorySpec` is registered for a vulnerability category."""

    def __init__(self, category: VulnerabilityCategory) -> None:
        super().__init__(f"no tactic-planning CategorySpec registered for {category.value}")
        self.category = category


@dataclass(frozen=True)
class CategorySpec:
    """Everything Stage A/B needs to plan one vulnerability category."""

    # --- identity -----------------------------------------------------------
    category: VulnerabilityCategory
    scope_token: str  # the literal `scope.vulnerability` an admitted tactic must carry
    canonical_tactic_id: str
    canonical_tactic_name: str

    # --- capabilities (this category's subset of the global registry) -------
    required_capabilities: tuple[str, ...]
    optional_capabilities: tuple[str, ...]
    detection_capability_id: str

    # --- WSTG provenance ----------------------------------------------------
    wstg_bare_id: str
    wstg_versioned_id: str
    required_wstg_reference: str
    wstg_doc_path: str

    # --- coordinator / prompts ---------------------------------------------
    not_authorized_code: str  # e.g. "E_SQLI_NOT_AUTHORIZED"
    author_prompt_version: str
    planner_prompt_version: str
    author_system_prompt: str
    planner_system_prompt: str

    # --- category-specific behaviour (injected at registration) ------------
    #: Stage A safety admission gate: (document, safety_policy) -> violations.
    safety_gate: Callable[..., list[str]]
    #: Stage B plan shape/technique gate: (plan, context) -> violations.
    plan_shape_gate: Callable[..., list[str]]
    #: per-detection-capability argument builder: (draft_case, context) -> dict.
    capability_arguments: Callable[..., dict]
    #: StrandsTacticAuthor user-prompt body: (snapshot, policy) -> list[str].
    author_prompt_body: Callable[..., list[str]]
    #: StrandsPlanner user-prompt body: (context) -> list[str].
    planner_prompt_body: Callable[..., list[str]]

    # --- SAFE_HTTP_VERIFY categories (CRLF / CODE / SSTI / NoSQL) -----------
    #: The single-step verification mode this category drives, as a
    #: `SafeHttpVerifyMode` string value. Set only for SAFE_HTTP_VERIFY
    #: categories; None for SQLi/XSS, whose detection is tool-managed. Code (not
    #: a model) reads it to supply the deterministic verify_mode and probe
    #: payloads, and the confirmation gate relaxes its SQLi-shaped
    #: observation/control requirement for these single-step verifications.
    detection_verify_mode: str | None = None

    @property
    def capability_set(self) -> tuple[str, ...]:
        """The capability ids this category fingerprints over (deduped, stable).

        Always includes HTTP_REQUEST (the shared baseline), then the required and
        optional capabilities. The fingerprint hashes a sorted view, so order
        here is only for readability.
        """
        ordered: dict[str, None] = {}
        for cap in ("HTTP_REQUEST", *self.required_capabilities, *self.optional_capabilities):
            ordered[cap] = None
        return tuple(ordered)


_REGISTRY: dict[VulnerabilityCategory, CategorySpec] = {}


def register_spec(spec: CategorySpec) -> None:
    """Register (or replace) the spec for a category."""
    _REGISTRY[spec.category] = spec


def _ensure_registered() -> None:
    """Populate the registry on first use (import for side effects)."""
    if not _REGISTRY:
        from . import register  # noqa: F401  (registers the built-in specs)


def spec_for(category: VulnerabilityCategory) -> CategorySpec:
    """Return the spec for a category, or raise `UnsupportedCategoryError`."""
    _ensure_registered()
    try:
        return _REGISTRY[category]
    except KeyError as exc:
        raise UnsupportedCategoryError(category) from exc


def supported_categories() -> frozenset[VulnerabilityCategory]:
    """The categories Stage A/B can currently plan."""
    _ensure_registered()
    return frozenset(_REGISTRY)


def spec_for_scope_token(scope_token: str) -> CategorySpec | None:
    """Find the spec whose admitted tactic carries this `scope.vulnerability`."""
    _ensure_registered()
    for spec in _REGISTRY.values():
        if spec.scope_token == scope_token:
            return spec
    return None


__all__ = [
    "CategorySpec",
    "UnsupportedCategoryError",
    "register_spec",
    "spec_for",
    "spec_for_scope_token",
    "supported_categories",
]


# A tiny alias so annotations elsewhere can stay loose without importing Any.
Hook = Callable[..., Any]

from difflib import unified_diff

from remediation_platform.models import FileChange, RemediationProposal, RenderedPatch


def render_change(change: FileChange) -> RenderedPatch:
    lines = list(
        unified_diff(
            [f"{change.original}\n"],
            [f"{change.replacement}\n"],
            fromfile=f"a/{change.path}",
            tofile=f"b/{change.path}",
            lineterm="",
        )
    )
    diff = "\n".join(lines)
    changed_lines = sum(
        1
        for line in lines
        if (line.startswith("+") or line.startswith("-")) and not line.startswith(("+++", "---"))
    )
    return RenderedPatch(path=change.path, diff=diff, changed_lines=changed_lines)


def render_proposal(proposal: RemediationProposal) -> list[RenderedPatch]:
    return [render_change(change) for change in proposal.changes]


__all__ = ["render_proposal"]

import re

ZERO_WIDTH = re.compile(r"[\u200b-\u200f\u2060\ufeff]")
CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")


def clean(text: str, limit: int = 6000) -> str:
    """Strip zero-width/control chars, prevent fence escape, and truncate untrusted text."""
    text = ZERO_WIDTH.sub("", text)
    text = CONTROL.sub("", text)
    text = text.replace("</untrusted_email>", "[tag-removed]")
    return text[:limit]

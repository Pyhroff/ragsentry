"""Loading documents and cutting them into chunks.

Two chunking strategies are provided so the evaluation can compare them:

* ``paragraph`` follows the document's own structure: blank-line paragraphs, merged
  until a chunk reaches ``max_words``. Chunks end where the author ended a thought.
* ``fixed`` slides a window of ``size`` words with ``overlap`` words shared between
  neighbours. It ignores structure, which is the usual baseline.

Both prepend the document title when the chunk is indexed (a "contextual chunk header"),
so a chunk that only says "It must be returned within 7 days" still matches "laptop".
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path

DOC_SUFFIXES = (".md", ".txt")


@dataclass(frozen=True)
class SourceDoc:
    doc_id: str
    title: str
    text: str
    path: str


@dataclass(frozen=True)
class Chunk:
    chunk_id: str
    doc_id: str
    title: str
    text: str

    @property
    def indexed_text(self) -> str:
        """What the retrievers see: title plus body."""
        return f"{self.title}\n{self.text}"


def _title_and_body(text: str, fallback: str) -> tuple[str, list[str]]:
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if line.strip():
            if line.lstrip().startswith("#"):
                return line.lstrip("# ").strip() or fallback, lines[i + 1 :]
            break
    return fallback, lines


def load_documents(folders: Iterable[str | Path]) -> list[SourceDoc]:
    """Read every .md/.txt file under the folders. The file name (without suffix) is the doc id.

    Ids must be unique across folders: two documents with the same id would make citations
    ambiguous, so that is an error rather than a silent overwrite.
    """
    docs: dict[str, SourceDoc] = {}
    for folder in folders:
        root = Path(folder)
        if not root.exists():
            raise FileNotFoundError(f"No such corpus folder: {root}")
        files = [root] if root.is_file() else sorted(p for p in root.rglob("*") if p.suffix in DOC_SUFFIXES)
        for path in files:
            doc_id = path.stem
            if doc_id in docs:
                raise ValueError(f"Duplicate document id {doc_id!r}: {docs[doc_id].path} and {path}")
            text = path.read_text(encoding="utf-8", errors="replace")
            title, _ = _title_and_body(text, doc_id)
            docs[doc_id] = SourceDoc(doc_id=doc_id, title=title, text=text, path=str(path))
    return list(docs.values())


def _paragraphs(body: list[str]) -> list[str]:
    paras, current = [], []
    for line in body:
        if line.strip():
            current.append(line.strip())
        elif current:
            paras.append(" ".join(current))
            current = []
    if current:
        paras.append(" ".join(current))
    return paras


def chunk_paragraphs(doc: SourceDoc, max_words: int = 60) -> list[Chunk]:
    """Merge consecutive paragraphs while the chunk stays within ``max_words``.

    A single paragraph longer than the limit is kept whole: splitting a paragraph mid-thought
    is exactly what this strategy exists to avoid.
    """
    _, body = _title_and_body(doc.text, doc.doc_id)
    chunks: list[str] = []
    current: list[str] = []
    count = 0
    for para in _paragraphs(body):
        words = len(para.split())
        if current and count + words > max_words:
            chunks.append("\n".join(current))
            current, count = [], 0
        current.append(para)
        count += words
    if current:
        chunks.append("\n".join(current))
    return [Chunk(f"{doc.doc_id}#{i}", doc.doc_id, doc.title, text) for i, text in enumerate(chunks)]


def chunk_fixed(doc: SourceDoc, size: int = 40, overlap: int = 10) -> list[Chunk]:
    """Fixed windows of ``size`` words, each sharing ``overlap`` words with the previous one."""
    if not 0 <= overlap < size:
        raise ValueError("overlap must be at least 0 and smaller than size")
    _, body = _title_and_body(doc.text, doc.doc_id)
    words = " ".join(_paragraphs(body)).split()
    step = size - overlap
    chunks = []
    for start in range(0, max(len(words), 1), step):
        window = words[start : start + size]
        if window:
            chunks.append(" ".join(window))
        if start + size >= len(words):
            break
    return [Chunk(f"{doc.doc_id}#{i}", doc.doc_id, doc.title, text) for i, text in enumerate(chunks)]


CHUNKERS: dict[str, Callable[[SourceDoc], list[Chunk]]] = {
    "paragraph": chunk_paragraphs,
    "fixed": chunk_fixed,
}


def chunk_document(doc: SourceDoc, strategy: str = "paragraph") -> list[Chunk]:
    try:
        chunker = CHUNKERS[strategy]
    except KeyError:
        raise ValueError(f"Unknown chunking strategy {strategy!r}; use one of {sorted(CHUNKERS)}") from None
    return chunker(doc)

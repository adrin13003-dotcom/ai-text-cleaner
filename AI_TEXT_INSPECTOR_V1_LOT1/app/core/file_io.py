from pathlib import Path
TEXT_EXTENSIONS = {".txt", ".md", ".csv", ".json", ".xml", ".html", ".htm", ".py", ".js", ".css", ".sql", ".bat", ".ps1", ".log"}
def read_text_file(path): return Path(path).read_text(encoding="utf-8-sig", errors="replace")
def write_text_file(path, content): Path(path).write_text(content, encoding="utf-8", newline="")

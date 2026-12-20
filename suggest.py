"""Print candidate custom terms from a local spaCy model, one per line."""
import argparse
from pathlib import Path


def suggestions(entities):
    seen = set()
    for entity in entities:
        text = entity.text.strip()
        if entity.label_ not in {'PERSON', 'PER', 'ORG', 'GPE', 'LOC'}:
            continue
        if len(text) < 2 or len(text.splitlines()) != 1 or text in seen:
            continue
        seen.add(text)
        yield text
        if len(seen) == 100:
            break


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('file', type=Path)
    parser.add_argument('--model', choices=['nl_core_news_sm', 'en_core_web_sm'],
                        default='nl_core_news_sm')
    args = parser.parse_args()
    if args.file.stat().st_size > 512 * 1024:
        parser.error('Choose a file up to 512 KiB.')
    try:
        import spacy
        model = spacy.load(args.model)
    except (ImportError, OSError):
        parser.error('Install spaCy and the selected local model. See LOCAL-ML.md.')
    text = args.file.read_text(encoding='utf-8-sig')
    for candidate in suggestions(model(text).ents):
        print(candidate)


if __name__ == '__main__':
    main()

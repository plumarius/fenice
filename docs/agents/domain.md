# Domain docs

This repo has one context: one `GLOSSARY.md` and one `docs/adr/` folder, both
at the repo root.

## Before exploring, read these

- `GLOSSARY.md`.
- The ADRs in `docs/adr/` that touch the area you are about to work in.

Either may not exist yet. If so, go on without them and don't suggest creating
them. The `/domain-modeling` skill creates them when a term or a decision is
actually settled.

## Use the glossary's words

When you name a domain concept (in an issue title, a proposal, a test name),
use the term `GLOSSARY.md` defines. For example, write "Spec", not "VM config",
if the glossary says Spec.

If the concept you need is not in the glossary, either you are inventing a word
the project does not use (pick the existing one) or there is a real gap (note it
for `/domain-modeling`).

## Flag ADR conflicts

If your output contradicts an ADR, say so explicitly instead of quietly
overriding it:

> Contradicts ADR-NNNN (its title), but worth reopening because ...

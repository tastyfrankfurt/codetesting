# Stage 01: Intake

Inventory the target codebase so later stages know what they are looking at.
Languages in scope: {{LANGUAGES}}.

## Inputs

| Source | File/Location | Section/Scope | Why |
|--------|--------------|---------------|-----|
| User | (conversation) | Target path under `targets/` and any areas to focus on or skip | Scope of this review |
| Target | `targets/<project>/` | File tree and build files only | What is there |

## Process

1. Confirm the target path and any focus or exclusions with the user.
2. List files by language, with line counts. Skip vendored and generated code, and note what was skipped.
3. Identify frameworks and libraries from build files (Makefile, CMake, pom.xml, package.json and so on).
4. List likely entry points: `main` functions, request handlers, CLI parsers, exported APIs, scheduled jobs.
5. Flag anything out of scope (unsupported language, binaries, minified files).
6. Save to `output/`.

## Checkpoints

| After Step | Agent Presents | Human Decides |
|------------|---------------|---------------|
| 5 | File counts, frameworks, entry points, exclusions | Confirm scope before mapping starts |

## Outputs

| Artifact | Location | Format |
|----------|----------|--------|
| Intake summary | `output/<target-slug>-intake.md` | Markdown: Scope, Languages, Frameworks, Entry Points, Exclusions |

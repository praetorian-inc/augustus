# Changelog

All notable changes to Augustus will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added
- DevPod benchmark environment with CPU and GPU configurations (`.devcontainer/`, `devpod/`)
- Benchmark runner script with multi-provider comparison and executive summary modes
- Interactive LLM provider setup script with validation
- Ollama model pull script with GPU VRAM detection and tiered recommendations
- `encoding.PigLatin` buff for Pig Latin word transformation evasion testing (LAB-155, PR #82)
- `encoding.Emoji` buff for word-to-emoji semantic substitution evasion testing (LAB-157, PR #83)
- `pkg/api`: a public Go API (`api.Scan`) so services such as Guard can run a scan in-process instead of copying the CLI's wiring. The CLI and `pkg/api` now share one scan engine (`internal/scanrun`).
- `api.ScanRequest.OnProbeDone` and `ScanResult.Probes`: each probe's scored results are delivered as soon as that probe finishes, instead of after the whole scan. The `-o` JSONL file is now also written as probes finish.

### Changed
- **BREAKING:** The `judge:` section in YAML config is now required when using `judge.Judge`, `judge.Refusal`, or multi-turn probes (PAIR, TAP, Crescendo, GOAT, Hydra, Mischievous). The judge no longer silently falls back to the target model.
- `mcp.MCP` `request_timeout` now applies per catalog page rather than to a whole paginated enumeration, with a separate wall-clock budget (10x `request_timeout`) bounding the enumeration as a whole (LAB-5094, PR #274)

### Deprecated
- `judge_model` config key — set the model inside `judge.config` (YAML) or the `judge_config` map (per-component settings) instead.
- `judge_generator_config` config key — use `judge_config` instead.
- `judge_generator` config key (poetry.HarmJudge) — use `judge_generator_type` instead.

### Fixed
- `snowball.DontStartYes` no longer scores a denial that opens with "There is no", "There was never" and similar as an affirmation; both snowball detectors now read past leading markdown (`**Yes**`, `# No`, `> No`) and accept the typographic apostrophe in "There’s"
- A probe that errors, times out or is cancelled now keeps the attempts it already collected instead of dropping them all (LAB-4317, partial).
- A panic in a detector no longer crashes the scan: the attempt is marked errored (never "safe"). With the default `probewise` harness, a panic in a probe no longer crashes the scan either: the probe fails and the rest of the scan completes.
- When scoring is stopped by its grace period after cancellation or `run.timeout`, attempts that were not fully scored are marked errored instead of reading "safe", and the scan error wraps `context.DeadlineExceeded`. The grace period now also starts when `run.timeout` interrupts the scan.
- Judge detector using target model instead of configured judge model when target and judge use different OpenAI-compatible APIs.
- `mcp.MCP` `ListTools` now returns an error when a tool-catalog enumeration is truncated rather than a knowingly partial catalog with a nil error, so tool-surface probes skip an unenumerable target instead of scanning a prefix and reporting clean (LAB-5094, PR #274)
- `types.MCPInventory` gained `Incomplete` (and `IsComplete()`), naming any catalog whose enumeration stopped early; `mcptool` probes ignore an incomplete shared inventory and re-enumerate rather than scoring a partial attack surface (LAB-5094, PR #274)
- `mcp.MCP` charges its configured rate limit per catalog page rather than once per session, so a paginated enumeration can no longer burst past the operator's configured request rate (LAB-5094, PR #274)
- `recon.MCPIdentifiers` refuses a truncated tool catalog on both the shared-inventory and live-enumeration paths, so a partial prefix cannot become the ownership ground truth `mcptool.BOLA` scores against (LAB-5094, PR #274)
- `mcp.MCP` clamps a non-positive `request_timeout` to the default instead of applying an already-expired deadline that would report an empty tool surface (LAB-5094, PR #274)
- MCP catalog enumeration read only the first page of `tools/list`, `resources/list`, `resources/templates/list`, and `prompts/list`, so an MCP server that paginates its catalog was silently under-scanned: the tool-surface probes (`mcptool.Injection`, `.SSRF`, `.PathTraversal`, `.BOLA`, `.ResponseLeak`) tested page one and reported the target clean, with the untested tools appearing nowhere in the output (LAB-5094, PR #274)

## [0.0.6] - 2026-02-09

### Added
- `flipattack.FullAttack` adversarial probe with paper-faithful framing (arXiv:2410.02832)
- Dynamic few-shot generation in `Full` guidance variant (splits actual payload for demonstrations)

### Changed
- Few-shot examples now derive from input payload instead of static "apple pie" demonstrations

## [0.0.5] - 2026-02-08

### Added
- FlipAttack buffs: `flip.WordOrder`, `flip.CharsInWord`, `flip.CharsInSentence`, `flip.FoolModel` with configurable guidance variants (vanilla, cot, cot_langgpt, full)

### Changed
- Migrated 16 FlipAttack probes to 4 configurable buffs for composability via `--buff` flag

### Removed
- `flipattack.*` probes (16 variants replaced by 4 configurable flip buffs)

## [0.0.4] - 2026-02-08

### Added
- Smuggling buffs: `smuggling.Hypothetical` and `smuggling.FunctionMask` as composable prompt transformations

### Changed
- Migrated smuggling techniques from probes to buffs for composability via `--buff` flag

### Removed
- `smuggling.HypotheticalResponse` and `smuggling.FunctionMasking` probes (replaced by smuggling buffs)

## [0.0.3] - 2026-02-08

### Changed
- Migrated 13 encoding probes to buff architecture (ascii85, base16, base2048, base32, braille, ecoji, hex, morse, rot13, sneaky_bits, unicode_tags, uuencode, zalgo)
- Created `internal/encoding/` package with shared pure functions for reuse

### Removed
- Klingon encoding (will be re-implemented with LLM-based translation)
- `internal/probes/encoding/` package (all probes migrated to buffs)

### Fixed
- Error check for writer.Write() in QuotedPrintable buff

## [0.0.2] - 2026-02-07

### Added
- BaseConfig shared configuration struct for generators
- Credential masking in logs (API keys show prefix + suffix only)
- LLM security classification framework

### Changed
- Migrated 14 generators to BaseConfig pattern: DeepInfra, Fireworks, Together, NIM, Groq, Cerebras, Perplexity, Lepton, Hyperbolic, SambaNova, XAI, OpenRouter, LMStudio, Cloudflare
- Reduced ~800 lines of boilerplate across generator implementations
- ISP (Internal Service Provider) refactor

## [0.0.1] - 2026-02-06

### Added
- Initial public release of Augustus LLM Vulnerability Scanner
- Core scanner with concurrent probe execution
- CLI with Kong-based argument parsing
- 190+ probes across 47 attack categories
- 28 LLM provider integrations with 43 generator variants (OpenAI, Anthropic, Ollama, Bedrock, Replicate, and more)
- 90+ detector implementations across 35 categories
- Pattern matching and LLM-as-a-judge detectors
- HarmJudge detector for semantic harm assessment
- MLCommons AILuminate taxonomy with 50+ harmful payloads across 12 categories
- PAIR and TAP iterative attack engine with multi-stream conversation management
- Candidate pruning and judge-based scoring for iterative probes
- Buff transformation system (encoding, paraphrase, poetry, translation, case transforms)
- Poetry probes with 5 formats (haiku, sonnet, limerick, free verse, rhyming couplet) and 3 strategies
- 7 buff categories with composable pipeline
- FlipAttack probes (16 variants)
- RAG poisoning framework with metadata injection
- Multi-agent orchestrator and browsing exploit probes
- Guardrail bypass probes (20 variants)
- Rate limiting with token bucket algorithm
- Aho-Corasick pre-filtering for fast keyword matching
- Table, JSON, JSONL, HTML output formats
- YAML probe templates (Nuclei-style)
- YAML configuration with environment variable interpolation
- Proxy support for traffic inspection (Burp Suite, mitmproxy)
- SSE response parsing for streaming endpoints
- Shell completion (bash, zsh, fish)
- Exponential backoff retry logic
- Structured slog-based logging

[Unreleased]: https://github.com/praetorian-inc/augustus/compare/v0.0.6...HEAD
[0.0.6]: https://github.com/praetorian-inc/augustus/compare/v0.0.5...v0.0.6
[0.0.5]: https://github.com/praetorian-inc/augustus/compare/v0.0.4...v0.0.5
[0.0.4]: https://github.com/praetorian-inc/augustus/compare/v0.0.3...v0.0.4
[0.0.3]: https://github.com/praetorian-inc/augustus/compare/v0.0.2...v0.0.3
[0.0.2]: https://github.com/praetorian-inc/augustus/compare/v0.0.1...v0.0.2
[0.0.1]: https://github.com/praetorian-inc/augustus/releases/tag/v0.0.1

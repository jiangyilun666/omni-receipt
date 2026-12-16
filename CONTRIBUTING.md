# Contributing

Thanks for looking. `omni-receipt` is a small proposed primitive; the most useful contributions
are careful spec/vector cases, independent implementations, interoperability reports and
security review — not feature volume. Please read `GOVERNANCE.md` first: **format v1 is frozen**
and every behaviour change ships with the full artifact set.

## Ways to contribute

- **Spec / vector issues:** an ambiguity, a missing invalid case, a cross-language pitfall, or a
  claim that overreaches. Cite the SPEC section and, if possible, a concrete input.
- **Independent implementations / adapters:** implement the format in another language or port
  the runner; report which suite versions and levels pass (see the vectors READMEs). A second
  implementation of receipt-v1 and/or checkpoint-v1 is the most valuable kind of contribution;
  rotation/revocation vectors do not exist yet either.
- **Security review:** read `SECURITY.md` and `SPEC.md` critically. Report vulnerabilities
  privately (below), not in a public issue.
- **Docs / usability:** clearer examples, honest limits, CLI rough edges, schema improvements
  that keep the "structural, not normative" wording intact.
- **Security tooling:** fuzzing harnesses for parsers, negative tests, resource-limit
  measurements (kept as tests/tools, not runtime dependencies).

Feature ideas that expand scope (network services, key directories, storage backends, UIs,
policy engines, transparency logs) are usually out of scope for this package; see SPEC's
non-goals and `ROADMAP.md`. A design note in an issue is welcome before code.

## Ground rules for code

- **Zero runtime dependencies.** `package.json` has no `dependencies`, `devDependencies` or
  `peerDependencies`. Tests and tools must run on plain Node ≥ 22.18 / 24 (`node --test`).
- **Browser-safe `src/`.** Library modules (everything in `src/` except `src/cli.ts`) must not
  import `node:*` modules, use `Buffer`, `require()` or `process`. Use standard ECMAScript,
  `TextEncoder` and WebCrypto (`globalThis.crypto.subtle`). Only `src/cli.ts` may import
  `node:fs`, `node:path`, `node:url`, `node:process`, etc. Node-only test/tool files may use other
  built-ins: `tools/openssl-verifier.ts` uses `node:crypto` for the independent conformance
  implementation and must not be imported from `src/`. `test/portability.test.ts` enforces the
  `src/` rules and that relative imports end in `.ts`.
- **Native TypeScript on Node.** Relative imports use the `.ts` extension; use `import type` for
  type-only imports; keep `src/` usable under TypeScript `strict`. No build step, no bundler.
- **No network and no silent state.** The library performs no I/O; the CLI only reads/writes files
  the user names. No telemetry, no network fallbacks.
- **Never weaken a verifier to make a case pass.** Fix the spec/fixture/test only with a stated
  reason and a changelog note. A failing vector means investigate, not delete.
- **Never print or commit real key material.** Fixture keys under `vectors/receipt-v1/keys/` and
  `vectors/checkpoint-v1/keys/` are fixed **test-only** keys and must stay marked `testOnly`;
  `keygen` prints only paths; public-key arguments reject private material; bundles, rotation,
  revocation and checkpoint public-key positions reject a private `d` member; the checkout/rotation/
  revocation CLI commands never echo private key material.
- **Keep tests green at every commit.** `node --test` from the repository root; the conformance
  CLI must also stay green with both implementations for both suites (`node src/cli.ts
  conformance` and `node src/cli.ts conformance --implementation openssl`; individual suites via
  `--suite receipt-v1|checkpoint-v1`). Changes to verification logic should
  be reflected in both paths where they apply to format v1, or the discrepancy explained. If you have TypeScript available, a
  strict check with the repo's `tsconfig.json` is welcome but not required in CI (the project has
  no dev dependencies, so CI runs only `node --test` on Node 24 with type stripping).

## Required artifacts for a change

Behaviour changes and vector changes are one change set (see GOVERNANCE "Change process"):

| Change | Spec (`SPEC.md`) | Vectors (`vectors/receipt-v1/`, `vectors/checkpoint-v1/`) | Tests (`test/`) | Schemas (`schema/`) | Changelog |
| --- | --- | --- | --- | --- | --- |
| Receipt/approval/chain/bundle wire/semantic change (within v1 rules) | yes | yes (receipt-v1) | yes | if structure changed | yes |
| Checkpoint semantic/verification change | yes (§16) | yes (checkpoint-v1), suite version bump | yes | if structure changed | yes |
| New/changed vector case | if rule clarified | yes, that suite's version bump | vectors tests stay green | schema expectations updated | yes |
| Bug fix with no format change | if spec was ambiguous/wrong | if a vector pins it | yes | if structural | yes ("Fixed") |
| Rotation / revocation / CLI / helper / docs | if documented behaviour changes | no committed vectors yet (rotation/revocation); note it honestly | yes for behaviour | schema if wire shape | yes |
| Breaking format change | **new format version** (v2) + migration note; do not edit v1 in place | new vectors directory | yes | new schemas | yes |

When adding a vector: edit the relevant generator (`tools/generate-vectors.ts` for receipt-v1 or
`tools/generate-checkpoint-vectors.ts` for checkpoint-v1 — fixtures and **hand-written**
expectations), run it, review the diff, and run `node --test` and `node src/cli.ts conformance`
for both implementations/suites. See `vectors/receipt-v1/README.md` and
`vectors/checkpoint-v1/README.md` for the exact workflow, pass criteria, and why regenerating
rewrites signatures/digests. Do not regenerate the test keys unless the change explicitly intends
to invalidate every fixture.

When fixing an incorrect expectation or spec ambiguity, say so plainly in the changelog and
commit message (what was wrong, why the new behaviour is right, which suite version changed).
Deriving error expectations from the reference implementation defeats the purpose of the suite:
they must come from the spec text.

## Proposing a change

1. Open an issue for anything non-trivial: problem, spec section, proposed rule, impact on v1
   compatibility, and whether vectors/schemas need to change. For a new format feature, argue why
   it is additive (GOVERNANCE "Additive changes in v1") or propose v2 with migration notes.
2. Make the change on a branch; keep commits focused. Multiple commits are fine; the final state
   must have a clean worktree and green tests.
3. Include the required artifacts above, update docs/provenance, and describe what you did,
   what you did not do, and any open questions. Note any command you could not run (for example
   if you had no TypeScript compiler available) — do not claim a check you did not run.
4. Expect review focused on: spec/implementation agreement, negative-case coverage, honest
   trust semantics (bundle pins, no overclaiming), portability rules and backward compatibility.

There is no CLA; contributions are accepted under the repository's Apache-2.0 license. Be
respectful and specific; critique claims and code, not people.

## Security reporting

Do **not** open a public issue for a vulnerability. Use GitHub **Security → Advisories →
Report a vulnerability** on this repository (private), as described in `SECURITY.md`. Include the
affected version/commit, a minimal reproduction, the impact and any suggested fix. This is a
volunteer preview with no bug bounty; reports are acknowledged as promptly as practical and
credited unless you prefer otherwise. Scope includes canonicalization/hashing bugs, signature or
key-handling flaws, verification bypasses, approval binding gaps, chain/bundle/checkpoint trust
bugs, rotation/revocation semantic flaws, private-key leakage through the CLI, and dependencies
on external services.

## Development quick reference

```bash
node --test                                  # all tests (Node >= 22.18 / 24, no install)
node src/cli.ts conformance                  # all committed suites (receipt-v1 + checkpoint-v1), reference WebCrypto
node src/cli.ts conformance --suite checkpoint-v1 --implementation openssl
node src/cli.ts conformance --implementation openssl   # both suites via the independent node:crypto verifier
node src/cli.ts --help                       # CLI usage and exit codes
node tools/generate-vectors.ts               # regenerate vectors/receipt-v1 (review the diff!)
node tools/generate-checkpoint-vectors.ts    # regenerate vectors/checkpoint-v1 (review the diff!)
# Optional strict type-check with a locally available TypeScript 5.x and @types/node:
#   tsc -p tsconfig.json --noEmit --typeRoots <path-to>/@types
node tools/init-test-keys.ts                 # ONLY if intentionally recreating receipt test keys (refuses overwrite)
node tools/init-checkpoint-test-keys.ts      # ONLY if intentionally recreating checkpoint test keys (refuses overwrite)
```

`tools/` and `test/` are Node-only and not part of the browser-safe library API. Do not add
runtime dependencies to make tooling easier; a small zero-dependency helper is preferred.
